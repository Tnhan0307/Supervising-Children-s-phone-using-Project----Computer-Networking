from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
import sqlite3
import subprocess
import sys
from threading import Barrier
from uuid import uuid4

from fastapi import HTTPException
import pytest
from sqlalchemy import func, inspect, select, text, update
from sqlalchemy.exc import IntegrityError, StatementError

from server import database as db
from server.migrations import MIGRATIONS_DIRECTORY, MigrationError, run_migrations
from server.migrations.migrations import LATEST_VERSION
from shared.models import ActivityEvent, EventItem, Principal, Role


@pytest.fixture
def cipher():
    return db.StorageCipher({"fixture": b"x" * 32}, "fixture")


@pytest.fixture
def storage(tmp_path, cipher):
    engine, sessions = db.create_database(f"sqlite:///{(tmp_path / 'storage.db').as_posix()}", cipher=cipher)
    run_migrations(engine)
    try:
        yield engine, sessions
    finally:
        engine.dispose()


@pytest.fixture
def family(storage):
    _, sessions = storage
    with sessions.begin() as session:
        parent = db.ParentRow(username="parent_a", password_hash="fixture")
        other = db.ParentRow(username="parent_b", password_hash="fixture")
        session.add_all([parent, other])
        session.flush()
        child = db.ChildRow(parent_id=parent.parent_id, display_name="Minh")
        other_child = db.ChildRow(parent_id=other.parent_id, display_name="Minh")
        session.add_all([child, other_child])
        session.flush()
        device = db.DeviceRow(child_id=child.child_id, display_name="Laptop")
        session.add(device)
        session.flush()
        policy = db.PolicyRevisionRow(
            child_id=child.child_id, version=db.next_policy_version(session, child.child_id),
            timezone="Asia/Ho_Chi_Minh", template={}, created_by=parent.parent_id,
            effective_at=datetime(2026, 1, 1, tzinfo=UTC), expires_at=datetime(2027, 1, 1, tzinfo=UTC),
        )
        session.add(policy)
        session.flush()
    return parent.parent_id, child.child_id, device.device_id, policy.policy_id, other.parent_id, other_child.child_id


@pytest.mark.parametrize("memory", [False, True])
def test_new_database_and_idempotent_upgrade(tmp_path, cipher, memory):
    url = "sqlite:///:memory:" if memory else f"sqlite:///{(tmp_path / 'db.sqlite').as_posix()}"
    engine, _ = db.create_database(url, cipher=cipher)
    try:
        assert run_migrations(engine) == run_migrations(engine) == LATEST_VERSION
        assert len(inspect(engine).get_table_names()) == len(db.Base.metadata.tables)
        with engine.connect() as connection:
            assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
            assert connection.exec_driver_sql("PRAGMA busy_timeout").scalar_one() == 5000
            expected = "memory" if memory else "wal"
            assert connection.exec_driver_sql("PRAGMA journal_mode").scalar_one() == expected
    finally:
        engine.dispose()


@pytest.mark.parametrize("version", [0, 1])
@pytest.mark.parametrize("hyphenated", [False, True])
def test_legacy_upgrade_preserves_data_and_encrypts_names(tmp_path, cipher, version, hyphenated):
    path = tmp_path / "legacy.db"
    parent, child, device = uuid4(), uuid4(), uuid4()
    ids = [str(value) if hyphenated else value.hex for value in (parent, child, device)]
    with sqlite3.connect(path) as connection:
        connection.executescript((MIGRATIONS_DIRECTORY / "001_initial_schema.sql").read_text())
        connection.execute("INSERT INTO parents VALUES (?, ?, ?)", (ids[0], "old", "existing_hash"))
        connection.execute("INSERT INTO children VALUES (?, ?, ?)", (ids[1], "Minh", ids[0]))
        connection.execute("INSERT INTO devices VALUES (?, ?, ?)", (ids[2], "Laptop", ids[1]))
        connection.execute(f"PRAGMA user_version = {version}")
        connection.commit()
    engine, sessions = db.create_database(f"sqlite:///{path.as_posix()}", cipher=cipher)
    try:
        run_migrations(engine)
        with sessions() as session:
            assert session.get(db.ChildRow, child).display_name == "Minh"
            assert session.get(db.DeviceRow, device).child_id == child
            assert session.get(db.ParentRow, parent).password_hash == "existing_hash"
            assert session.get(db.DeviceRow, device).consent_recorded_at is None
        with engine.connect() as connection:
            assert connection.exec_driver_sql("SELECT display_name FROM children").scalar_one().startswith("ogk1:")
    finally:
        engine.dispose()


def test_failed_upgrade_rolls_back_schema_and_version(tmp_path, cipher):
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "001_initial_schema.sql").write_text((MIGRATIONS_DIRECTORY / "001_initial_schema.sql").read_text())
    (scripts / "002_n1_storage.sql").write_text("CREATE TABLE temporary_marker (id INTEGER);\nINVALID SQL;")
    engine, _ = db.create_database(f"sqlite:///{(tmp_path / 'failed.db').as_posix()}", cipher=cipher)
    try:
        with pytest.raises(MigrationError):
            run_migrations(engine, migrations_directory=scripts)
        assert inspect(engine).get_table_names() == []
        with engine.connect() as connection:
            assert connection.exec_driver_sql("PRAGMA user_version").scalar_one() == 0
    finally:
        engine.dispose()


def test_incompatible_and_newer_schemas_are_rejected(tmp_path, cipher):
    engine, _ = db.create_database(f"sqlite:///{(tmp_path / 'wrong.db').as_posix()}", cipher=cipher)
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql("CREATE TABLE unrelated (id INTEGER)")
        with pytest.raises(MigrationError, match="ba bảng"):
            run_migrations(engine)
        with engine.begin() as connection:
            connection.exec_driver_sql("PRAGMA user_version = 99")
        with pytest.raises(MigrationError, match="mới hơn"):
            run_migrations(engine)
    finally:
        engine.dispose()


def test_two_startups_share_one_consistent_schema(tmp_path, cipher):
    barrier = Barrier(2, timeout=10)
    url = f"sqlite:///{(tmp_path / 'concurrent.db').as_posix()}"

    def start():
        code = "from server.database import create_database; from server.migrations import run_migrations; import sys; engine, _ = create_database(sys.argv[1]); print(run_migrations(engine)); engine.dispose()"
        barrier.wait()
        result = subprocess.run([sys.executable, "-B", "-c", code, url], capture_output=True, text=True, timeout=20)
        assert result.returncode == 0, result.stderr
        return int(result.stdout.strip())

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = [pool.submit(start) for _ in range(2)]
        assert [result.result() for result in results] == [LATEST_VERSION, LATEST_VERSION]


def test_scoped_reads_check_empty_children_and_admin_grants(storage, family):
    _, sessions = storage
    parent, child, _, _, other_parent, other_child = family
    principals = [
        Principal(actor_id=other_parent, parent_id=other_parent, role=Role.PARENT),
        Principal(actor_id=parent, parent_id=parent, role=Role.CHILD_VIEW, child_ids=[other_child]),
        Principal(actor_id=parent, parent_id=parent, role=Role.ADMIN),
    ]
    with sessions() as session:
        adapter = db.ScopedSession(session)
        for principal in principals:
            with pytest.raises(HTTPException) as error:
                adapter.read_activity(principal, child, "2026-12-10", "2026-12-10")
            assert error.value.status_code == 404
        for role in (Role.PARENT, Role.CHILD_VIEW, Role.ADMIN):
            principal = Principal(actor_id=parent, parent_id=parent, role=role, child_ids=[child])
            source = adapter.read_activity(principal, child, "2026-12-10", "2026-12-10")
            assert source.timezone == "Asia/Ho_Chi_Minh" and source.events == []


def test_report_overlaps_midnight_and_event_dedup(storage, family):
    engine, sessions = storage
    parent, child, device, policy, _, _ = family
    item = EventItem(event_id=uuid4(), event=ActivityEvent(
        ts=datetime(2026, 12, 10, 17, 5, tzinfo=UTC), device_id=device, child_id=child,
        type="app_stop", subject="chrome.exe", duration_sec=600, policy_id=policy,
    ))
    with sessions.begin() as session:
        assert db.store_event(session, device, uuid4(), 0, item) == "accepted"
        assert db.store_event(session, device, uuid4(), 0, item) == "duplicate"
    with sessions() as session:
        principal = Principal(actor_id=parent, parent_id=parent, role=Role.PARENT)
        source = db.ScopedSession(session).read_activity(principal, child, "2026-12-10", "2026-12-10")
        assert source.events == [item]
        assert len(ActivityEvent.model_fields) == 7
    changed = item.model_copy(update={"event": item.event.model_copy(update={"duration_sec": 601})})
    with sessions.begin() as session:
        with pytest.raises(HTTPException) as error:
            db.store_event(session, device, uuid4(), 0, changed)
        assert error.value.status_code == 409
    with engine.connect() as connection:
        stored = connection.exec_driver_sql("SELECT subject FROM activity_events").scalar_one()
        assert "chrome.exe" not in stored


def test_generation_guards_and_deletion_ack(storage, family):
    _, sessions = storage
    _, child, device, _, _, _ = family
    with sessions.begin() as session:
        session.execute(update(db.ChildRow).where(db.ChildRow.child_id == child).values(purge_generation=1))
        job = db.DeletionJobRow(child_id=child, purge_generation=1)
        session.add(job)
        session.flush()
        session.add(db.DeletionDeviceRow(deletion_id=job.deletion_id, child_id=child, device_id=device))
    with sessions.begin() as session:
        with pytest.raises(HTTPException) as error:
            db.require_generation(session, device, 0)
        assert error.value.status_code == 409
    with pytest.raises(IntegrityError, match="PENDING_DEVICE_ACK"):
        with sessions.begin() as session:
            session.execute(update(db.DeletionJobRow).where(db.DeletionJobRow.deletion_id == job.deletion_id).values(status="completed"))
    with sessions.begin() as session:
        session.execute(update(db.DeletionDeviceRow).where(db.DeletionDeviceRow.deletion_id == job.deletion_id).values(acked_at=db.utc_now()))
        session.execute(update(db.DeletionJobRow).where(db.DeletionJobRow.deletion_id == job.deletion_id).values(status="completed"))


def test_public_idempotency_scopes_encrypt_retry_credentials(storage):
    engine, sessions = storage
    key = uuid4()
    for scope, operation in (("public:enroll:a", "enroll"), ("public:enroll:b", "enroll"), ("public:enroll:a", "refresh")):
        with sessions.begin() as session:
            session.add(db.IdempotencyRow(
                scope_key=scope, operation=operation, idempotency_key=key, request_digest="a" * 64,
                response_body={"refresh_token": "secret-fixture"}, expires_at=db.utc_now() + timedelta(hours=1),
            ))
    with pytest.raises(IntegrityError):
        with sessions.begin() as session:
            session.add(db.IdempotencyRow(scope_key="public:enroll:a", operation="enroll", idempotency_key=key,
                                         request_digest="b" * 64, expires_at=db.utc_now() + timedelta(hours=1)))
    with engine.connect() as connection:
        values = connection.exec_driver_sql("SELECT response_body FROM idempotency").scalars().all()
        assert all("secret-fixture" not in value for value in values)


def test_missing_key_fails_closed_without_values_in_error():
    engine, sessions = db.create_database(cipher=db.StorageCipher({}, None))
    try:
        run_migrations(engine)
        with pytest.raises(StatementError) as error:
            with sessions.begin() as session:
                parent = db.ParentRow(username="fixture", password_hash="fixture")
                session.add(parent)
                session.flush()
                session.add(db.ChildRow(parent_id=parent.parent_id, display_name="private-fixture"))
        assert "private-fixture" not in str(error.value)
    finally:
        engine.dispose()


def test_policy_versions_are_reserved_in_the_same_transaction(storage, family):
    _, sessions = storage
    parent, child, _, _, _, _ = family
    with pytest.raises(ValueError, match="rollback"):
        with db.transaction(sessions) as session:
            assert db.next_policy_version(session, child) == 2
            raise ValueError("rollback")
    with sessions.begin() as session:
        assert db.next_policy_version(session, child) == 2
        session.add(db.PolicyRevisionRow(
            child_id=child, version=2, timezone="Asia/Ho_Chi_Minh", template={}, created_by=parent,
            effective_at=db.utc_now(), expires_at=db.utc_now() + timedelta(days=1),
        ))
    with pytest.raises(IntegrityError):
        with sessions.begin() as session:
            session.add(db.PolicyRevisionRow(
                child_id=child, version=2, timezone="Asia/Ho_Chi_Minh", template={}, created_by=parent,
                effective_at=db.utc_now(), expires_at=db.utc_now() + timedelta(days=1),
            ))
    with pytest.raises(IntegrityError, match="POLICY_REVISION_IMMUTABLE"):
        with sessions.begin() as session:
            session.execute(update(db.PolicyRevisionRow).where(db.PolicyRevisionRow.child_id == child).values(version=99))


def test_request_reason_and_command_link_prevent_duplicate_approval(storage, family):
    _, sessions = storage
    _, child, device, _, _, _ = family
    with sessions.begin() as session:
        command = db.CommandRow(device_id=device, kind="add_time", additional_sec=900,
                                expires_at=db.utc_now() + timedelta(minutes=5), purge_generation=0)
        session.add(command)
        session.flush()
        request = db.ChildRequestRow(
            request_id=uuid4(), child_id=child, device_id=device, kind="more_time", requested_sec=900,
            reason="Con muốn làm bài", response_reason="Đồng ý", status="approved", decided_at=db.utc_now(),
            command_id=command.command_id, payload_digest="a" * 64, purge_generation=0,
        )
        session.add(request)
        session.flush()
        request_id = request.request_id
    with sessions() as session:
        stored = session.scalar(select(db.ChildRequestRow).where(db.ChildRequestRow.request_id == request_id))
        assert stored.reason == "Con muốn làm bài" and stored.response_reason == "Đồng ý"
    for duplicate_request, duplicate_command in ((request_id, None), (uuid4(), command.command_id)):
        with pytest.raises(IntegrityError):
            with sessions.begin() as session:
                session.add(db.ChildRequestRow(
                    request_id=duplicate_request, child_id=child, device_id=device, kind="more_time",
                    requested_sec=900, command_id=duplicate_command, payload_digest="a" * 64, purge_generation=0,
                ))


def test_raw_envelope_generation_and_unique_constraints(storage, family):
    _, sessions = storage
    _, child, device, _, _, _ = family
    event_id = uuid4()
    with sessions.begin() as session:
        session.add(db.EventEnvelopeRow(device_id=device, child_id=child, event_id=event_id,
                                       batch_id=uuid4(), payload_digest="a" * 64, purge_generation=0))
    with pytest.raises(IntegrityError):
        with sessions.begin() as session:
            session.add(db.EventEnvelopeRow(device_id=device, child_id=child, event_id=event_id,
                                           batch_id=uuid4(), payload_digest="b" * 64, purge_generation=0))
    with sessions.begin() as session:
        session.execute(update(db.ChildRow).where(db.ChildRow.child_id == child).values(purge_generation=1))
    with pytest.raises(IntegrityError, match="STALE_GENERATION"):
        with sessions.begin() as session:
            session.add(db.EventEnvelopeRow(device_id=device, child_id=child, event_id=uuid4(),
                                           batch_id=uuid4(), payload_digest="a" * 64, purge_generation=0))


def test_keys_rotation_and_ciphertext_integrity(cipher):
    encrypted = cipher.encrypt("secret-fixture", "device_keys.key_material")
    replacement = db.StorageCipher({"fixture": b"x" * 32, "next": b"y" * 32}, "next")
    assert replacement.decrypt(encrypted, "device_keys.key_material") == "secret-fixture"
    assert replacement.encrypt("secret-fixture", "device_keys.key_material").startswith("ogk1:next:")
    with pytest.raises(db.StorageError):
        replacement.decrypt(encrypted, "idempotency.response_body")


def test_upgrade_without_key_rolls_back_legacy_plaintext(tmp_path):
    path = tmp_path / "no-key.db"
    with sqlite3.connect(path) as connection:
        connection.executescript((MIGRATIONS_DIRECTORY / "001_initial_schema.sql").read_text())
        connection.execute("INSERT INTO parents VALUES (?, ?, ?)", ("a" * 32, "fixture", "hash"))
        connection.execute("INSERT INTO children VALUES (?, ?, ?)", ("b" * 32, "legacy-name", "a" * 32))
        connection.commit()
    engine, _ = db.create_database(f"sqlite:///{path.as_posix()}", cipher=db.StorageCipher({}, None))
    try:
        with pytest.raises(db.StorageError, match="OGK_STORAGE_KEYS"):
            run_migrations(engine)
        with engine.connect() as connection:
            assert connection.exec_driver_sql("PRAGMA user_version").scalar_one() == 0
            assert connection.exec_driver_sql("SELECT display_name FROM children").scalar_one() == "legacy-name"
            assert len(inspect(connection).get_columns("children")) == 3
    finally:
        engine.dispose()


def test_per_device_signed_policy_binds_version_and_key(storage, family):
    _, sessions = storage
    _, child, device, policy, _, _ = family
    with sessions.begin() as session:
        session.add(db.DeviceKeyRow(device_id=device, key_version="v1", key_material="fixture-key",
                                    valid_from=db.utc_now()))
        session.flush()
        session.add(db.DevicePolicyRow(device_id=device, child_id=child, policy_id=policy,
                                       child_version=1, key_version="v1", signed_payload={}, signature="a" * 64))
    for version in (1, 2):
        with pytest.raises(IntegrityError):
            with sessions.begin() as session:
                session.add(db.DevicePolicyRow(device_id=device, child_id=child, policy_id=policy,
                                               child_version=version, key_version="v1", signed_payload={}, signature="a" * 64))
    with sessions() as session:
        assert session.get(db.DeviceKeyRow, (device, "v1")).key_material == "fixture-key"


def test_owned_device_filters_household_before_return(storage, family):
    _, sessions = storage
    parent, _, device, _, other, _ = family
    with sessions() as session:
        owner = Principal(actor_id=parent, parent_id=parent, role=Role.PARENT)
        stranger = Principal(actor_id=other, parent_id=other, role=Role.PARENT)
        assert db.owned_device(session, owner, device).device_id == device
        with pytest.raises(HTTPException) as error:
            db.owned_device(session, stranger, device)
        assert error.value.status_code == 404


def test_migration_rejects_missing_generation_trigger(storage):
    engine, _ = storage
    with engine.begin() as connection:
        connection.exec_driver_sql("DROP TRIGGER event_envelopes_generation_insert")
    with pytest.raises(MigrationError, match="trigger"):
        run_migrations(engine)


def test_existing_seed_can_write_and_retry_with_encrypted_names(storage, monkeypatch):
    from server.seed.__main__ import seed_demo

    _, sessions = storage
    monkeypatch.setenv("OGK_SEED_PASSWORD_A", "fixture-password-a")
    monkeypatch.setenv("OGK_SEED_PASSWORD_B", "fixture-password-b")
    seed_demo(sessions)
    seed_demo(sessions)
    with sessions() as session:
        assert session.scalar(select(func.count()).select_from(db.ParentRow)) == 2
        assert session.scalar(select(func.count()).select_from(db.ChildRow)) == 2
        assert session.scalar(select(func.count()).select_from(db.DeviceRow)) == 4
