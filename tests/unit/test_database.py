from uuid import UUID, uuid4

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from server import database
from server.migrations import run_migrations


@pytest.fixture
def migrated_database(tmp_path):
    db_path = tmp_path / "openguard.sqlite3"
    cipher = database.StorageCipher({"fixture": b"x" * 32}, "fixture")
    engine, session_factory = database.create_database(f"sqlite:///{db_path.as_posix()}", cipher=cipher)

    try:
        run_migrations(engine)
        yield engine, session_factory
    finally:
        engine.dispose()


def test_initial_migration_persists_linked_records(migrated_database):
    _, session_factory = migrated_database

    with session_factory.begin() as session:
        parent = database.ParentRow(username="fixture-parent", password_hash="fixture-hash")
        session.add(parent)
        session.flush()

        child = database.ChildRow(parent_id=parent.parent_id, display_name="Minh")
        sibling = database.ChildRow(parent_id=parent.parent_id, display_name="Minh")
        session.add_all([child, sibling])
        session.flush()

        laptop = database.DeviceRow(child_id=child.child_id, display_name="Laptop")
        second_laptop = database.DeviceRow(child_id=child.child_id, display_name="Laptop")
        session.add_all([laptop, second_laptop])
        session.flush()

        parent_id = parent.parent_id
        child_id = child.child_id
        sibling_id = sibling.child_id
        device_id = laptop.device_id
        second_device_id = second_laptop.device_id

    assert all(
        isinstance(value, UUID)
        for value in (parent_id, child_id, sibling_id, device_id, second_device_id)
    )
    assert child_id != sibling_id
    assert device_id != second_device_id

    with session_factory() as session:
        child_ids = session.scalars(
            select(database.ChildRow.child_id).where(database.ChildRow.parent_id == parent_id)
        )
        device_ids = session.scalars(
            select(database.DeviceRow.device_id).where(database.DeviceRow.child_id == child_id)
        )
        assert set(child_ids) == {child_id, sibling_id}
        assert set(device_ids) == {device_id, second_device_id}


def test_foreign_keys_are_enabled_on_each_sqlite_connection(migrated_database):
    engine, _ = migrated_database

    with engine.connect() as first, engine.connect() as second:
        assert first.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
        assert second.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1


@pytest.mark.parametrize(
    ("row_class", "foreign_key"),
    [
        pytest.param(database.ChildRow, "parent_id", id="child-without-parent"),
        pytest.param(database.DeviceRow, "child_id", id="device-without-child"),
    ],
)
def test_migration_rejects_an_unknown_foreign_key(migrated_database, row_class, foreign_key):
    _, session_factory = migrated_database

    with session_factory() as session:
        session.add(row_class(display_name="Fixture only", **{foreign_key: uuid4()}))

        with pytest.raises(IntegrityError, match="FOREIGN KEY constraint failed"):
            session.commit()


def test_migration_rejects_duplicate_usernames(migrated_database):
    _, session_factory = migrated_database

    with session_factory.begin() as session:
        session.add(database.ParentRow(username="fixture-parent", password_hash="first-fixture-hash"))

    with session_factory() as session:
        session.add(database.ParentRow(username="fixture-parent", password_hash="second-fixture-hash"))

        with pytest.raises(IntegrityError, match=r"UNIQUE constraint failed: parents\.username"):
            session.commit()
