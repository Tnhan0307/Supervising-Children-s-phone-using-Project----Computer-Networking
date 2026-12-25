from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from pathlib import Path
import sqlite3
from uuid import UUID, uuid4

import pytest

from agent.config import SecretProtector
from agent.crypto import LocalSecretBox, PolicyKeyRing, PolicyVerificationError, PolicyVerifier
import agent.offline as offline_mod
import agent.offline as offline_mod
from agent.offline import LocalStateStore, StaleGenerationError, persist_batch
from shared.models import (
    ActivityEvent,
    BatchReceipt,
    Command,
    CommandAck,
    DeletionAck,
    EventBatch,
    EventItem,
    EventReceipt,
    Policy,
    SignedPolicy,
)
from shared.signing import canonical_policy_bytes
from tests.fixtures.examples import EXAMPLES, ID

def _make_store(tmp_path) -> LocalStateStore:
    store = LocalStateStore(tmp_path / "state" / "agent_state.db")
    store.init_schema()
    return store

def _make_event_item(event_id: UUID | None = None, duration_sec: int = 30, subject: str = "notepad.exe") -> EventItem:
    event = ActivityEvent(
        ts=datetime(2026, 12, 5, 10, 0, 0, tzinfo=timezone.utc),
        device_id=UUID(ID),
        child_id=UUID(ID),
        type="app_stop",
        subject=subject,
        duration_sec=duration_sec,
        policy_id=UUID(ID),
    )
    return EventItem(event_id=event_id or uuid4(), event=event)

def _make_command(command_id: UUID | None = None, kind: str = "add_time", additional_sec: int | None = 900, purge_generation: int = 0) -> Command:
    base = dict(EXAMPLES["Command"])
    base["command_id"] = str(command_id or uuid4())
    base["kind"] = kind
    base["additional_sec"] = additional_sec
    base["purge_generation"] = purge_generation
    return Command.model_validate(base)

def test_passive_construction_and_wal_pragmas(tmp_path):
    db_file = tmp_path / "lazy" / "agent_state.db"
    store = LocalStateStore(db_file)
    assert offline_mod is not None
    assert not db_file.exists()

    store.init_schema()
    assert db_file.exists()
    with sqlite3.connect(db_file) as conn:
        journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    with store._connect() as conn:
        fk_enabled = conn.execute("PRAGMA foreign_keys").fetchone()[0]
    assert str(journal_mode).lower() == "wal"
    assert fk_enabled == 1

def test_policy_cache_roundtrip_and_generation_guard(tmp_path):
    store = _make_store(tmp_path)
    assert store.load_active_policy() is None

    signed = SignedPolicy.model_validate(EXAMPLES["SignedPolicy"])
    store.save_policy(signed)
    assert store.load_active_policy() == signed

    with pytest.raises(StaleGenerationError):
        store.save_policy(signed, purge_generation=1)

def test_outbox_batch_200_limit_and_persist_batch(tmp_path):
    store = _make_store(tmp_path)
    items = [_make_event_item(duration_sec=i + 1) for i in range(205)]
    batch1 = EventBatch(batch_id=uuid4(), purge_generation=0, items=items[:200])
    batch2 = EventBatch(batch_id=uuid4(), purge_generation=0, items=items[200:])

    persist_batch(batch1, store=store)
    persist_batch(batch2, store=store)
    assert store.count_outbox() == 205

    first_out = store.dequeue_pending_batch()
    assert first_out is not None
    assert len(first_out.items) == 200
    assert [it.event_id for it in first_out.items] == [it.event_id for it in items[:200]]

    for bad_limit in (0, -1, 201, True):
        with pytest.raises(ValueError):
            store.dequeue_pending_batch(limit=bad_limit)


def test_outbox_idempotent_enqueue_and_atomic_reuse_rollback(tmp_path):
    store = _make_store(tmp_path)
    eid1 = uuid4()
    item1 = _make_event_item(event_id=eid1, duration_sec=45)
    assert store.enqueue_events([item1]) == 1
    assert store.enqueue_events([item1]) == 0
    assert store.count_outbox() == 1

    valid_other = _make_event_item(duration_sec=10)
    mutated_eid1 = _make_event_item(event_id=eid1, duration_sec=99)
    with pytest.raises(ValueError, match="event_id"):
        store.enqueue_events([valid_other, mutated_eid1])

    assert store.count_outbox() == 1

def test_partial_receipt_handles_all_four_statuses_and_missing_id(tmp_path):
    store = _make_store(tmp_path)
    e_acc = _make_event_item(duration_sec=10, subject="calc.exe")
    e_dup = _make_event_item(duration_sec=20, subject="paint.exe")
    e_rej = _make_event_item(duration_sec=30, subject="badapp.exe")
    e_ret = _make_event_item(duration_sec=40, subject="retry.exe")
    e_miss = _make_event_item(duration_sec=50, subject="missing.exe")
    store.enqueue_events([e_acc, e_dup, e_rej, e_ret, e_miss])

    sent_batch = store.dequeue_pending_batch(limit=10)
    assert sent_batch is not None
    receipt = BatchReceipt(
        batch_id=sent_batch.batch_id,
        items=[
            EventReceipt(event_id=e_acc.event_id, status="accepted"),
            EventReceipt(event_id=e_dup.event_id, status="duplicate"),
            EventReceipt(event_id=e_rej.event_id, status="rejected", error_code="INVALID_SUBJECT"),
            EventReceipt(event_id=e_ret.event_id, status="retry"),
        ],
    )

    counts = store.apply_batch_receipt(sent_batch, receipt)
    assert counts == {"accepted": 1, "duplicate": 1, "rejected": 1, "retry": 2}
    assert store.count_outbox() == 2
    assert store.list_rejected_errors() == [(e_rej.event_id, "INVALID_SUBJECT")]

    retry_batch = store.dequeue_pending_batch(limit=10)
    assert retry_batch is not None
    assert retry_batch.batch_id != sent_batch.batch_id
    assert [it.event_id for it in retry_batch.items] == [e_ret.event_id, e_miss.event_id]


def test_command_and_allowance_ledger_prevents_double_add_and_recovers_unacked(tmp_path):
    db_file = tmp_path / "state" / "agent_state.db"
    store = LocalStateStore(db_file)
    store.init_schema()

    cmd1 = _make_command(kind="add_time", additional_sec=900)
    rec1, created1 = store.record_command_intent(cmd1, desired_state="add_900", local_day="2026-12-05")
    assert created1 is True
    assert rec1["status"] == "pending"

    rec_dup, created_dup = store.record_command_intent(cmd1, desired_state="add_900", local_day="2026-12-05")
    assert created_dup is False
    assert rec_dup["command_id"] == cmd1.command_id
    assert store.sum_allowance_sec(cmd1.device_id, "2026-12-05") == 900

    first_applied = datetime(2026, 12, 5, 10, 1, 0, tzinfo=timezone.utc)
    done = store.mark_command_result(cmd1.device_id, cmd1.command_id, "applied", applied_at=first_applied, acked=False)
    assert done["applied_at"] == first_applied

    re_marked = store.mark_command_result(
        cmd1.device_id,
        cmd1.command_id,
        "applied",
        applied_at=first_applied + timedelta(minutes=5),
        acked=False,
    )
    assert re_marked["applied_at"] == first_applied
    ack = CommandAck(command_id=re_marked["command_id"], status="already_applied", applied_at=re_marked["applied_at"])
    assert ack.applied_at == first_applied

    cmd2 = _make_command(kind="add_time", additional_sec=600)
    store.record_command_intent(cmd2, local_day="2026-12-05")
    cmd_bad = _make_command(kind="add_time", additional_sec=300)
    store.record_command_intent(cmd_bad, local_day="2026-12-05")
    store.mark_command_result(cmd_bad.device_id, cmd_bad.command_id, "rejected", error_code="EXPIRED", acked=True)

    reopened = LocalStateStore(db_file)
    assert reopened.sum_allowance_sec(cmd1.device_id, "2026-12-05") == 1500
    assert [r["command_id"] for r in reopened.list_unacked_commands(cmd1.device_id)] == [cmd1.command_id, cmd2.command_id]


def test_runtime_checkpoint_crash_recovery_and_validation(tmp_path):
    db_file = tmp_path / "state" / "agent_state.db"
    store = LocalStateStore(db_file)
    store.init_schema()

    anchor = datetime(2026, 12, 5, 12, 0, 0, tzinfo=timezone.utc)
    store.save_runtime_checkpoint(
        {
            "local_day": "2026-12-05",
            "used_today_sec": 1845,
            "server_anchor_utc": anchor,
            "anchor_monotonic_sec": 420.5,
            "active_app_name": "notepad.exe",
            "active_app_started_utc": anchor,
            "purge_generation": 0,
        }
    )

    reopened = LocalStateStore(db_file)
    loaded = reopened.load_runtime_checkpoint()
    assert loaded["local_day"] == "2026-12-05"
    assert loaded["used_today_sec"] == 1845
    assert loaded["server_anchor_utc"] == anchor
    assert loaded["anchor_monotonic_sec"] == pytest.approx(420.5)
    assert loaded["active_app_name"] == "notepad.exe"

    with pytest.raises(ValueError):
        reopened.save_runtime_checkpoint({"active_app_name": r"C:\Windows\notepad.exe"})
    for bad_cp in (
        {"active_app_name": ".exe"},
        {"active_app_name": "bad\x00.exe"},
        {"used_today_sec": float("nan")},
        {"purge_generation": True},
    ):
        with pytest.raises((ValueError, StaleGenerationError)):
            reopened.save_runtime_checkpoint(bad_cp)


def test_purge_barrier_wipes_old_data_and_blocks_old_generation(tmp_path):
    store = _make_store(tmp_path)
    signed = SignedPolicy.model_validate(EXAMPLES["SignedPolicy"])
    store.save_policy(signed)
    store.enqueue_events([_make_event_item()])
    cmd0 = _make_command(kind="add_time", additional_sec=900, purge_generation=0)
    store.record_command_intent(cmd0, local_day="2026-12-05")
    store.save_runtime_checkpoint({"local_day": "2026-12-05", "used_today_sec": 500, "active_app_name": "calc.exe"})

    box = LocalSecretBox(_MaskProtector())
    store.save_encrypted_secret("access_token", "keep-after-purge-tok", box)

    deletion_id = uuid4()
    assert store.execute_purge_generation(1, deletion_id=deletion_id) == 1
    assert store.load_encrypted_secret("access_token", box) == "keep-after-purge-tok"
    assert store.get_purge_generation() == 1
    assert store.load_active_policy() is None
    assert store.count_outbox() == 0
    assert store.get_command_record(cmd0.device_id, cmd0.command_id) is None
    assert store.sum_allowance_sec(cmd0.device_id) == 0

    cp_after = store.load_runtime_checkpoint()
    assert cp_after["used_today_sec"] == 0
    assert cp_after["active_app_name"] is None
    assert cp_after["purge_generation"] == 1
    assert store.get_pending_deletion_ack() == DeletionAck(purge_generation=1, deletion_id=deletion_id)

    with pytest.raises(StaleGenerationError):
        store.execute_purge_generation(0)
    with pytest.raises(StaleGenerationError):
        store.enqueue_events([_make_event_item()], purge_generation=0)
    with pytest.raises(StaleGenerationError):
        store.save_policy(signed, purge_generation=0)
    with pytest.raises(StaleGenerationError):
        store.record_command_intent(_make_command(purge_generation=0))
    with pytest.raises(StaleGenerationError):
        store.save_runtime_checkpoint({"purge_generation": 0})

    assert store.execute_purge_generation(1) == 1
    assert store.enqueue_events([_make_event_item()], purge_generation=1) == 1

    orig_cap = offline_mod.MAX_OUTBOX_EVENTS
    offline_mod.MAX_OUTBOX_EVENTS = 5
    try:
        cap_store = _make_store(tmp_path / "cap")
        ev_items = [_make_event_item(duration_sec=i + 1) for i in range(8)]
        cap_store.enqueue_events(ev_items)
        assert cap_store.count_outbox() == 5
        left = cap_store.dequeue_pending_batch(limit=10)
        assert [it.event_id for it in left.items] == [it.event_id for it in ev_items[3:]]
    finally:
        offline_mod.MAX_OUTBOX_EVENTS = orig_cap
    next_batch = store.dequeue_pending_batch()
    assert next_batch is not None
    assert next_batch.purge_generation == 1
    store.clear_pending_deletion_ack(1)
    assert store.get_pending_deletion_ack() is None


class _MaskProtector(SecretProtector):
    def protect(self, plaintext: bytes) -> bytes:
        tag = hashlib.sha256(plaintext).digest()[:8]
        masked = bytes(b ^ 0x5A for b in plaintext)
        return b"MASK1:" + tag + masked

    def unprotect(self, ciphertext: bytes) -> bytes:
        if not ciphertext.startswith(b"MASK1:") or len(ciphertext) < 14:
            raise ValueError("Ciphertext giả bị hỏng định dạng")
        tag = ciphertext[6:14]
        plaintext = bytes(b ^ 0x5A for b in ciphertext[14:])
        if not hmac.compare_digest(hashlib.sha256(plaintext).digest()[:8], tag):
            raise ValueError("Ciphertext giả bị sửa đổi")
        return plaintext


def _load_policy_vector() -> dict:
    return json.loads((Path(__file__).parents[1] / "fixtures/policy_signature.json").read_text(encoding="utf-8"))


def _sign_policy(payload_dict: dict, key_hex: str) -> SignedPolicy:
    policy = Policy.model_validate(payload_dict)
    sig = hmac.new(bytes.fromhex(key_hex), canonical_policy_bytes(policy), hashlib.sha256).hexdigest()
    return SignedPolicy(payload=policy, signature=sig)


def test_store_verified_policy_keeps_existing_cache_on_tamper_or_downgrade(tmp_path):
    db_file = tmp_path / "state" / "agent_state.db"
    store = LocalStateStore(db_file)
    store.init_schema()

    vector = _load_policy_vector()
    ring = PolicyKeyRing()
    ring.set_key(vector["payload"]["key_version"], vector["key_hex"])
    verifier = PolicyVerifier(ring)
    now_utc = datetime(2026, 12, 6, 0, 0, 0, tzinfo=timezone.utc)

    v2_dict = deepcopy(vector["payload"])
    v2_dict["version"] = 2
    v2_signed = _sign_policy(v2_dict, vector["key_hex"])
    dev_id = v2_signed.payload.device_id
    child_id = v2_signed.payload.child_id

    verified = store.store_verified_policy(v2_signed, verifier, dev_id, child_id, now_utc=now_utc)
    assert verified == v2_signed.payload
    assert store.load_active_policy() == v2_signed

    tampered_dict = deepcopy(v2_dict)
    tampered_dict["quota"]["weekday_sec"] = 9999
    tampered_signed = SignedPolicy(payload=Policy.model_validate(tampered_dict), signature=v2_signed.signature)
    with pytest.raises(PolicyVerificationError):
        store.store_verified_policy(tampered_signed, verifier, dev_id, child_id, now_utc=now_utc)

    v1_signed = SignedPolicy(payload=Policy.model_validate(vector["payload"]), signature=vector["hmac_sha256"])
    with pytest.raises(PolicyVerificationError):
        store.store_verified_policy(v1_signed, verifier, dev_id, child_id, now_utc=now_utc)

    v3_dict = deepcopy(v2_dict)
    v3_dict["version"] = 3
    v3_signed = _sign_policy(v3_dict, vector["key_hex"])
    with pytest.raises(StaleGenerationError):
        store.store_verified_policy(v3_signed, verifier, dev_id, child_id, now_utc=now_utc, purge_generation=1)

    reopened = LocalStateStore(db_file)
    assert reopened.load_active_policy() == v2_signed


def test_encrypted_secrets_roundtrip_and_no_plaintext_on_disk(tmp_path):
    db_file = tmp_path / "state" / "agent_state.db"
    store = LocalStateStore(db_file)
    store.init_schema()
    box = LocalSecretBox(_MaskProtector())

    secrets = {
        "access_token": "tok-access-secret-12345",
        "refresh_token": "tok-refresh-secret-67890",
        "hmac_key": "cd" * 32,
    }
    for name, value in secrets.items():
        store.save_encrypted_secret(name, value, box)

    reopened = LocalStateStore(db_file)
    for name, value in secrets.items():
        assert reopened.load_encrypted_secret(name, box) == value
    assert reopened.load_encrypted_secret("missing_key", box) is None

    with pytest.raises(ValueError):
        reopened.save_encrypted_secret("   ", "abc", box)
    with pytest.raises(ValueError):
        reopened.save_encrypted_secret("access_token", "", box)
    with pytest.raises(ValueError):
        reopened.load_encrypted_secret(" ", box)

    wal_file = db_file.with_name(db_file.name + "-wal")
    raw_disk = db_file.read_bytes() + (wal_file.read_bytes() if wal_file.exists() else b"")
    for value in secrets.values():
        assert value.encode("utf-8") not in raw_disk
