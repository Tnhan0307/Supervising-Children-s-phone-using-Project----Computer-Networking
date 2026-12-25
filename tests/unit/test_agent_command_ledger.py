from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from pathlib import Path
from uuid import UUID, uuid4

from agent.config import WorkstationLocker
from agent.crypto import PolicyKeyRing, PolicyVerifier
from agent.offline import LocalStateStore
from agent.runtime import AgentRuntime
from shared.models import Command, DeletionAck, Policy, SignedPolicy
from shared.signing import canonical_policy_bytes
from tests.fakes import FakeClock, FakeTransport
from tests.fixtures.examples import EXAMPLES

class _FakeLocker(WorkstationLocker):
    def __init__(self) -> None:
        self.lock_calls = 0
    def lock_workstation(self) -> None:
        self.lock_calls += 1

def _load_vector() -> dict:
    return json.loads((Path(__file__).parents[1] / "fixtures/policy_signature.json").read_text(encoding="utf-8"))

def _make_signed_policy(version: int = 1) -> SignedPolicy:
    vec = _load_vector()
    payload_dict = deepcopy(vec["payload"])
    payload_dict["version"] = version
    policy = Policy.model_validate(payload_dict)
    sig = hmac.new(bytes.fromhex(vec["key_hex"]), canonical_policy_bytes(policy), hashlib.sha256).hexdigest()
    return SignedPolicy(payload=policy, signature=sig)

def _make_verifier() -> PolicyVerifier:
    vec = _load_vector()
    ring = PolicyKeyRing()
    ring.set_key(vec["payload"]["key_version"], vec["key_hex"])
    return PolicyVerifier(ring)

def _make_command(device_id: UUID, kind: str, additional_sec: int | None = None, purge_generation: int = 0,
                  issued_at: datetime | None = None, expires_at: datetime | None = None) -> Command:
    base = dict(EXAMPLES["Command"])
    base["command_id"] = str(uuid4())
    base["device_id"] = str(device_id)
    base["kind"] = kind
    base["additional_sec"] = additional_sec
    base["purge_generation"] = purge_generation
    t_issue = issued_at or datetime(2026, 12, 6, 0, 0, 0, tzinfo=timezone.utc)
    t_exp = expires_at or (t_issue + timedelta(minutes=10))
    base["issued_at"] = t_issue.isoformat().replace("+00:00", "Z")
    base["expires_at"] = t_exp.isoformat().replace("+00:00", "Z")
    return Command.model_validate(base)

def test_apply_command_once_handles_all_four_kinds_and_duplicates(tmp_path):
    store = LocalStateStore(tmp_path / "state.db")
    store.init_schema()
    locker = _FakeLocker()
    clock = FakeClock()
    now = datetime(2026, 12, 6, 1, 0, 0, tzinfo=timezone.utc)
    runtime = AgentRuntime(clock, FakeTransport(), store=store, verifier=_make_verifier(), workstation_locker=locker)
    runtime.time_tracker.sync_server_time(now)
    policy = _make_signed_policy().payload
    runtime.apply_policy(policy)
    runtime.record_ui_presence(True)

    cmd_lock = _make_command(policy.device_id, "lock", issued_at=now - timedelta(seconds=10))
    ack_lock1 = runtime.apply_command_once(cmd_lock)
    assert ack_lock1.status == "applied"
    assert runtime.agent_state == "locked"
    assert locker.lock_calls == 1

    clock.advance(5)
    ack_lock2 = runtime.apply_command_once(cmd_lock)
    assert ack_lock2.status == "already_applied"
    assert ack_lock2.applied_at == ack_lock1.applied_at
    assert locker.lock_calls == 1

    cmd_unlock = _make_command(policy.device_id, "unlock", issued_at=now)
    ack_unlock = runtime.apply_command_once(cmd_unlock)
    assert ack_unlock.status == "applied"
    assert runtime.agent_state == "ready"

    cmd_add = _make_command(policy.device_id, "add_time", additional_sec=900, issued_at=now)
    ack_add1 = runtime.apply_command_once(cmd_add)
    ack_add2 = runtime.apply_command_once(cmd_add)
    assert ack_add1.status == "applied"
    assert ack_add2.status == "already_applied"
    assert ack_add2.applied_at == ack_add1.applied_at
    assert store.sum_allowance_sec(policy.device_id) == 900

    cmd_purge = _make_command(policy.device_id, "purge_data", purge_generation=1, issued_at=now)
    ack_purge1 = runtime.apply_command_once(cmd_purge)
    assert ack_purge1.status == "applied"
    assert runtime.policy is None
    assert store.get_purge_generation() == 1
    assert store.get_pending_deletion_ack() == DeletionAck(purge_generation=1, deletion_id=cmd_purge.command_id)

    ack_purge2 = runtime.apply_command_once(cmd_purge)
    assert ack_purge2.status == "already_applied"
    assert ack_purge2.applied_at == ack_purge1.applied_at

def test_apply_command_once_rejects_expired_wrong_device_and_stale_gen(tmp_path):
    store = LocalStateStore(tmp_path / "state.db")
    store.init_schema()
    store.execute_purge_generation(2)
    now = datetime(2026, 12, 6, 2, 0, 0, tzinfo=timezone.utc)
    policy = _make_signed_policy().payload
    runtime = AgentRuntime(FakeClock(), FakeTransport(), store=store, device_id=policy.device_id)
    runtime.time_tracker.sync_server_time(now)

    wrong_dev_cmd = _make_command(uuid4(), "lock", purge_generation=2, issued_at=now - timedelta(minutes=1))
    assert runtime.apply_command_once(wrong_dev_cmd).error_code == "WRONG_DEVICE"

    stale_cmd = _make_command(policy.device_id, "lock", purge_generation=1, issued_at=now - timedelta(minutes=1))
    assert runtime.apply_command_once(stale_cmd).error_code == "STALE_GENERATION"

    expired_cmd = _make_command(
        policy.device_id,
        "add_time",
        additional_sec=600,
        purge_generation=2,
        issued_at=now - timedelta(minutes=10),
        expires_at=now - timedelta(seconds=1),
    )
    ack_exp = runtime.apply_command_once(expired_cmd)
    assert ack_exp.status == "rejected"
    assert ack_exp.error_code == "COMMAND_EXPIRED"
    assert store.sum_allowance_sec(policy.device_id) == 0

def test_reconcile_pending_commands_recovers_after_crash_before_ack(tmp_path):
    db_path = tmp_path / "state.db"
    store1 = LocalStateStore(db_path)
    store1.init_schema()
    policy = _make_signed_policy().payload

    pending_lock = _make_command(policy.device_id, "lock")
    store1.record_command_intent(pending_lock, desired_state="locked")

    locker2 = _FakeLocker()
    store2 = LocalStateStore(db_path)
    runtime2 = AgentRuntime(FakeClock(), FakeTransport(), store=store2, workstation_locker=locker2, device_id=policy.device_id)
    acks = runtime2.reconcile_pending_commands()

    assert len(acks) == 1
    assert acks[0].command_id == pending_lock.command_id
    assert acks[0].status == "applied"
    assert locker2.lock_calls == 0

    runtime2.record_ui_presence(True)
    assert locker2.lock_calls == 1
    assert runtime2.agent_state == "locked"

    locker3 = _FakeLocker()
    runtime3 = AgentRuntime(FakeClock(), FakeTransport(), store=LocalStateStore(db_path), workstation_locker=locker3, device_id=policy.device_id)
    runtime3.record_ui_presence(True)
    assert locker3.lock_calls == 1
    assert runtime3.agent_state == "locked"


def test_apply_signed_policy_verifies_and_defers_dns_until_ui_ready(tmp_path):
    store = LocalStateStore(tmp_path / "state.db")
    store.init_schema()
    dns_updates: list[Policy] = []
    now = datetime(2026, 12, 6, 0, 0, 0, tzinfo=timezone.utc)
    runtime = AgentRuntime(
        FakeClock(),
        FakeTransport(),
        store=store,
        verifier=_make_verifier(),
        on_policy_updated=dns_updates.append,
    )
    signed = _make_signed_policy()

    runtime.time_tracker.sync_server_time(now)
    runtime.apply_signed_policy(signed, now_utc=now)
    assert dns_updates == []
    assert store.load_active_policy() == signed

    runtime.record_ui_presence(True)
    assert dns_updates == [signed.payload]
    assert runtime.get_tray_status().remaining_sec == signed.payload.quota.weekend_sec

def test_future_generation_non_purge_rejected_expired_unacked_and_live_tray_remaining(tmp_path):
    store = LocalStateStore(tmp_path / "state.db")
    store.init_schema()
    now = datetime(2026, 12, 6, 1, 0, 0, tzinfo=timezone.utc)
    policy = _make_signed_policy().payload
    runtime = AgentRuntime(FakeClock(), FakeTransport(), store=store, device_id=policy.device_id)
    runtime.time_tracker.sync_server_time(now)
    runtime.apply_policy(policy)

    future_add = _make_command(policy.device_id, "add_time", additional_sec=300, purge_generation=2, issued_at=now)
    assert runtime.apply_command_once(future_add).error_code == "STALE_GENERATION"
    assert store.sum_allowance_sec(policy.device_id) == 0

    expired_cmd = _make_command(
        policy.device_id,
        "add_time",
        additional_sec=300,
        purge_generation=0,
        issued_at=now - timedelta(minutes=10),
        expires_at=now - timedelta(seconds=1),
    )
    assert runtime.apply_command_once(expired_cmd).error_code == "COMMAND_EXPIRED"
    assert [r["command_id"] for r in store.list_unacked_commands(policy.device_id)] == [expired_cmd.command_id]

    base_remaining = runtime.get_tray_status().remaining_sec
    ok_add = _make_command(policy.device_id, "add_time", additional_sec=600, purge_generation=0, issued_at=now)
    assert runtime.apply_command_once(ok_add).status == "applied"
    assert runtime.get_tray_status().remaining_sec == base_remaining + 600

def test_reconcile_recovers_pending_purge_after_crash_and_apply_policy_keeps_manual_lock_reason(tmp_path):
    db_path = tmp_path / "state.db"
    store1 = LocalStateStore(db_path)
    store1.init_schema()
    policy = _make_signed_policy().payload
    now = datetime(2026, 12, 6, 1, 0, 0, tzinfo=timezone.utc)

    rt1 = AgentRuntime(FakeClock(), FakeTransport(), store=store1, device_id=policy.device_id)
    rt1.time_tracker.sync_server_time(now)
    rt1.apply_policy(policy)
    rt1.record_ui_presence(True)
    rt1.apply_command_once(_make_command(policy.device_id, "lock", issued_at=now))
    reason_before = rt1.get_tray_status().reason
    rt1.apply_policy(_make_signed_policy(version=2).payload)
    assert rt1.get_tray_status().reason == reason_before

    cmd_purge = _make_command(policy.device_id, "purge_data", purge_generation=1, issued_at=now)
    store1.record_command_intent(cmd_purge, desired_state="purged")

    rt2 = AgentRuntime(FakeClock(), FakeTransport(), store=LocalStateStore(db_path), device_id=policy.device_id)
    acks = rt2.reconcile_pending_commands()
    assert any(a.command_id == cmd_purge.command_id and a.status == "applied" for a in acks)
    assert rt2.store.get_purge_generation() == 1
    assert rt2.store.get_pending_deletion_ack() == DeletionAck(purge_generation=1, deletion_id=cmd_purge.command_id)

def test_same_gen_purge_keeps_ram_reconcile_order_and_atomic_expired_add_time(tmp_path):
    db_path = tmp_path / "batch2.db"
    store = LocalStateStore(db_path)
    store.init_schema()
    policy = _make_signed_policy().payload
    now = datetime(2026, 12, 6, 2, 0, 0, tzinfo=timezone.utc)
    locker = _FakeLocker()

    rt = AgentRuntime(FakeClock(), FakeTransport(), store=store, device_id=policy.device_id, workstation_locker=locker)
    rt.time_tracker.sync_server_time(now)
    rt.apply_policy(policy)
    rt.record_ui_presence(True)
    rt.apply_command_once(_make_command(policy.device_id, "lock", issued_at=now))

    expired_add = _make_command(
        policy.device_id, "add_time", additional_sec=900, purge_generation=0,
        issued_at=now - timedelta(minutes=10), expires_at=now - timedelta(seconds=1),
    )
    assert rt.apply_command_once(expired_add).error_code == "COMMAND_EXPIRED"
    assert store.sum_allowance_sec(policy.device_id) == 0
    assert store.get_command_record(policy.device_id, expired_add.command_id)["status"] == "rejected"

    same_gen_purge = _make_command(policy.device_id, "purge_data", purge_generation=0, issued_at=now)
    assert rt.apply_command_once(same_gen_purge).status == "applied"
    assert rt.policy is not None and rt._manual_locked is True

    old_lock = _make_command(policy.device_id, "lock", purge_generation=0, issued_at=now)
    new_purge = _make_command(policy.device_id, "purge_data", purge_generation=1, issued_at=now)
    store.record_command_intent(old_lock, desired_state="locked")
    store.record_command_intent(new_purge, desired_state="purged")

    locker2 = _FakeLocker()
    rt2 = AgentRuntime(FakeClock(), FakeTransport(), store=LocalStateStore(db_path), device_id=policy.device_id, workstation_locker=locker2)
    acks = rt2.reconcile_pending_commands()
    assert [a.command_id for a in acks if a.command_id in {old_lock.command_id, new_purge.command_id}] == [new_purge.command_id]
    assert locker2.lock_calls == 0
    assert rt2.store.get_purge_generation() == 1

    store0 = LocalStateStore(tmp_path / "gen0.db")
    store0.init_schema()
    assert store0.execute_purge_generation(0, deletion_id=uuid4()) == 0
    assert store0.get_pending_deletion_ack() is None

    class _FailLocker(WorkstationLocker):
        def lock_workstation(self) -> None:
            raise OSError("WTS failed")

    rt3 = AgentRuntime(FakeClock(), FakeTransport(), store=store0, device_id=policy.device_id, workstation_locker=_FailLocker())
    rt3.time_tracker.sync_server_time(now)
    rt3.apply_policy(policy)
    rt3.record_ui_presence(True)
    outbox_before = store0.count_outbox()
    lock_fail = _make_command(policy.device_id, "lock", purge_generation=0, issued_at=now)
    assert rt3.apply_command_once(lock_fail).status == "failed"
    assert rt3._manual_locked is False and rt3.agent_state == "ready"
    assert store0.count_outbox() == outbox_before

    rt3.agent_state = "locked"
    rt3._manual_locked = True
    assert rt3.apply_command_once(_make_command(policy.device_id, "purge_data", purge_generation=1, issued_at=now)).status == "applied"
    assert rt3.agent_state == "ready" and rt3._manual_locked is False
