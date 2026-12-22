import asyncio
from copy import deepcopy
from datetime import date, datetime, timedelta, timezone
import hashlib
import hmac
from uuid import UUID, uuid4

import pytest

from agent.config import DnsAdapterManager, WorkstationLocker
from agent.crypto import PolicyKeyRing, PolicyVerifier
from agent.ipc import NamedPipeServer
from agent.offline import LocalStateStore
from agent.orchestrator import AgentOrchestrator, DnsProxyController
from agent.runtime import AgentRuntime
from agent.transport import DeviceRevokedError, TransportError
from shared.models import (
    ActivityEvent, ActivityReport, AuditPage, BatchReceipt, ChildRequest,
    ChildRequestInput, Command, CommandAck, CommandKind, DeletionAck, Done,
    EventItem, EventReceipt, EventType, HeartbeatOutput, IPCRequest, Policy,
    ReportRange, SignedPolicy,
)
from shared.signing import canonical_policy_bytes
from tests.fixtures.examples import EXAMPLES, ID

TEST_KEY_VER = "test-v1"
TEST_KEY_HEX = "11" * 32
DEVICE_ID = UUID(ID)
CHILD_ID = UUID(ID)
BASE_UTC = datetime(2026, 12, 5, 0, 0, 0, tzinfo=timezone.utc)


class _FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def monotonic_sec(self) -> float:
        return self.now


class _FakeDnsProxy(DnsProxyController):
    def __init__(self) -> None:
        self.events: list[tuple[str, int | None]] = []
        self.running = False

    def start(self) -> None:
        self.running = True
        self.events.append(("start", None))

    def stop(self) -> None:
        self.running = False
        self.events.append(("stop", None))

    def update_policy(self, policy: Policy) -> None:
        self.events.append(("update_policy", policy.version))


class _FakeDnsAdapter(DnsAdapterManager):
    def __init__(self) -> None:
        self.events: list[str] = []

    def snapshot_dns_config(self) -> None:
        self.events.append("snapshot")

    def apply_local_dns(self, host: str = "127.0.0.1") -> None:
        self.events.append(f"apply:{host}")

    def rollback_dns_config(self) -> None:
        self.events.append("rollback")


class _FakeLocker(WorkstationLocker):
    def __init__(self) -> None:
        self.count = 0

    def lock_workstation(self) -> None:
        self.count += 1

class _FakeWsClient:
    def __init__(self) -> None:
        self.stopped = False
        self.on_command = None

    def stop(self) -> None:
        self.stopped = True

    async def run_forever(self) -> None:
        while not self.stopped:
            await asyncio.sleep(0.05)

class _FakeTransport:
    def __init__(self) -> None:
        self.device_id = DEVICE_ID
        self.heartbeat_outputs: list[HeartbeatOutput] = []
        self.policies: dict[int, SignedPolicy] = {}
        self.current_policy_ver = 1
        self.command_acks: list[CommandAck] = []
        self.deletion_acks: list[DeletionAck] = []
        self.sent_batches: list = []
        self.events_handler = None
        self.child_requests: list[ChildRequestInput] = []
        self.reports_called: list[ReportRange] = []
        self.audits_called: list[tuple[str | None, int]] = []
        self.heartbeat_exc: Exception | None = None

    async def send_heartbeat(self, device_id: UUID, payload) -> HeartbeatOutput:
        if self.heartbeat_exc is not None:
            raise self.heartbeat_exc
        if self.heartbeat_outputs:
            return self.heartbeat_outputs.pop(0)
        return HeartbeatOutput(
            server_time=BASE_UTC,
            policy_version=self.current_policy_ver,
            purge_generation=payload.purge_generation,
            commands=[],
        )

    async def fetch_policy(self, device_id: UUID) -> SignedPolicy:
        return self.policies[self.current_policy_ver]

    async def send_events(self, device_id: UUID, batch) -> BatchReceipt:
        self.sent_batches.append(batch)
        if self.events_handler is not None:
            return self.events_handler(batch)
        return BatchReceipt(
            batch_id=batch.batch_id,
            items=[EventReceipt(event_id=i.event_id, status="accepted") for i in batch.items],
        )

    async def ack_command(self, device_id: UUID, command_id: UUID, ack: CommandAck) -> Done:
        self.command_acks.append(ack)
        return Done(completed=True)

    async def ack_deletion(self, device_id: UUID, ack: DeletionAck) -> Done:
        self.deletion_acks.append(ack)
        return Done(completed=True)

    async def submit_child_request(self, device_id: UUID, payload: ChildRequestInput) -> ChildRequest:
        self.child_requests.append(payload)
        return ChildRequest(
            request_id=payload.request_id,
            kind=payload.kind,
            requested_sec=payload.requested_sec,
            domain=payload.domain,
            child_id=CHILD_ID,
            device_id=device_id,
            status="pending",
            response_reason=None,
        )

    async def fetch_child_report(self, child_id: UUID, report_range: ReportRange) -> ActivityReport:
        self.reports_called.append(report_range)
        return ActivityReport.model_validate(EXAMPLES["ActivityReport"])

    async def fetch_child_audit(self, child_id: UUID, cursor: str | None = None, limit: int = 5) -> AuditPage:
        self.audits_called.append((cursor, limit))
        return AuditPage.model_validate(EXAMPLES["AuditPage"])


def _sign_policy(version: int, effective_at: datetime = BASE_UTC, expires_at: datetime | None = None) -> SignedPolicy:
    raw = deepcopy(EXAMPLES["Policy"])
    raw["version"] = version
    raw["key_version"] = TEST_KEY_VER
    raw["effective_at"] = effective_at.isoformat().replace("+00:00", "Z")
    exp = expires_at or (effective_at + timedelta(days=7))
    raw["expires_at"] = exp.isoformat().replace("+00:00", "Z")
    policy = Policy.model_validate(raw)
    sig = hmac.new(bytes.fromhex(TEST_KEY_HEX), canonical_policy_bytes(policy), hashlib.sha256).hexdigest()
    return SignedPolicy(payload=policy, signature=sig)


def _make_event(policy_id: UUID, ts: datetime = BASE_UTC) -> EventItem:
    ev = ActivityEvent(
        ts=ts, device_id=DEVICE_ID, child_id=CHILD_ID,
        type=EventType.APP_STOP, subject="notepad.exe", duration_sec=60, policy_id=policy_id,
    )
    return EventItem(event_id=uuid4(), event=ev)


def _build_env(tmp_path):
    clock = _FakeClock(100.0)
    store = LocalStateStore(tmp_path / "agent_state.db")
    store.init_schema()
    ring = PolicyKeyRing()
    ring.set_key(TEST_KEY_VER, TEST_KEY_HEX)
    verifier = PolicyVerifier(ring)
    transport = _FakeTransport()
    dns_proxy = _FakeDnsProxy()
    dns_adapter = _FakeDnsAdapter()
    locker = _FakeLocker()
    runtime = AgentRuntime(
        clock, transport, store=store, verifier=verifier,
        workstation_locker=locker, device_id=DEVICE_ID, child_id=CHILD_ID,
        wall_clock_fn=lambda: BASE_UTC,
    )
    orch = AgentOrchestrator(
        runtime, transport, ws_client=_FakeWsClient(),
        dns_proxy=dns_proxy, dns_adapter=dns_adapter,
        tick_interval_sec=0.05, heartbeat_interval_sec=10.0, outbox_interval_sec=10.0,
    )
    return clock, store, transport, dns_proxy, dns_adapter, locker, runtime, orch


def test_heartbeat_syncs_policy_updates_dns_proxy_and_dedupes_wss_and_heartbeat_commands(tmp_path):
    _, store, transport, dns_proxy, dns_adapter, _, runtime, orch = _build_env(tmp_path)
    p1 = _sign_policy(1)
    p2 = _sign_policy(2)
    transport.policies = {1: p1, 2: p2}
    cmd = Command(
        command_id=uuid4(), device_id=DEVICE_ID, kind=CommandKind.ADD_TIME, additional_sec=900,
        issued_at=BASE_UTC, expires_at=BASE_UTC + timedelta(minutes=5), purge_generation=0,
    )
    transport.current_policy_ver = 1
    transport.heartbeat_outputs.append(
        HeartbeatOutput(server_time=BASE_UTC + timedelta(seconds=10), policy_version=1, purge_generation=0, commands=[cmd])
    )
    runtime.record_ui_presence(True)

    res1 = asyncio.run(orch.run_heartbeat_once())
    assert res1["policy_updated"] is True
    assert runtime.policy.version == 1
    assert dns_proxy.events == [("start", None), ("update_policy", 1)]
    assert dns_adapter.events == ["snapshot", "apply:127.0.0.1"]
    assert len(transport.command_acks) == 1
    assert transport.command_acks[0].status == "applied"
    assert store.get_command_record(DEVICE_ID, cmd.command_id)["acked"] is True
    assert store.sum_allowance_sec(DEVICE_ID) == 900

    dup_ack = asyncio.run(orch.handle_incoming_command(cmd))
    assert dup_ack.status == "already_applied"
    assert dup_ack.applied_at == transport.command_acks[0].applied_at
    assert store.sum_allowance_sec(DEVICE_ID) == 900

    transport.current_policy_ver = 2
    res2 = asyncio.run(orch.run_heartbeat_once())
    assert res2["policy_updated"] is True
    assert runtime.policy.version == 2
    assert dns_proxy.events[-1] == ("update_policy", 2)


def test_offline_purge_and_409_stale_generation_blocks_replay_and_sends_deletion_ack(tmp_path):
    _, store, transport, dns_proxy, dns_adapter, _, runtime, orch = _build_env(tmp_path)
    p1 = _sign_policy(1)
    p2 = _sign_policy(2)
    transport.policies = {1: p1, 2: p2}
    runtime.record_ui_presence(True)
    runtime.apply_signed_policy(p1)
    store.enqueue_events([_make_event(p1.payload.policy_id)], purge_generation=0)

    purge_cmd = Command(
        command_id=uuid4(), device_id=DEVICE_ID, kind=CommandKind.PURGE,
        issued_at=BASE_UTC, expires_at=BASE_UTC + timedelta(minutes=5), purge_generation=1,
    )

    def handle_events(batch):
        if batch.purge_generation == 0:
            raise TransportError("stale generation", status_code=409, error_code="STALE_GENERATION")
        return BatchReceipt(
            batch_id=batch.batch_id,
            items=[EventReceipt(event_id=i.event_id, status="accepted") for i in batch.items],
        )

    transport.events_handler = handle_events
    transport.current_policy_ver = 2
    transport.heartbeat_outputs.append(
        HeartbeatOutput(server_time=BASE_UTC + timedelta(seconds=5), policy_version=2, purge_generation=1, commands=[purge_cmd])
    )

    flush_res = asyncio.run(orch.flush_outbox_once())
    assert flush_res == {"sent": 0, "stale_generation": True}
    assert store.get_purge_generation() == 1
    assert store.count_outbox() == 0
    assert store.get_pending_deletion_ack() is None
    assert len(transport.deletion_acks) == 1
    assert transport.deletion_acks[0] == DeletionAck(purge_generation=1, deletion_id=purge_cmd.command_id)
    assert any(a.command_id == purge_cmd.command_id and a.status == "applied" for a in transport.command_acks)
    assert runtime.policy.version == 2
    assert "rollback" in dns_adapter.events

    store.enqueue_events([_make_event(p2.payload.policy_id)], purge_generation=1)
    res_new = asyncio.run(orch.flush_outbox_once())
    assert res_new["sent"] == 1
    assert transport.sent_batches[-1].purge_generation == 1
    assert store.count_outbox() == 0


def test_outbox_partial_receipt_and_startup_reconcile_pending_commands(tmp_path):
    _, store, transport, _, dns_adapter, _, runtime, orch = _build_env(tmp_path)
    p1 = _sign_policy(1)
    transport.policies = {1: p1}
    runtime.apply_signed_policy(p1)

    ev_ok = _make_event(p1.payload.policy_id)
    ev_bad = _make_event(p1.payload.policy_id)
    ev_retry = _make_event(p1.payload.policy_id)
    store.enqueue_events([ev_ok, ev_bad, ev_retry], purge_generation=0)

    def partial_handler(batch):
        return BatchReceipt(
            batch_id=batch.batch_id,
            items=[
                EventReceipt(event_id=ev_ok.event_id, status="accepted"),
                EventReceipt(event_id=ev_bad.event_id, status="rejected", error_code="BAD_SUBJECT"),
                EventReceipt(event_id=ev_retry.event_id, status="retry"),
            ],
        )

    transport.events_handler = partial_handler
    res = asyncio.run(orch.flush_outbox_once())
    assert res["counts"] == {"accepted": 1, "duplicate": 0, "rejected": 1, "retry": 1}
    assert store.count_outbox() == 1
    assert store.list_rejected_errors() == [(ev_bad.event_id, "BAD_SUBJECT")]

    pending_lock = Command(
        command_id=uuid4(), device_id=DEVICE_ID, kind=CommandKind.LOCK,
        issued_at=BASE_UTC, expires_at=BASE_UTC + timedelta(minutes=5), purge_generation=0,
    )
    store.record_command_intent(pending_lock, desired_state="locked")

    async def run_lifecycle():
        runtime.record_ui_presence(True)
        await orch.start()
        try:
            assert runtime._manual_locked is True
            assert runtime.agent_state == "locked"
            assert store.get_command_record(DEVICE_ID, pending_lock.command_id)["acked"] is True
        finally:
            await orch.stop()

    asyncio.run(run_lifecycle())
    assert "rollback" in dns_adapter.events


def test_ipc_proxy_binds_all_6_methods_across_worker_thread_and_event_loop(tmp_path):
    _, _, transport, _, _, _, runtime, orch = _build_env(tmp_path)
    runtime.apply_signed_policy(_sign_policy(1))
    ipc = NamedPipeServer()

    async def scenario():
        orch._loop = asyncio.get_running_loop()
        orch.bind_ipc_server(ipc)

        r_presence = await asyncio.to_thread(ipc.dispatch, IPCRequest(request_id=uuid4(), method="ui_presence", ui_visible=True))
        assert r_presence.error is None and r_presence.result == Done(completed=True)

        r_status = await asyncio.to_thread(ipc.dispatch, IPCRequest(request_id=uuid4(), method="status"))
        assert r_status.error is None and r_status.result.agent_state == "ready"

        more_req = ChildRequestInput(request_id=uuid4(), kind="more_time", requested_sec=600)
        r_more = await asyncio.to_thread(ipc.dispatch, IPCRequest(request_id=uuid4(), method="more_time", child_request=more_req))
        assert r_more.error is None and r_more.result.request_id == more_req.request_id

        wrong_req = ChildRequestInput(request_id=uuid4(), kind="wrong_block", domain="example.com")
        r_wrong = await asyncio.to_thread(ipc.dispatch, IPCRequest(request_id=uuid4(), method="wrong_block", child_request=wrong_req))
        assert r_wrong.error is None and r_wrong.result.domain == "example.com"

        rr = ReportRange(start_day=date(2026, 12, 1), end_day=date(2026, 12, 5))
        r_report = await asyncio.to_thread(ipc.dispatch, IPCRequest(request_id=uuid4(), method="report", report_range=rr))
        assert r_report.error is None and r_report.result.child_id == CHILD_ID

        r_audit = await asyncio.to_thread(ipc.dispatch, IPCRequest(request_id=uuid4(), method="audit", audit_cursor="c1", audit_limit=5))
        assert r_audit.error is None and len(r_audit.result.items) == 1

    asyncio.run(scenario())
    assert len(transport.child_requests) == 2
    assert len(transport.reports_called) == 1
    assert transport.audits_called == [("c1", 5)]


def test_ui_loss_fail_open_7d_and_device_revoked_always_stop_dns_and_rollback(tmp_path):
    clock, _, transport, dns_proxy, dns_adapter, _, runtime, orch = _build_env(tmp_path)
    p1 = _sign_policy(1)
    runtime.record_ui_presence(True)
    runtime.apply_signed_policy(p1)
    assert dns_proxy.running is True

    clock.now += 7.0
    runtime.tick()
    assert runtime.agent_state == "stopping"
    assert dns_proxy.running is False
    assert dns_adapter.events[-1] == "rollback"

    clock2, _, transport2, dns_proxy2, dns_adapter2, _, runtime2, orch2 = _build_env(tmp_path / "fail_open")
    p_short = _sign_policy(1, effective_at=BASE_UTC, expires_at=BASE_UTC + timedelta(seconds=30))
    runtime2.time_tracker.sync_server_time(BASE_UTC)
    runtime2.record_ui_presence(True)
    runtime2.apply_signed_policy(p_short)
    assert dns_proxy2.running is True
    clock2.now += 31.0
    runtime2.record_ui_presence(True)
    res_fo = runtime2.tick()
    assert res_fo["expired_offline"] is True
    assert dns_proxy2.running is False
    assert dns_adapter2.events[-1] == "rollback"

    _, _, transport3, dns_proxy3, dns_adapter3, _, runtime3, orch3 = _build_env(tmp_path / "revoked")
    runtime3.record_ui_presence(True)
    runtime3.apply_signed_policy(_sign_policy(1))
    transport3.heartbeat_exc = DeviceRevokedError("revoked", status_code=410, error_code="DEVICE_REVOKED")
    with pytest.raises(DeviceRevokedError):
        asyncio.run(orch3.run_heartbeat_once())
    assert orch3._revoked is True
    assert orch3.ws_client.stopped is True
    assert dns_proxy3.running is False
    assert dns_adapter3.events[-1] == "rollback"
