import asyncio
from copy import deepcopy
from datetime import date, datetime, timedelta, timezone
import hashlib
import hmac
import threading
import time
from uuid import UUID, uuid4

import pytest

from agent.config import DnsAdapterManager, WorkstationLocker
from agent.crypto import PolicyKeyRing, PolicyVerifier
from agent.ipc import NamedPipeServer
from agent.offline import LocalStateStore, StaleGenerationError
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


def test_slow_dns_activation_does_not_block_ui_presence_and_stop_waits_for_rollback(tmp_path):
    _, _, _, dns_proxy, dns_adapter, _, runtime, orch = _build_env(tmp_path)
    runtime.apply_signed_policy(_sign_policy(1))
    orig_apply = dns_adapter.apply_local_dns
    apply_started = threading.Event()

    def slow_apply(host: str = "127.0.0.1") -> None:
        apply_started.set()
        time.sleep(0.15)
        orig_apply(host)

    dns_adapter.apply_local_dns = slow_apply

    async def scenario() -> float:
        await orch.start()
        t0 = time.monotonic()
        runtime.record_ui_presence(True)
        elapsed = time.monotonic() - t0
        assert await asyncio.to_thread(apply_started.wait, 1.0)
        await orch.stop()
        return elapsed

    elapsed = asyncio.run(scenario())
    assert elapsed < 0.1
    assert dns_adapter.events.index("apply:127.0.0.1") < dns_adapter.events.index("rollback")
    assert dns_proxy.running is False

    _, _, transport_rev, _, adapter_rev, _, _, orch_rev = _build_env(tmp_path / "ipc_rev")
    orig_rb = adapter_rev.rollback_dns_config

    def slow_rb() -> None:
        time.sleep(0.15)
        orig_rb()

    async def revoked_audit(child_id, cursor=None, limit=5):
        raise DeviceRevokedError("revoked", status_code=410, error_code="DEVICE_REVOKED")

    adapter_rev.rollback_dns_config = slow_rb
    transport_rev.fetch_child_audit = revoked_audit

    async def ipc_rev_scenario() -> float:
        orch_rev._loop = asyncio.get_running_loop()
        t0 = time.monotonic()
        with pytest.raises(DeviceRevokedError):
            await orch_rev.handle_ipc_proxy_call("audit")
        dt = time.monotonic() - t0
        await orch_rev.stop()
        return dt

    assert asyncio.run(ipc_rev_scenario()) < 0.1
    assert orch_rev._revoked is True
    assert "rollback" in adapter_rev.events


def test_dns_queue_ordering_ephemeral_loop_and_heartbeat_policy_before_add_time(tmp_path):
    _, _, _, dns_proxy1, adapter1, _, runtime1, orch1 = _build_env(tmp_path / "order")
    p1, p2 = _sign_policy(1), _sign_policy(2)
    rb_started = threading.Event()
    orig_rb1 = adapter1.rollback_dns_config

    def slow_rb1() -> None:
        rb_started.set()
        time.sleep(0.12)
        orig_rb1()

    adapter1.rollback_dns_config = slow_rb1

    async def order_scenario() -> None:
        orch1._loop = asyncio.get_running_loop()
        runtime1.record_ui_presence(True)
        runtime1.apply_signed_policy(p1)
        await orch1._wait_dns_task()
        deact = asyncio.create_task(orch1._deactivate_dns_async())
        assert await asyncio.to_thread(rb_started.wait, 1.0)
        runtime1.apply_signed_policy(p2)
        await deact
        await orch1._wait_dns_task()

    asyncio.run(order_scenario())
    last_rb = max(i for i, e in enumerate(adapter1.events) if e == "rollback")
    last_apply = max(i for i, e in enumerate(adapter1.events) if e == "apply:127.0.0.1")
    assert last_rb < last_apply and orch1._dns_active is True and dns_proxy1.running is True

    _, _, _, dns_proxy2, adapter2, _, runtime2, orch2 = _build_env(tmp_path / "ephemeral")
    orig_apply2 = adapter2.apply_local_dns

    def slow_apply2(host: str = "127.0.0.1") -> None:
        time.sleep(0.12)
        orig_apply2(host)

    adapter2.apply_local_dns = slow_apply2

    async def ephemeral_scenario() -> None:
        runtime2.record_ui_presence(True)
        runtime2.apply_signed_policy(p1)
        runtime2.record_ui_presence(False)

    asyncio.run(ephemeral_scenario())
    assert dns_proxy2.running is False and orch2._dns_active is False and adapter2.events[-1] == "rollback"

    _, store3, transport3, _, _, _, runtime3, orch3 = _build_env(tmp_path / "hb_order")
    raw_hcm = deepcopy(EXAMPLES["Policy"])
    raw_hcm["version"] = 1
    raw_hcm["key_version"] = TEST_KEY_VER
    raw_hcm["schedule"]["timezone"] = "Asia/Ho_Chi_Minh"
    raw_hcm["effective_at"] = "2026-12-01T00:00:00Z"
    raw_hcm["expires_at"] = "2026-12-12T00:00:00Z"
    pol_hcm = Policy.model_validate(raw_hcm)
    sig_hcm = hmac.new(bytes.fromhex(TEST_KEY_HEX), canonical_policy_bytes(pol_hcm), hashlib.sha256).hexdigest()
    transport3.policies = {1: SignedPolicy(payload=pol_hcm, signature=sig_hcm)}
    transport3.current_policy_ver = 1
    t_hb = datetime(2026, 12, 4, 20, 0, 0, tzinfo=timezone.utc)
    add_cmd = Command(
        command_id=uuid4(), device_id=DEVICE_ID, kind=CommandKind.ADD_TIME, additional_sec=600,
        issued_at=t_hb, expires_at=t_hb + timedelta(minutes=10), purge_generation=0,
    )
    transport3.heartbeat_outputs.append(
        HeartbeatOutput(server_time=t_hb, policy_version=1, purge_generation=0, commands=[add_cmd])
    )
    assert runtime3.policy is None
    asyncio.run(orch3.run_heartbeat_once())
    assert store3.sum_allowance_sec(DEVICE_ID, "2026-12-05") == 600

    async def fail_policy(_device_id):
        raise TransportError("temporary 503", status_code=503, error_code="SERVER_ERROR")

    lock_cmd = Command(
        command_id=uuid4(), device_id=DEVICE_ID, kind=CommandKind.LOCK,
        issued_at=t_hb, expires_at=t_hb + timedelta(minutes=10), purge_generation=0,
    )
    transport3.fetch_policy = fail_policy
    transport3.heartbeat_outputs.append(
        HeartbeatOutput(server_time=t_hb, policy_version=2, purge_generation=0, commands=[lock_cmd])
    )
    with pytest.raises(TransportError):
        asyncio.run(orch3.run_heartbeat_once())
    assert runtime3._manual_locked is True
    assert any(a.command_id == lock_cmd.command_id and a.status == "applied" for a in transport3.command_acks)


def test_start_does_not_block_on_slow_ack_and_run_coro_cancels_on_timeout(tmp_path):
    _, store, transport, _, _, _, runtime, orch = _build_env(tmp_path / "slow_ack")
    t_now = BASE_UTC
    cmd = Command(
        command_id=uuid4(), device_id=DEVICE_ID, kind=CommandKind.LOCK,
        issued_at=t_now, expires_at=t_now + timedelta(minutes=10), purge_generation=0,
    )
    store.record_command_intent(cmd, desired_state="locked")
    store.mark_command_result(DEVICE_ID, cmd.command_id, "applied", applied_at=t_now, acked=False)

    async def slow_ack(_device_id, _command_id, _ack):
        await asyncio.sleep(2.0)
        return Done(completed=True)

    transport.ack_command = slow_ack

    async def run_start():
        t0 = time.monotonic()
        await orch.start()
        elapsed = time.monotonic() - t0
        assert elapsed < 0.5
        assert len(orch._tasks) == 5
        await orch.stop()

    asyncio.run(run_start())

    cancelled = threading.Event()

    async def slow_proxy(_method, **_kwargs):
        try:
            await asyncio.sleep(5.0)
        except asyncio.CancelledError:
            cancelled.set()
            raise

    orch.handle_ipc_proxy_call = slow_proxy
    srv = NamedPipeServer(runtime, rpc_timeout_sec=0.05)
    ready = threading.Event()
    loop_box: list[asyncio.AbstractEventLoop] = []
    stop_loop = threading.Event()

    def _run_loop():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop_box.append(loop)
        ready.set()
        async def _hold():
            while not stop_loop.is_set():
                await asyncio.sleep(0.01)
        loop.run_until_complete(_hold())
        loop.close()

    th = threading.Thread(target=_run_loop, daemon=True)
    th.start()
    assert ready.wait(1.0)
    try:
        orch.bind_ipc_server(srv, loop=loop_box[0])
        with pytest.raises(TimeoutError):
            srv._on_report(ReportRange(start_day=date(2026, 12, 1), end_day=date(2026, 12, 2)))
        assert cancelled.wait(1.0)
        res_timeout = srv.dispatch(IPCRequest(
            request_id=uuid4(), method="report",
            report_range=ReportRange(start_day=date(2026, 12, 1), end_day=date(2026, 12, 2)),
        ))
        assert res_timeout.error is not None and res_timeout.error.code == "RPC_TIMEOUT"
    finally:
        stop_loop.set()
        th.join(timeout=1.0)


def test_startup_purge_deactivates_dns_ack_safety_and_time_anchor_lock(tmp_path):
    _, store, transport, _, dns_adapter, _, runtime, orch = _build_env(tmp_path / "b1_b2_b3")
    runtime.apply_signed_policy(_sign_policy(1))
    runtime.record_ui_presence(True)
    assert orch._dns_active is True
    runtime.agent_state = "locked"
    purge_cmd = Command(
        command_id=uuid4(), device_id=DEVICE_ID, kind=CommandKind.PURGE,
        issued_at=BASE_UTC, expires_at=BASE_UTC + timedelta(minutes=10), purge_generation=1,
    )
    store.record_command_intent(purge_cmd, desired_state="purged")

    async def run_b1():
        await orch.start()
        try:
            assert store.get_purge_generation() == 1
            assert orch._dns_active is False and "rollback" in dns_adapter.events
            assert runtime.agent_state == "ready"
        finally:
            await orch.stop()

    asyncio.run(run_b1())

    _, store2, transport2, _, _, _, _, orch2 = _build_env(tmp_path / "b2_b3")
    c1 = Command(
        command_id=uuid4(), device_id=DEVICE_ID, kind=CommandKind.LOCK,
        issued_at=BASE_UTC, expires_at=BASE_UTC + timedelta(minutes=10), purge_generation=0,
    )
    store2.record_command_intent(c1, desired_state="locked")
    store2.mark_command_result(DEVICE_ID, c1.command_id, "failed", error_code="EXECUTION_FAILED", acked=False)

    async def upgrade_during_ack(_did, _cid, ack):
        store2.record_command_intent(c1, desired_state="locked")
        store2.mark_command_result(DEVICE_ID, c1.command_id, "applied", applied_at=BASE_UTC, acked=False)
        return Done(completed=True)

    transport2.ack_command = upgrade_during_ack
    stale_ack = CommandAck(command_id=c1.command_id, status="failed", error_code="EXECUTION_FAILED")
    assert asyncio.run(orch2._send_command_ack(stale_ack)) is True
    assert store2.get_command_record(DEVICE_ID, c1.command_id)["acked"] is False

    c2 = Command(
        command_id=uuid4(), device_id=DEVICE_ID, kind=CommandKind.UNLOCK,
        issued_at=BASE_UTC, expires_at=BASE_UTC + timedelta(minutes=10), purge_generation=0,
    )
    store2.record_command_intent(c2, desired_state="unlocked")
    store2.mark_command_result(DEVICE_ID, c2.command_id, "applied", applied_at=BASE_UTC, acked=False)
    calls = 0

    async def fail_once(_did, _cid, _ack):
        nonlocal calls
        calls += 1
        raise TransportError("offline", status_code=503, error_code="SERVER_ERROR")

    transport2.ack_command = fail_once
    assert asyncio.run(orch2._flush_unacked_commands()) == 0
    assert calls == 1

    async def revoke_ack(_did, _cid, _ack):
        raise DeviceRevokedError("revoked", status_code=410, error_code="DEVICE_REVOKED")

    transport2.ack_command = revoke_ack
    with pytest.raises(DeviceRevokedError):
        asyncio.run(orch2.start())
    assert orch2._tasks == [] and orch2._revoked is True

    errors: list[Exception] = []
    reads = [0]
    stop_t = threading.Event()
    started_r = threading.Event()
    step = 1000.0

    class _YieldClock:
        def __init__(self) -> None:
            self.now = 0.0

        def monotonic_sec(self) -> float:
            time.sleep(0.0001)
            return self.now

    clk = _YieldClock()
    tracker = runtime.time_tracker
    tracker.clock = clk
    tracker.sync_server_time(BASE_UTC)
    max_step = [0.0]

    def _writer():
        started_r.wait(timeout=1.0)
        for i in range(1, 25):
            next_t = i * step
            max_step[0] = next_t
            clk.now = next_t
            tracker.sync_server_time(BASE_UTC + timedelta(seconds=next_t))
        stop_t.set()

    def _reader():
        started_r.set()
        try:
            while not stop_t.is_set() or reads[0] == 0:
                est = tracker.estimated_utc()
                upper = max_step[0]
                reads[0] += 1
                assert est <= BASE_UTC + timedelta(seconds=upper + 10.0)
        except Exception as exc:
            errors.append(exc)

    tw = threading.Thread(target=_writer)
    tr = threading.Thread(target=_reader)
    tw.start()
    tr.start()
    tw.join(timeout=3.0)
    tr.join(timeout=3.0)
    assert errors == [] and reads[0] > 0

    _, store_p, transport_p, _, _, _, runtime_p, orch_p = _build_env(tmp_path / "p0_4")
    runtime_p.apply_signed_policy(_sign_policy(1))
    mid_fetch = threading.Event()

    async def slow_fetch(_did):
        mid_fetch.set()
        await asyncio.sleep(0.05)
        return _sign_policy(2)

    transport_p.fetch_policy = slow_fetch

    async def race_purge():
        fetch_task = asyncio.create_task(orch_p._sync_policy_once())
        while not mid_fetch.is_set():
            await asyncio.sleep(0.005)
        await orch_p.handle_purge_generation(1, deletion_id=uuid4(), fetch_policy_after=False)
        with pytest.raises(StaleGenerationError):
            await fetch_task

    asyncio.run(race_purge())
    assert store_p.get_purge_generation() == 1
    assert store_p.load_active_policy() is None


def test_stale_409_conflict_code_and_dns_event_outbox(tmp_path):
    _, store, transport, dns_proxy, _, _, runtime, orch = _build_env(tmp_path / "dns_409")
    cb_holder = []
    dns_proxy.set_event_callback = cb_holder.append
    AgentOrchestrator(runtime, transport, dns_proxy=dns_proxy)
    assert len(cb_holder) == 1

    policy = runtime.apply_signed_policy(_sign_policy(1))
    cb_holder[0]("block", "example.com", "Chặn demo", policy)
    cb_holder[0]("allow", "ok.test", "OK", policy)
    batch = store.dequeue_pending_batch(limit=10)
    assert batch is not None
    assert [(item.event.type.value, item.event.subject, item.event.duration_sec) for item in batch.items] == [
        ("blocked_domain", "example.com", 0),
        ("domain_query", "ok.test", 0),
    ]

    async def fail_conflict(_did, _batch):
        raise TransportError("conflict", status_code=409, error_code="CONFLICT_OR_STALE_GENERATION")

    transport.send_events = fail_conflict
    transport.heartbeat_outputs.append(HeartbeatOutput(server_time=BASE_UTC, policy_version=1, purge_generation=0, commands=[]))
    res = asyncio.run(orch.flush_outbox_once())
    assert res == {"sent": 0, "stale_generation": True}
