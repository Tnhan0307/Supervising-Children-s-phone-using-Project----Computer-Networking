import asyncio
from copy import deepcopy
from datetime import date, datetime, timedelta, timezone
import hashlib
import json
import struct
from types import SimpleNamespace
from uuid import UUID, uuid4

import pytest

from agent.config import PipePeerIdentity, ProcessInspector, ProcessSnapshot, SessionMonitor, WorkstationLocker
from agent.ipc import MAX_FRAME_BYTES, NamedPipeServer, decode_frame, encode_frame, write_device_public_file
from agent.offline import LocalStateStore
from agent.runtime import AgentRuntime
from shared.models import (
    ActivityReport, AppRule, AuditEntry, AuditPage, ChildRequest, ChildRequestInput,
    Done, EventType, IPCRequest, IPCResponse, Policy, ReportRange, TrayStatus,
)
from tests.fakes import FakeClock, FakeTransport
from tests.fixtures.examples import EXAMPLES, ID

class _FakeInspector(ProcessInspector):
    def __init__(self, snapshot: ProcessSnapshot | None = None) -> None:
        self.snapshot = snapshot
        self.terminated: list[int] = []

    def get_foreground_process(self) -> ProcessSnapshot | None:
        return self.snapshot

    def terminate_process(self, pid: int) -> None:
        self.terminated.append(pid)

class _FakeSession(SessionMonitor):
    def __init__(self, idle_sec: float = 0.0, locked: bool = False) -> None:
        self.idle_sec = idle_sec
        self.locked = locked

    def get_idle_seconds(self) -> float:
        return self.idle_sec

    def is_session_locked(self) -> bool:
        return self.locked

class _FakeLocker(WorkstationLocker):
    def __init__(self) -> None:
        self.count = 0

    def lock_workstation(self) -> None:
        self.count += 1

def _make_policy(weekday_sec: int = 3600, app_rules: list[AppRule] | None = None,
                 effective_at: datetime | None = None) -> Policy:
    raw = deepcopy(EXAMPLES["Policy"])
    raw["quota"]["weekday_sec"] = weekday_sec
    raw["schedule"]["timezone"] = "UTC"
    start = effective_at or datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)
    raw["effective_at"] = start.isoformat().replace("+00:00", "Z")
    raw["expires_at"] = (start + timedelta(days=7)).isoformat().replace("+00:00", "Z")
    if app_rules is not None:
        raw["app_rules"] = [r.model_dump(mode="json") for r in app_rules]
    return Policy.model_validate(raw)

def test_startup_gate_blocks_enforcement_until_ui_visible_and_stops_after_10s(tmp_path):
    clock = FakeClock()
    stops: list[str] = []
    dns_updates: list[Policy] = []
    inspector = _FakeInspector(ProcessSnapshot(10, "notepad.exe", None))
    runtime = AgentRuntime(
        clock,
        FakeTransport(),
        process_inspector=inspector,
        on_policy_updated=dns_updates.append,
        on_stop_enforcement=lambda: stops.append("stopped"),
    )
    runtime.apply_policy(_make_policy())

    clock.advance(5)
    res5 = runtime.tick()
    assert res5["enforced"] is False
    assert runtime.agent_state == "starting"
    assert dns_updates == []
    assert stops == []

    clock.advance(5)
    res10 = runtime.tick()
    assert res10["enforced"] is False
    assert runtime.agent_state == "stopping"
    assert stops == ["stopped"]


def test_runtime_watchdog_stops_on_visible_false_or_6s_timeout_with_finally_rollback(tmp_path):
    clock = FakeClock()
    stops: list[str] = []
    runtime1 = AgentRuntime(clock, FakeTransport(), on_stop_enforcement=lambda: stops.append("dns_rolled_back"))
    runtime1.apply_policy(_make_policy())
    runtime1.record_ui_presence(True)
    assert runtime1.agent_state == "ready"

    clock.advance(2)
    runtime1.record_ui_presence(True)
    clock.advance(7)
    runtime1.tick()
    assert runtime1.agent_state == "stopping"
    assert stops == ["dns_rolled_back"]

    class _BrokenStore(LocalStateStore):
        def __init__(self, db_path) -> None:
            super().__init__(db_path)
            self.armed = False

        def save_runtime_checkpoint(self, checkpoint: dict) -> None:
            if self.armed:
                raise RuntimeError("disk full")
            super().save_runtime_checkpoint(checkpoint)

    clock2 = FakeClock()
    bad_store = _BrokenStore(tmp_path / "broken.db")
    bad_store.init_schema()
    finally_stops: list[str] = []
    runtime2 = AgentRuntime(
        clock2,
        FakeTransport(),
        store=bad_store,
        process_inspector=_FakeInspector(ProcessSnapshot(55, "word.exe", None)),
        on_stop_enforcement=lambda: finally_stops.append("rolled_back"),
    )
    now = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)
    runtime2.time_tracker.sync_server_time(now)
    runtime2.apply_policy(_make_policy())
    runtime2.record_ui_presence(True)
    clock2.advance(5)
    runtime2.tick()
    bad_store.armed = True
    with pytest.raises(RuntimeError):
        runtime2.record_ui_presence(False)
    assert runtime2.agent_state == "stopping"
    assert finally_stops == ["rolled_back"]

def test_tick_blocks_renamed_app_updates_tray_status_and_heartbeat(tmp_path):
    store = LocalStateStore(tmp_path / "state.db")
    store.init_schema()
    exe_bytes = b"MZ-blocked-game-binary" * 50
    exe_hash = hashlib.sha256(exe_bytes).hexdigest()
    disguised = tmp_path / "hocbai.exe"
    disguised.write_bytes(exe_bytes)
    admin_id = UUID(ID)

    policy = _make_policy(
        weekday_sec=1800,
        app_rules=[AppRule(process_name="game.exe", executable_sha256=exe_hash, action="block", reason="Cam choi game trong gio hoc", set_by=admin_id)],
    )
    clock = FakeClock()
    now = datetime(2026, 12, 4, 9, 0, 0, tzinfo=timezone.utc)
    inspector = _FakeInspector(ProcessSnapshot(777, "hocbai.exe", disguised))
    runtime = AgentRuntime(
        clock,
        FakeTransport(),
        store=store,
        process_inspector=inspector,
        session_monitor=_FakeSession(),
    )
    runtime.time_tracker.sync_server_time(now)
    runtime.apply_policy(policy)
    runtime.record_ui_presence(True)

    clock.advance(2)
    runtime.tick()
    assert inspector.terminated == [777]

    tray = runtime.get_tray_status()
    assert tray.reason == "Cam choi game trong gio hoc"
    assert tray.set_by == admin_id
    assert tray.agent_state == "ready"
    assert tray.policy_id == policy.policy_id

    hb = runtime.build_heartbeat_input()
    assert hb.tray_visible is True
    assert hb.policy_version == policy.version
    assert hb.purge_generation == 0

    batch = store.dequeue_pending_batch()
    assert batch is not None
    assert any(it.event.type == EventType.BLOCKED_APP and it.event.subject == "hocbai.exe" for it in batch.items)

def test_tick_offline_expiry_7_days_triggers_fail_open_rollback(tmp_path):
    store = LocalStateStore(tmp_path / "state.db")
    store.init_schema()
    clock = FakeClock()
    stops: list[str] = []
    dns_updates: list[Policy] = []
    start = datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)
    policy = _make_policy(weekday_sec=60, effective_at=start)
    runtime = AgentRuntime(
        clock,
        FakeTransport(),
        store=store,
        workstation_locker=_FakeLocker(),
        on_policy_updated=dns_updates.append,
        on_stop_enforcement=lambda: stops.append("fail_open_rollback"),
    )
    runtime.time_tracker.sync_server_time(start)
    runtime.apply_policy(policy)
    runtime.record_ui_presence(True)
    assert len(dns_updates) == 1

    clock.advance(7 * 86400 + 1)
    runtime.record_ui_presence(True)
    res1 = runtime.tick()
    assert res1["expired_offline"] is True
    assert res1["enforced"] is False
    assert stops == ["fail_open_rollback"]

    clock.advance(2)
    runtime.record_ui_presence(True)
    res2 = runtime.tick()
    assert res2["expired_offline"] is True
    assert stops == ["fail_open_rollback"]

    fresh_policy = _make_policy(weekday_sec=1800, effective_at=start + timedelta(days=7))
    runtime.apply_policy(fresh_policy)
    assert len(dns_updates) == 2
    clock.advance(2)
    runtime.record_ui_presence(True)
    res3 = runtime.tick()
    assert res3["enforced"] is True


def test_ipc_framing_le_64kib_pipe_name_and_device_public_file(tmp_path):
    exact = b"a" * MAX_FRAME_BYTES
    framed = encode_frame(exact)
    assert len(framed) == 4 + MAX_FRAME_BYTES
    assert struct.unpack("<I", framed[:4])[0] == MAX_FRAME_BYTES
    assert decode_frame(framed) == exact

    with pytest.raises(ValueError):
        encode_frame(b"")
    with pytest.raises(ValueError):
        encode_frame(b"a" * (MAX_FRAME_BYTES + 1))
    with pytest.raises(ValueError):
        decode_frame(b"\x01\x00")
    with pytest.raises(ValueError):
        decode_frame(struct.pack("<I", 4) + b"ab")
    with pytest.raises(ValueError):
        decode_frame(struct.pack("<I", 2) + b"abcd")
    with pytest.raises(ValueError):
        decode_frame(struct.pack("<I", MAX_FRAME_BYTES + 1) + b"x")

    dev_id = UUID(ID)
    assert NamedPipeServer.pipe_name(dev_id, 2) == f"\\\\.\\pipe\\OGK.{dev_id}.2"
    with pytest.raises(ValueError):
        NamedPipeServer.pipe_name(dev_id, -1)
    with pytest.raises(ValueError):
        NamedPipeServer.pipe_name(dev_id, True)

    pub_file = write_device_public_file(tmp_path / "progdata" / "device_public.json", dev_id)
    data = json.loads(pub_file.read_text(encoding="utf-8"))
    assert data == {"schema_version": "1.0", "device_id": str(dev_id)}

def test_ipc_all_6_methods_and_default_report_range_in_policy_timezone():
    clock = FakeClock()
    runtime = AgentRuntime(clock, FakeTransport(), session_monitor=_FakeSession())

    runtime.time_tracker.sync_server_time(datetime(2026, 12, 4, 18, 0, 0, tzinfo=timezone.utc))
    raw_pol = deepcopy(EXAMPLES["Policy"])
    raw_pol["schedule"]["timezone"] = "Asia/Ho_Chi_Minh"
    raw_pol["effective_at"] = "2026-12-01T00:00:00Z"
    raw_pol["expires_at"] = "2026-12-10T00:00:00Z"
    runtime.apply_policy(Policy.model_validate(raw_pol))

    captured_ranges: list[ReportRange] = []
    captured_audits: list[tuple[str | None, int]] = []

    def on_child_req(req: ChildRequestInput) -> ChildRequest:
        return ChildRequest(**req.model_dump(), child_id=UUID(ID), device_id=UUID(ID), status="pending")

    def on_report(rr: ReportRange) -> ActivityReport:
        captured_ranges.append(rr)
        return ActivityReport.model_validate(EXAMPLES["ActivityReport"])

    def on_audit(cursor: str | None, limit: int) -> AuditPage:
        captured_audits.append((cursor, limit))
        return AuditPage.model_validate(EXAMPLES["AuditPage"])

    server = NamedPipeServer(runtime=runtime, on_child_request=on_child_req, on_report=on_report, on_audit=on_audit)

    r_ui = server.dispatch(IPCRequest(request_id=uuid4(), method="ui_presence", ui_visible=True))
    assert isinstance(r_ui.result, Done) and r_ui.result.completed is True

    r_status = server.dispatch(IPCRequest(request_id=uuid4(), method="status"))
    assert isinstance(r_status.result, TrayStatus) and r_status.result.agent_state == "ready"

    r_more = server.dispatch(IPCRequest(
        request_id=uuid4(),
        method="more_time",
        child_request=ChildRequestInput(request_id=uuid4(), kind="more_time", requested_sec=600),
    ))
    assert isinstance(r_more.result, ChildRequest) and r_more.result.requested_sec == 600

    r_wrong = server.dispatch(IPCRequest(
        request_id=uuid4(),
        method="wrong_block",
        child_request=ChildRequestInput(request_id=uuid4(), kind="wrong_block", domain="example.com"),
    ))
    assert isinstance(r_wrong.result, ChildRequest) and r_wrong.result.domain == "example.com"

    r_report = server.dispatch(IPCRequest(request_id=uuid4(), method="report"))
    assert isinstance(r_report.result, ActivityReport)
    assert captured_ranges == [ReportRange(start_day=date(2026, 12, 5), end_day=date(2026, 12, 5))]

    r_audit = server.dispatch(IPCRequest(request_id=uuid4(), method="audit", audit_cursor="cur-1", audit_limit=12))
    assert isinstance(r_audit.result, AuditPage)
    assert captured_audits == [("cur-1", 12)]

def test_ipc_rejects_unknown_method_json_spoofed_sid_and_unauthorized_os_peer():
    calls = 0

    def on_report(rr: ReportRange) -> ActivityReport:
        nonlocal calls
        calls += 1
        return ActivityReport.model_validate(EXAMPLES["ActivityReport"])

    server = NamedPipeServer(
        runtime=AgentRuntime(FakeClock(), FakeTransport()),
        expected_sid="S-1-5-21-child",
        expected_session_id=2,
        on_report=on_report,
    )
    child_peer = PipePeerIdentity(sid="S-1-5-21-child", session_id=2, is_admin=False)
    admin_peer = PipePeerIdentity(sid="S-1-5-32-544", session_id=2, is_admin=True)
    wrong_sid = PipePeerIdentity(sid="S-1-5-21-other", session_id=2, is_admin=False)
    wrong_session = PipePeerIdentity(sid="S-1-5-21-child", session_id=3, is_admin=False)
    bool_session = PipePeerIdentity(sid="S-1-5-21-child", session_id=True, is_admin=False)
    bad_admin_flag = PipePeerIdentity(sid="S-1-5-21-child", session_id=2, is_admin="yes")

    valid_raw = encode_frame(IPCRequest(request_id=uuid4(), method="report").model_dump_json().encode("utf-8"))
    for bad_peer in (wrong_sid, wrong_session, bool_session, bad_admin_flag):
        resp = IPCResponse.model_validate_json(decode_frame(server.handle_raw_frame(valid_raw, bad_peer)))
        assert resp.error is not None and resp.error.code == "UNAUTHORIZED_PEER"
    assert calls == 0

    ok_admin = IPCResponse.model_validate_json(decode_frame(server.handle_raw_frame(valid_raw, admin_peer)))
    assert ok_admin.result is not None and calls == 1

    for bad_payload in (
        {"schema_version": "1.0", "request_id": str(uuid4()), "method": "unlock"},
        {"schema_version": "1.0", "request_id": str(uuid4()), "method": "apply_policy"},
        {"schema_version": "1.0", "request_id": str(uuid4()), "method": "status", "sid": "S-1-5-21-child"},
        {"schema_version": "1.0", "request_id": str(uuid4()), "method": "status", "session_id": 2},
    ):
        raw = encode_frame(json.dumps(bad_payload).encode("utf-8"))
        resp = IPCResponse.model_validate_json(decode_frame(server.handle_raw_frame(raw, child_peer)))
        assert resp.error is not None and resp.error.code == "INVALID_REQUEST"
        assert str(resp.request_id) == bad_payload["request_id"]

def test_ipc_write_dedupe_and_conflict():
    calls = 0

    def on_child_req(req: ChildRequestInput) -> ChildRequest:
        nonlocal calls
        calls += 1
        return ChildRequest(**req.model_dump(), child_id=UUID(ID), device_id=UUID(ID), status="pending")

    server = NamedPipeServer(on_child_request=on_child_req)
    req_id = uuid4()
    child_req_id = uuid4()

    first = server.dispatch(IPCRequest(
        request_id=req_id,
        method="more_time",
        child_request=ChildRequestInput(request_id=child_req_id, kind="more_time", requested_sec=900),
    ))
    retry_same = server.dispatch(IPCRequest(
        request_id=req_id,
        method="more_time",
        child_request=ChildRequestInput(request_id=child_req_id, kind="more_time", requested_sec=900),
    ))
    assert calls == 1
    assert first.result == retry_same.result

    conflict = server.dispatch(IPCRequest(
        request_id=req_id,
        method="more_time",
        child_request=ChildRequestInput(request_id=child_req_id, kind="more_time", requested_sec=1200),
    ))
    assert calls == 1
    assert conflict.error is not None and conflict.error.code == "CONFLICT"

    conflict_by_child_id = server.dispatch(IPCRequest(
        request_id=uuid4(),
        method="wrong_block",
        child_request=ChildRequestInput(request_id=child_req_id, kind="wrong_block", domain="example.org"),
    ))
    assert calls == 1
    assert conflict_by_child_id.error is not None and conflict_by_child_id.error.code == "CONFLICT"

    conflict_new_child_id = server.dispatch(IPCRequest(
        request_id=req_id,
        method="more_time",
        child_request=ChildRequestInput(request_id=uuid4(), kind="more_time", requested_sec=900),
    ))
    assert calls == 1
    assert conflict_new_child_id.error is not None and conflict_new_child_id.error.code == "CONFLICT"

    req_id2 = uuid4()
    child_id2 = uuid4()
    second = server.dispatch(IPCRequest(
        request_id=req_id2,
        method="more_time",
        child_request=ChildRequestInput(request_id=child_id2, kind="more_time", requested_sec=1800),
    ))
    assert calls == 2 and second.result is not None
    cross_conflict = server.dispatch(IPCRequest(
        request_id=req_id,
        method="more_time",
        child_request=ChildRequestInput(request_id=child_id2, kind="more_time", requested_sec=900),
    ))
    assert calls == 2
    assert cross_conflict.error is not None and cross_conflict.error.code == "CONFLICT"


def test_serve_authenticated_session_frame_limits_and_cleanup():
    class _FakeAuth:
        def authenticate_peer(self, _pipe_handle):
            return PipePeerIdentity(sid="S-1-5-21-1001", session_id=1)

    class _FakePipe:
        def __init__(self, frames: list[bytes | Exception]) -> None:
            self.pipe_handle = 1
            self.frames = list(frames)
            self.sent: list[bytes] = []
            self.closed = False

        async def read_frame(self) -> bytes:
            item = self.frames.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

        async def write_frame(self, raw: bytes) -> None:
            self.sent.append(raw)

        def close(self) -> None:
            self.closed = True

    big_raw = struct.pack("<I", MAX_FRAME_BYTES + 1)
    pipe_in = _FakePipe([big_raw, BrokenPipeError("eof")])
    srv = NamedPipeServer(expected_sid="S-1-5-21-1001", expected_session_id=1, peer_authenticator=_FakeAuth())
    asyncio.run(srv.serve_authenticated_session(pipe_in))
    assert pipe_in.closed is True
    assert IPCResponse.model_validate_json(decode_frame(pipe_in.sent[0])).error.code == "FRAME_TOO_LARGE"

    req = IPCRequest(request_id=uuid4(), method="audit")
    pipe_out = _FakePipe([encode_frame(req.model_dump_json().encode("utf-8")), EOFError()])
    base_entry = deepcopy(EXAMPLES["AuditEntry"])
    rule_tpl = dict(EXAMPLES["Policy"]["app_rules"][0])
    rule_tpl["reason"] = "r" * 200
    base_entry["policy_after"] = {
        **base_entry["policy_after"],
        "app_rules": [
            {**rule_tpl, "process_name": f"app{i}.exe"}
            for i in range(20)
        ],
    }
    huge_items = [AuditEntry.model_validate({**base_entry, "audit_id": str(uuid4())}) for _ in range(15)]
    srv_out = NamedPipeServer(
        expected_sid="S-1-5-21-1001", expected_session_id=1, peer_authenticator=_FakeAuth(),
        on_audit=lambda _c, _l: AuditPage(items=huge_items, next_cursor=None),
    )
    asyncio.run(srv_out.serve_authenticated_session(pipe_out))
    assert pipe_out.closed is True
    assert IPCResponse.model_validate_json(decode_frame(pipe_out.sent[0])).error.code == "FRAME_TOO_LARGE"
