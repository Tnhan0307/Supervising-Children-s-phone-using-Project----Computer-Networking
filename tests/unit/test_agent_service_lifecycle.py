import asyncio
from datetime import datetime, timezone
import json
from pathlib import Path
import struct
import sys
import threading
import time
from types import SimpleNamespace
from uuid import UUID

import pytest

from agent.config import AgentConfig, DnsAdapterManager, ProcessSnapshot, SecretProtector
from agent.crypto import LocalSecretBox
from agent.ipc import NamedPipeServer
from agent.offline import LocalStateStore
from agent.orchestrator import AgentOrchestrator, DnsProxyController
from agent.runtime import AgentRuntime
import agent.service as service_mod
from agent.service import (
    ENROLL_HANDOFF_ENTROPY,
    SERVICE_NAME,
    AgentServiceRunner,
    OpenGuardKidsService,
    authorized_uninstall,
    configure_scm_recovery,
    install_service,
    load_device_secrets,
    main,
    start_service,
    uninstall_service,
)
from agent.transport import DeviceRevokedError, HttpDeviceTransport, TransportError
from agent.windows import (
    WindowsDPAPIProtector,
    WindowsNamedPipeListener,
    WindowsPipeSession,
)
from shared.models import DeviceCredentials, Done, Policy, SignedPolicy
from tests.fakes import FakeClock, FakeTransport
from tests.fixtures.examples import EXAMPLES, ID


class _FakeDnsProxy(DnsProxyController):
    def __init__(self, events: list[str] | None = None) -> None:
        self.started = False
        self.stopped = False
        self.policies: list[Policy] = []
        self.events = events if events is not None else []

    def start(self) -> None:
        self.started = True
        self.events.append("dns_proxy.start")

    def stop(self) -> None:
        self.stopped = True
        self.events.append("dns_proxy.stop")

    def update_policy(self, policy: Policy) -> None:
        self.policies.append(policy)
        self.events.append("dns_proxy.update_policy")

class _FakeDnsAdapter(DnsAdapterManager):
    def __init__(self, events: list[str] | None = None) -> None:
        self.snapshotted = False
        self.applied = False
        self.rolled_back = 0
        self.events = events if events is not None else []

    def snapshot_dns_config(self) -> None:
        self.snapshotted = True
        self.events.append("dns_adapter.snapshot")

    def apply_local_dns(self, host: str = "127.0.0.1") -> None:
        self.applied = True
        self.events.append("dns_adapter.apply")

    def rollback_dns_config(self) -> None:
        self.rolled_back += 1
        self.events.append("dns_adapter.rollback")


class _FakePipeListener:
    def __init__(self, on_start=None) -> None:
        self.started = False
        self.stopped = False
        self._on_start = on_start

    async def start(self) -> None:
        self.started = True
        if self._on_start is not None:
            self._on_start()

    async def stop(self) -> None:
        self.stopped = True


class _FakeProcessInspector:
    def get_foreground_process(self) -> ProcessSnapshot | None:
        return ProcessSnapshot(pid=101, process_name="study.exe", executable_path=Path(r"C:\Apps\study.exe"))

    def list_running_processes(self) -> list[ProcessSnapshot]:
        return []

    def terminate_process(self, pid: int) -> None:
        pass


class _ScopedProtector(SecretProtector):
    def __init__(self, tag: bytes) -> None:
        self.tag = tag

    def protect(self, plaintext: bytes) -> bytes:
        return self.tag + b":" + plaintext[::-1]

    def unprotect(self, ciphertext: bytes) -> bytes:
        prefix = self.tag + b":"
        if not ciphertext.startswith(prefix):
            raise ValueError("DPAPI scope mismatch")
        return ciphertext[len(prefix):][::-1]


def _make_config(tmp_path: Path) -> AgentConfig:
    return AgentConfig(
        public_origin="https://localhost:8443",
        server_cert_sha256="a" * 64,
        data_dir=tmp_path / "progdata",
    )


def _make_runner(tmp_path: Path, events: list[str] | None = None, on_listener_start=None,
                 startup_timeout: float = 10.0, with_policy: bool = True):
    cfg = _make_config(tmp_path)
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    store = LocalStateStore(cfg.db_path)
    store.init_schema()
    signed = SignedPolicy.model_validate(EXAMPLES["SignedPolicy"])
    if with_policy:
        store.save_policy(signed)
    clock = FakeClock()
    transport = FakeTransport(policies=[signed])
    runtime = AgentRuntime(
        clock, transport, store=store, process_inspector=_FakeProcessInspector(),
        device_id=signed.payload.device_id, child_id=signed.payload.child_id,
        wall_clock_fn=lambda: datetime(2026, 12, 6, 10, 0, tzinfo=timezone.utc),
    )
    runtime.time_tracker.sync_server_time(datetime(2026, 12, 6, 10, 0, tzinfo=timezone.utc))
    proxy = _FakeDnsProxy(events=events)
    adapter = _FakeDnsAdapter(events=events)
    ipc = NamedPipeServer(runtime=runtime)
    orch = AgentOrchestrator(
        runtime, transport, dns_proxy=proxy, dns_adapter=adapter, ipc_server=ipc,
        tick_interval_sec=0.02, heartbeat_interval_sec=60.0, outbox_interval_sec=60.0,
    )
    listener = _FakePipeListener(on_start=on_listener_start)
    runner = AgentServiceRunner(
        cfg, orch, pipe_listener=listener, startup_ui_timeout_sec=startup_timeout, poll_interval_sec=0.02,
    )
    return cfg, store, clock, runtime, orch, proxy, adapter, listener, runner


def test_startup_ui_timeout_stops_without_dns_activation(tmp_path):
    events: list[str] = []
    clock_holder: list[FakeClock] = []

    def _advance_past_timeout() -> None:
        clock_holder[0].advance(11)

    _, _, clock, runtime, _, proxy, adapter, listener, runner = _make_runner(
        tmp_path, events=events, on_listener_start=_advance_past_timeout, startup_timeout=10.0,
    )
    clock_holder.append(clock)

    result = runner.run()
    assert result == "ui_timeout"
    assert listener.started is True
    assert listener.stopped is True
    assert proxy.started is False
    assert adapter.applied is False
    assert runtime.agent_state == "stopping"
    assert "dns_proxy.start" not in events
    assert "dns_adapter.apply" not in events


def test_ui_visible_activates_dns_and_ui_loss_rolls_back_before_stopping_proxy(tmp_path):
    events: list[str] = []
    cfg, store, clock, runtime, orch, proxy, adapter, listener, runner = _make_runner(
        tmp_path, events=events, startup_timeout=10.0,
    )

    async def _scenario() -> str:
        task = asyncio.create_task(runner.run_async())
        deadline = time.monotonic() + 2.0
        while listener.stopped or not getattr(listener, "_started", False):
            if runtime.agent_state == "starting":
                break
            if time.monotonic() >= deadline:
                break
            await asyncio.sleep(0.005)
        runtime.record_ui_presence(True)
        deadline = time.monotonic() + 2.0
        while not (proxy.started and adapter.applied and runtime.usage_tracker.active_app_name == "study.exe"):
            if time.monotonic() >= deadline:
                break
            await asyncio.sleep(0.01)
        assert proxy.started is True
        assert adapter.applied is True
        assert runtime.usage_tracker.active_app_name == "study.exe"

        clock.advance(7)
        return await asyncio.wait_for(task, timeout=2.0)

    result = asyncio.run(_scenario())
    assert result == "ui_lost"
    assert listener.stopped is True
    assert runtime.agent_state == "stopping"
    assert orch._stopped is True
    assert "dns_adapter.rollback" in events and "dns_proxy.stop" in events
    assert events.index("dns_adapter.rollback") < events.index("dns_proxy.stop")
    assert cfg.db_path.exists()
    cp = store.load_runtime_checkpoint()
    assert cp["purge_generation"] == 0


def test_service_svc_do_run_and_svc_stop_shutdown_cleanup(tmp_path):
    statuses: list[tuple[str, int]] = []

    class _FakeServiceBackend:
        def report_status(self, state: str, exit_code: int = 0) -> None:
            statuses.append((state, exit_code))

    _, _, _, runtime, _, proxy, adapter, listener, runner = _make_runner(tmp_path)
    svc = OpenGuardKidsService(runner=runner, service_backend=_FakeServiceBackend())

    def _trigger_stop() -> None:
        deadline = time.monotonic() + 2.0
        while runner._loop is None and time.monotonic() < deadline:
            time.sleep(0.005)
        assert runner._loop is not None
        runner._loop.call_soon_threadsafe(runtime.record_ui_presence, True)
        deadline = time.monotonic() + 2.0
        while not adapter.applied and time.monotonic() < deadline:
            time.sleep(0.005)
        svc.SvcStop()

    t = threading.Thread(target=_trigger_stop)
    t.start()
    result = svc.SvcDoRun()
    t.join(timeout=2.0)

    assert result == "stopped"
    assert statuses == [("RUNNING", 0), ("STOP_PENDING", 0), ("STOPPED", 0)]
    assert listener.stopped is True
    assert proxy.stopped is True
    assert adapter.rolled_back >= 1

    statuses.clear()
    _, _, _, runtime2, _, _, adapter2, listener2, runner2 = _make_runner(tmp_path / "shutdown")
    svc2 = OpenGuardKidsService(runner=runner2, service_backend=_FakeServiceBackend())

    def _trigger_shutdown() -> None:
        deadline = time.monotonic() + 2.0
        while runner2._loop is None and time.monotonic() < deadline:
            time.sleep(0.005)
        assert runner2._loop is not None
        runner2._loop.call_soon_threadsafe(runtime2.record_ui_presence, True)
        deadline = time.monotonic() + 2.0
        while not adapter2.applied and time.monotonic() < deadline:
            time.sleep(0.005)
        svc2.SvcShutdown()

    t2 = threading.Thread(target=_trigger_shutdown)
    t2.start()
    assert svc2.SvcDoRun() == "stopped"
    t2.join(timeout=2.0)
    assert statuses == [("RUNNING", 0), ("STOP_PENDING", 0), ("STOPPED", 0)]
    assert listener2.stopped is True
    assert adapter2.rolled_back >= 1

    statuses.clear()

    def _boom_factory():
        raise RuntimeError("boom")

    svc3 = OpenGuardKidsService(runner_factory=_boom_factory, service_backend=_FakeServiceBackend())
    with pytest.raises(RuntimeError, match="boom"):
        svc3.SvcDoRun()
    assert statuses == [("RUNNING", 0), ("STOPPED", 1)]


def test_windows_pipe_session_framing_cancel_io_and_first_instance_flag():
    read_sizes: list[int] = []
    written: list[bytes] = []
    lifecycle: list[str] = []

    class _FakePipeBackend:
        def __init__(self, data: bytes) -> None:
            self.buf = bytearray(data)

        def read(self, handle, size: int) -> bytes:
            read_sizes.append(size)
            chunk = bytes(self.buf[:size])
            del self.buf[:size]
            return chunk

        def write(self, handle, data: bytes) -> None:
            written.append(data)

        def cancel_io(self, handle) -> None:
            lifecycle.append("cancel_io")

        def close(self, handle) -> None:
            lifecycle.append("close")

    payload = b'{"hello":"world"}'
    valid_frame = struct.pack("<I", len(payload)) + payload
    session = WindowsPipeSession(pipe_handle=123, pipe_backend=_FakePipeBackend(valid_frame))
    assert asyncio.run(session.read_frame()) == valid_frame
    asyncio.run(session.write_frame(valid_frame))
    assert written == [valid_frame]
    session.close()
    session.close()
    assert lifecycle == ["cancel_io", "close"]

    read_sizes.clear()
    oversize_header = struct.pack("<I", 65537) + b"x" * 100
    bad_session = WindowsPipeSession(pipe_handle=456, pipe_backend=_FakePipeBackend(oversize_header))
    with pytest.raises(ValueError):
        asyncio.run(bad_session.read_frame())
    assert read_sizes == [4]

    first_flags: list[bool] = []

    class _FakeListenerBackend:
        def accept_once(self, pipe_name: str, child_sid: str, mode: int, max_inst: int, is_first: bool):
            assert mode == 0x00000008
            first_flags.append(is_first)
            return None

    listener = WindowsNamedPipeListener(r"\\.\pipe\OGK.test", NamedPipeServer(), listener_backend=_FakeListenerBackend())
    assert listener._accept_once_sync() is None
    assert listener._accept_once_sync() is None
    assert first_flags == [True, False]


def test_dpapi_handoff_entropy_forces_reseal_to_service_scope(tmp_path):
    cfg = _make_config(tmp_path)
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    store = LocalStateStore(cfg.db_path)
    store.init_schema()

    seen_flags: list[int] = []

    class _Win32LikeDPAPI:
        def protect(self, data: bytes, description: str, entropy, flags: int) -> bytes:
            seen_flags.append(flags)
            ent = entropy or b""
            return bytes([len(ent)]) + ent + data[::-1]

        def unprotect(self, blob: bytes, entropy, flags: int) -> bytes:
            ent = entropy or b""
            stored_len = blob[0]
            stored_ent = blob[1:1 + stored_len]
            if stored_ent != ent:
                raise ValueError("DPAPI entropy mismatch")
            return blob[1 + stored_len:][::-1]

    backend = _Win32LikeDPAPI()
    enroll_prot = WindowsDPAPIProtector(local_machine=True, entropy=ENROLL_HANDOFF_ENTROPY, dpapi_backend=backend)
    service_prot = WindowsDPAPIProtector(local_machine=False, entropy=None, dpapi_backend=backend)
    fallback_prot = WindowsDPAPIProtector(local_machine=True, entropy=ENROLL_HANDOFF_ENTROPY, dpapi_backend=backend)

    enroll_box = LocalSecretBox(enroll_prot)
    for k, v in (("access_token", "tok-a"), ("refresh_token", "tok-r"), ("hmac_key", "ab" * 32), ("child_id", str(ID))):
        store.save_encrypted_secret(k, v, enroll_box)
    assert seen_flags == [0x05, 0x05, 0x05, 0x05]

    seen_flags.clear()
    loaded = load_device_secrets(store, service_prot, fallback_protector=fallback_prot)
    assert loaded == {"access_token": "tok-a", "refresh_token": "tok-r", "hmac_key": "ab" * 32, "child_id": str(ID), "policy_key_version": None}
    assert seen_flags == [0x01, 0x01, 0x01, 0x01]
    assert load_device_secrets(store, service_prot, fallback_protector=None) == loaded


def test_scm_install_recovery_start_and_uninstall_always_rolls_back_dns(tmp_path):
    cfg = _make_config(tmp_path)
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    cfg.device_public_path.write_text(json.dumps({"device_id": str(ID)}), encoding="utf-8")

    actions: list[tuple] = []

    class _FakeAcl:
        def ensure_programdata_acl(self, data_dir: Path) -> None:
            actions.append(("acl_dir", data_dir))

        def allow_public_file_read(self, file_path: Path) -> None:
            actions.append(("acl_pub", file_path))

    class _FakeScm:
        def __init__(self, fail_stop: bool = False) -> None:
            self.fail_stop = fail_stop

        def install_service(self, cls_name: str, name: str, display: str, desc: str) -> None:
            actions.append(("scm_install", name, display))

        def start_service(self, name: str) -> None:
            actions.append(("scm_start", name))

        def stop_service(self, name: str) -> None:
            actions.append(("scm_stop", name))
            if self.fail_stop:
                raise RuntimeError("service already stopped")

        def remove_service(self, name: str) -> None:
            actions.append(("scm_remove", name))

    class _FakeDnsMgr:
        def rollback_dns_config(self) -> None:
            actions.append(("dns_rollback",))

    sc_calls: list[list[str]] = []
    install_service(cfg, acl_manager=_FakeAcl(), scm_backend=_FakeScm(), runner=sc_calls.append)
    assert ("acl_dir", cfg.data_dir) in actions
    assert ("acl_pub", cfg.device_public_path) in actions
    assert ("scm_install", SERVICE_NAME, "OpenGuard Kids Agent") in actions
    assert sc_calls[0][:3] == ["sc.exe", "failure", SERVICE_NAME]
    assert sc_calls[1] == ["sc.exe", "failureflag", SERVICE_NAME, "1"]

    start_service(scm_backend=_FakeScm())
    assert ("scm_start", SERVICE_NAME) in actions

    uninstall_service(cfg, dns_manager=_FakeDnsMgr(), scm_backend=_FakeScm(fail_stop=True))
    assert ("scm_stop", SERVICE_NAME) in actions
    assert ("scm_remove", SERVICE_NAME) in actions
    assert ("dns_rollback",) in actions

    log_lines = [json.loads(line) for line in (cfg.data_dir / "audit_local.log").read_text(encoding="utf-8").splitlines()]
    assert [entry["action"] for entry in log_lines] == ["install_service", "uninstall_service"]

    sc_calls2: list[list[str]] = []
    configure_scm_recovery("CustomSvc", runner=sc_calls2.append)
    assert sc_calls2[0][:3] == ["sc.exe", "failure", "CustomSvc"]


def test_cli_six_subcommands_and_run_foreground_default_no_os_dns(tmp_path, monkeypatch):
    cfg = _make_config(tmp_path)
    monkeypatch.setenv("OGK_AGENT_DATA_DIR", str(cfg.data_dir))
    monkeypatch.setenv("OGK_SERVER_CERT_SHA256", "a" * 64)

    calls: list[tuple] = []

    class _DummyRunner:
        def run(self) -> str:
            calls.append(("runner.run",))
            return "stopped"

    def _fake_build(c, *, apply_os_dns: bool = True, startup_ui_timeout_sec: float = 10.0,
                    require_pin: bool = True, **kwargs):
        calls.append(("build", apply_os_dns, startup_ui_timeout_sec, require_pin))
        return _DummyRunner()

    class _FakeEnrollTransport:
        async def enroll(self, payload):
            calls.append(("enroll", payload.code, payload.display_name))
            cfg.device_public_path.write_text(json.dumps({"device_id": str(ID)}), encoding="utf-8")
            return DeviceCredentials(
                device_id=ID, child_id=UUID("11111111-1111-1111-1111-111111111111"),
                access_token="acc-1", refresh_token="ref-1", purge_generation=0,
            )

    monkeypatch.setattr("agent.service.build_service_runner", _fake_build)
    monkeypatch.setattr("agent.service.HttpDeviceTransport", lambda *a, **kw: _FakeEnrollTransport())
    monkeypatch.setattr("agent.service.WindowsDPAPIProtector", lambda **kw: _ScopedProtector(b"MACHINE"))
    monkeypatch.setattr("agent.service.install_service", lambda c: calls.append(("install", c.data_dir)))
    monkeypatch.setattr("agent.service.start_service", lambda: calls.append(("start",)))
    monkeypatch.setattr("agent.service.uninstall_service", lambda c: calls.append(("uninstall", c.data_dir)))

    class _FakeDns:
        def __init__(self, path) -> None:
            self.path = path

        def rollback_dns_config(self) -> None:
            calls.append(("rollback", self.path))

    monkeypatch.setattr("agent.service.WindowsDnsConfigManager", _FakeDns)
    monkeypatch.setattr("agent.service.WindowsDnsGuard", lambda: type("_G", (), {"disable_outbound_dns_guard": lambda self: None})())
    assert main(["run-foreground"]) == 0
    assert main(["run-foreground", "--apply-os-dns", "--ui-timeout", "5"]) == 0
    assert main(["install-service"]) == 0
    assert main(["start-service"]) == 0
    assert main(["uninstall-service"]) == 0
    assert main(["rollback-dns"]) == 0
    assert main(["enroll", "--code", "abcd1234", "--device-name", "KidPC", "--no-acl"]) == 0

    assert ("build", False, 10.0, True) in calls
    assert ("build", True, 5.0, True) in calls
    assert ("install", cfg.data_dir) in calls
    assert ("start",) in calls
    assert ("uninstall", cfg.data_dir) in calls
    assert ("rollback", cfg.dns_snapshot_path) in calls
    assert ("enroll", "ABCD1234", "KidPC") in calls
    monkeypatch.delenv("OGK_SERVER_CERT_SHA256", raising=False)
    with pytest.raises(ValueError, match="OGK_SERVER_CERT_SHA256"):
        main(["enroll", "--code", "abcd1234", "--device-name", "KidPC", "--no-acl"])
    store = LocalStateStore(cfg.db_path)
    box = LocalSecretBox(_ScopedProtector(b"MACHINE"))
    assert store.load_encrypted_secret("child_id", box) == "11111111-1111-1111-1111-111111111111"
    for mod_name in ("win32service", "win32serviceutil", "win32pipe", "win32file", "psutil"):
        assert mod_name not in sys.modules


def test_authorized_uninstall_auth_headers_and_cleanup(tmp_path, monkeypatch):
    cfg = _make_config(tmp_path)
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    cfg.db_path.write_bytes(b"sqlite-data")
    cfg.device_public_path.write_text(json.dumps({"device_id": str(ID)}), encoding="utf-8")
    cfg.dns_snapshot_path.write_text("{}", encoding="utf-8")

    seen, actions, csrf_tok = [], [], "c" * 32
    tr = HttpDeviceTransport(cfg)

    def fake_send(method, path, headers, body):
        seen.append({"path": path, "headers": {k.lower(): v for k, v in headers.items()}, "body": body})
        if path == "/api/v1/auth/login":
            if json.loads(body.decode("utf-8"))["password"] != "StrongPass123!":
                return 401, {}, b'{"error":{"code":"UNAUTHORIZED","message":"bad password"}}'
            payload = json.dumps({
                "schema_version": "1.0",
                "principal": {"actor_id": ID, "parent_id": ID, "role": "parent", "child_ids": [ID]},
                "expires_at": "2026-12-30T12:00:00Z", "csrf_token": csrf_tok,
            }).encode("utf-8")
            return 200, {"set-cookie": "ogk_session=; Max-Age=0\nogk_session=sess-abc123; HttpOnly"}, payload
        return 200, {}, Done(completed=True).model_dump_json().encode("utf-8")

    monkeypatch.setattr(tr, "_send_once_sync", fake_send)
    scm = SimpleNamespace(stop_service=lambda _: actions.append("scm.stop"), remove_service=lambda _: actions.append("scm.remove"))
    dns = SimpleNamespace(rollback_dns_config=lambda: actions.append("dns.rollback"))
    guard = SimpleNamespace(disable_outbound_dns_guard=lambda: actions.append("guard.disable"))

    with pytest.raises(TransportError) as exc_info:
        authorized_uninstall(cfg, username="parent@lab.local", password="wrong-password", transport=tr, dns_manager=dns, scm_backend=scm, dns_guard=guard)
    assert exc_info.value.status_code == 401 and actions == [] and cfg.db_path.exists()

    seen.clear()
    res = authorized_uninstall(cfg, username="parent@lab.local", password="StrongPass123!", transport=tr, dns_manager=dns, scm_backend=scm, dns_guard=guard)
    assert res == {"revoked": True, "uninstalled": True, "device_id": str(ID)}
    assert [r["path"] for r in seen] == ["/api/v1/auth/login", f"/api/v1/devices/{ID}/revoke", "/api/v1/auth/logout"]
    rev = seen[1]["headers"]
    assert rev["cookie"] == "ogk_session=sess-abc123" and rev["x-csrf-token"] == csrf_tok and rev["origin"] == f"https://{tr._netloc}"
    assert UUID(rev["idempotency-key"])
    assert actions == ["scm.stop", "scm.remove", "guard.disable", "dns.rollback"]
    assert not cfg.db_path.exists() and not cfg.device_public_path.exists() and not cfg.dns_snapshot_path.exists()
    audit_text = (cfg.data_dir / "audit_local.log").read_text(encoding="utf-8")
    assert "StrongPass123!" not in audit_text and "sess-abc123" not in audit_text
    assert [json.loads(line)["action"] for line in audit_text.splitlines()] == ["uninstall_service", "authorized_uninstall"]


def test_cli_rollback_dns_disables_guard_before_dns_rollback(tmp_path, monkeypatch):
    order: list[str] = []
    cfg = _make_config(tmp_path / "cli_lifo")
    monkeypatch.setattr(AgentConfig, "from_env", classmethod(lambda cls, require_pin=False: cfg))
    monkeypatch.setattr(
        service_mod, "WindowsDnsGuard",
        lambda: SimpleNamespace(disable_outbound_dns_guard=lambda: order.append("guard.disable")),
    )
    monkeypatch.setattr(
        service_mod, "WindowsDnsConfigManager",
        lambda _p: SimpleNamespace(rollback_dns_config=lambda: order.append("dns.rollback")),
    )
    assert main(["rollback-dns"]) == 0
    assert order == ["guard.disable", "dns.rollback"]

    async def revoke_start():
        raise DeviceRevokedError("revoked", status_code=410, error_code="DEVICE_REVOKED")

    stopped: list[str] = []

    async def fake_stop():
        stopped.append("stop")

    fake_rt = SimpleNamespace(clock=FakeClock(), tray_visible=True, agent_state="ready", stop_when_ui_unavailable=lambda: None)
    fake_orch = SimpleNamespace(runtime=fake_rt, ipc_server=None, _loop=None, _stopped=False, _revoked=True, start=revoke_start, stop=fake_stop)
    runner = AgentServiceRunner(cfg, fake_orch, startup_ui_timeout_sec=1.0, poll_interval_sec=0.01)
    assert runner.run() == "revoked" and stopped == ["stop"]

    with pytest.raises(PermissionError):
        authorized_uninstall(cfg, username="parent@lab.local", password="StrongPass123!", is_admin_fn=lambda: False)

    orig_auth_uninstall = service_mod.authorized_uninstall
    seen_cli: list[dict] = []
    monkeypatch.setattr(service_mod, "authorized_uninstall", lambda c, **kw: seen_cli.append(kw) or {"revoked": True, "uninstalled": True})
    assert main(["authorized-uninstall", "--username", "parent@lab.local"]) == 0
    assert seen_cli and seen_cli[0]["username"] == "parent@lab.local" and seen_cli[0]["require_pin"] is True

    logged_out: list[str] = []
    tr_role = HttpDeviceTransport(cfg)

    def fake_wrong_role(method, path, headers, body):
        if path == "/api/v1/auth/login":
            payload = json.dumps({
                "schema_version": "1.0",
                "principal": {"actor_id": ID, "parent_id": ID, "role": "child-view", "child_ids": [ID]},
                "expires_at": "2026-12-30T12:00:00Z", "csrf_token": "c" * 32,
            }).encode("utf-8")
            return 200, {"set-cookie": "ogk_session=child-sess; HttpOnly"}, payload
        if path == "/api/v1/auth/logout":
            logged_out.append(path)
        return 200, {}, Done(completed=True).model_dump_json().encode("utf-8")

    monkeypatch.setattr(tr_role, "_send_once_sync", fake_wrong_role)
    cfg.device_public_path.parent.mkdir(parents=True, exist_ok=True)
    cfg.device_public_path.write_text(json.dumps({"device_id": str(ID)}), encoding="utf-8")
    with pytest.raises(TransportError) as role_exc:
        orig_auth_uninstall(cfg, username="child@lab.local", password="StrongPass123!", transport=tr_role, is_admin_fn=lambda: True)
    assert role_exc.value.status_code == 403 and logged_out == ["/api/v1/auth/logout"]

    monkeypatch.delenv("OGK_HEARTBEAT_INTERVAL_SEC", raising=False)
    assert service_mod._env_positive_float("OGK_HEARTBEAT_INTERVAL_SEC", 60.0) == 60.0
    monkeypatch.setenv("OGK_HEARTBEAT_INTERVAL_SEC", "5")
    assert service_mod._env_positive_float("OGK_HEARTBEAT_INTERVAL_SEC", 60.0) == 5.0
