import argparse
import asyncio
from datetime import datetime, timezone
import getpass
import hashlib
import inspect
import json
import math
import os
from pathlib import Path
import platform
import socket
import subprocess
import sys
from uuid import UUID

from agent.config import AgentConfig, SecretProtector
from agent.crypto import LocalSecretBox, PolicyKeyRing, PolicyVerifier
from agent.ipc import NamedPipeServer
from agent.offline import LocalStateStore
from agent.orchestrator import AgentOrchestrator, DnsProxyController
from agent.runtime import AgentRuntime, SystemMonotonicClock
from agent.transport import CommandWebSocketClient, DeviceRevokedError, HttpDeviceTransport
from agent.windows import (
    LocalDnsProxyController,
    WindowsAclManager,
    WindowsDPAPIProtector,
    WindowsDnsConfigManager,
    WindowsDnsGuard,
    WindowsNamedPipeListener,
    WindowsPipeSecurity,
    WindowsProcessInspector,
    WindowsScmBackend,
    WindowsSessionMonitor,
    WindowsWorkstationLocker,
    is_process_admin,
    resolve_session_user_sid,
)
from shared.models import DeviceCredentials, EnrollmentInput

SERVICE_NAME = "OpenGuardKidsAgent"
SERVICE_DISPLAY_NAME = "OpenGuard Kids Agent"
ENROLL_HANDOFF_ENTROPY = b"OpenGuardKids-Enroll-Handoff-v1"

def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes"}

def _env_positive_float(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    val = float(raw)
    if not math.isfinite(val) or val <= 0:
        raise ValueError(f"{name} phải là số dương hữu hạn")
    return val

def _load_default_dns_proxy(config: AgentConfig) -> DnsProxyController | None:
    try:
        import agent.dns as dns_mod

        factory = getattr(dns_mod, "create_dns_proxy_controller", None)
        if callable(factory):
            return factory(config)
        if getattr(dns_mod, "FilteringDNS", None) is not None:
            return LocalDnsProxyController.from_config(config)
        return None
    except (ImportError, NotImplementedError, AttributeError):
        return None

def _append_local_audit_log(data_dir: Path, action: str, detail: str = "") -> Path:
    data_dir.mkdir(parents=True, exist_ok=True)
    log_path = data_dir / "audit_local.log"
    entry = {
        "ts": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "action": action,
        "detail": detail,
    }
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return log_path

def _read_device_id(device_public_path: Path) -> UUID:
    if not device_public_path.exists():
        raise ValueError(f"Thiếu tệp {device_public_path}; hãy chạy lệnh enroll trước")
    data = json.loads(device_public_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("device_id"), str):
        raise ValueError("device_public.json không hợp lệ")
    return UUID(data["device_id"])

def _default_machine_fingerprint() -> str:
    raw = f"{socket.gethostname()}|{platform.platform()}|{platform.machine()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()

def load_device_secrets(store: LocalStateStore, protector: SecretProtector,
                        fallback_protector: SecretProtector | None = None) -> dict[str, str | None]:
    primary_box = LocalSecretBox(protector)
    fallback_box = LocalSecretBox(fallback_protector) if fallback_protector is not None else None
    result: dict[str, str | None] = {}
    for key in ("access_token", "refresh_token", "hmac_key", "child_id", "policy_key_version"):
        try:
            result[key] = store.load_encrypted_secret(key, primary_box)
        except Exception:
            if fallback_box is None:
                raise
            value = store.load_encrypted_secret(key, fallback_box)
            if value is not None:
                store.save_encrypted_secret(key, value, primary_box)
            result[key] = value
    return result


class AgentServiceRunner:
    """Quản lý khởi động cổng UI 10s, vòng đời Orchestrator và dọn dẹp an toàn."""
    def __init__(self, config: AgentConfig, orchestrator: AgentOrchestrator, pipe_listener=None,
                 startup_ui_timeout_sec: float = 10.0, poll_interval_sec: float = 0.05) -> None:
        for name, val in (("startup_ui_timeout_sec", startup_ui_timeout_sec), ("poll_interval_sec", poll_interval_sec)):
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val) or val <= 0:
                raise ValueError(f"{name} phải lớn hơn 0")
        self.config = config
        self.orchestrator = orchestrator
        self.pipe_listener = pipe_listener
        self.startup_ui_timeout_sec = float(startup_ui_timeout_sec)
        self.poll_interval_sec = float(poll_interval_sec)
        self._stop_requested = False
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop_event: asyncio.Event | None = None

    def request_stop(self) -> None:
        self._stop_requested = True
        if self._loop is not None and self._stop_event is not None and not self._loop.is_closed():
            try:
                self._loop.call_soon_threadsafe(self._stop_event.set)
            except RuntimeError:
                pass

    async def _call_listener(self, method_name: str) -> None:
        if self.pipe_listener is None:
            return
        fn = getattr(self.pipe_listener, method_name, None)
        if fn is None:
            return
        res = fn()
        if inspect.isawaitable(res):
            await res

    async def _wait_tick(self) -> None:
        assert self._stop_event is not None
        try:
            await asyncio.wait_for(self._stop_event.wait(), timeout=self.poll_interval_sec)
        except TimeoutError:
            pass

    async def run_async(self) -> str:
        running_loop = asyncio.get_running_loop()
        self._loop = running_loop
        self._stop_event = asyncio.Event()
        if self._stop_requested:
            self._stop_event.set()
        self.orchestrator._loop = running_loop
        if self.orchestrator.ipc_server is not None:
            self.orchestrator.bind_ipc_server(self.orchestrator.ipc_server, loop=running_loop)

        runtime = self.orchestrator.runtime
        start_mono = float(runtime.clock.monotonic_sec())
        try:
            await self._call_listener("start")
            while not self._stop_requested and not runtime.tray_visible and runtime.agent_state != "stopping":
                if float(runtime.clock.monotonic_sec()) - start_mono >= self.startup_ui_timeout_sec:
                    runtime.stop_when_ui_unavailable()
                    return "ui_timeout"
                await self._wait_tick()

            if self._stop_requested:
                runtime.stop_when_ui_unavailable()
                return "stopped"
            if runtime.agent_state == "stopping":
                return "ui_lost"

            try:
                await self.orchestrator.start()
            except DeviceRevokedError:
                return "revoked"
            while not self._stop_requested and not self.orchestrator._stopped and runtime.agent_state != "stopping":
                await self._wait_tick()

            if self.orchestrator._revoked:
                return "revoked"
            if runtime.agent_state == "stopping" and not self._stop_requested:
                return "ui_lost"
            return "stopped"
        finally:
            try:
                await self._call_listener("stop")
            except Exception:
                pass
            await self.orchestrator.stop()

    def run(self) -> str:
        return asyncio.run(self.run_async())


def build_service_runner(config: AgentConfig, *, apply_os_dns: bool = True,
                         dns_proxy: DnsProxyController | None = None,
                         startup_ui_timeout_sec: float = 10.0,
                         protector: SecretProtector | None = None,
                         fallback_protector: SecretProtector | None = None,
                         require_pin: bool = True,
                         enable_dns_guard: bool = False) -> AgentServiceRunner:
    store = LocalStateStore(config.db_path)
    store.init_schema()
    device_id = _read_device_id(config.device_public_path)

    primary_protector = protector or WindowsDPAPIProtector(local_machine=False)
    fb_protector = (
        fallback_protector
        if fallback_protector is not None
        else WindowsDPAPIProtector(local_machine=True, entropy=ENROLL_HANDOFF_ENTROPY)
    )
    secrets = load_device_secrets(store, primary_protector, fallback_protector=fb_protector)
    secret_box = LocalSecretBox(primary_protector)

    keyring = PolicyKeyRing.from_config(config)
    if secrets["hmac_key"]:
        keyring.set_key(secrets['policy_key_version'] or config.policy_key_version, secrets["hmac_key"])
    verifier = PolicyVerifier(keyring)

    child_id = UUID(secrets["child_id"]) if secrets["child_id"] else None
    transport = HttpDeviceTransport(
        config, store=store, secret_box=secret_box,
        access_token=secrets["access_token"], refresh_token=secrets["refresh_token"],
        device_id=device_id, require_pin=require_pin,
    )
    ws_client = CommandWebSocketClient(transport, device_id, on_command=None) if secrets["access_token"] else None

    session_monitor = WindowsSessionMonitor()
    process_inspector = WindowsProcessInspector()
    locker = WindowsWorkstationLocker(session_monitor=session_monitor)
    runtime = AgentRuntime(
        SystemMonotonicClock(), transport, store=store, verifier=verifier,
        process_inspector=process_inspector, session_monitor=session_monitor,
        workstation_locker=locker, device_id=device_id, child_id=child_id,
    )

    session_id = session_monitor.get_active_console_session_id()
    child_sid = resolve_session_user_sid(session_id) if session_id is not None else "S-1-5-32-545"
    expected_sid = child_sid if child_sid != "S-1-5-32-545" else None
    pipe_security = WindowsPipeSecurity()
    ipc_server = NamedPipeServer(
        runtime=runtime, expected_sid=expected_sid, expected_session_id=session_id,
        peer_authenticator=pipe_security,
    )
    active_dns_proxy = dns_proxy if dns_proxy is not None else _load_default_dns_proxy(config)
    dns_guard = WindowsDnsGuard(allowed_remote_ips=config.upstream_dns) if enable_dns_guard else None
    dns_adapter = (
        WindowsDnsConfigManager(config.dns_snapshot_path, dns_guard=dns_guard)
        if (apply_os_dns and active_dns_proxy is not None)
        else None
    )
    orchestrator = AgentOrchestrator(
        runtime, transport, ws_client=ws_client, dns_proxy=active_dns_proxy,
        dns_adapter=dns_adapter, ipc_server=ipc_server, dns_bind_host=config.dns_bind_host,
        heartbeat_interval_sec=_env_positive_float("OGK_HEARTBEAT_INTERVAL_SEC", 60.0),
    )

    pipe_listener = None
    if session_id is not None:
        pipe_name = NamedPipeServer.pipe_name(device_id, session_id)
        pipe_listener = WindowsNamedPipeListener(
            pipe_name, ipc_server, pipe_security=pipe_security, child_sid=child_sid,
        )
    return AgentServiceRunner(
        config, orchestrator, pipe_listener=pipe_listener, startup_ui_timeout_sec=startup_ui_timeout_sec,
    )

async def enroll_device(config: AgentConfig, code: str, display_name: str, *,
                        fingerprint_sha256: str | None = None, apply_acl: bool = True,
                        acl_manager=None, protector: SecretProtector | None = None,
                        transport=None, require_pin: bool = True) -> DeviceCredentials:
    config.data_dir.mkdir(parents=True, exist_ok=True)
    acl = acl_manager or WindowsAclManager()
    if apply_acl:
        acl.ensure_programdata_acl(config.data_dir)
    store = LocalStateStore(config.db_path)
    store.init_schema()

    active_protector = protector or WindowsDPAPIProtector(local_machine=True, entropy=ENROLL_HANDOFF_ENTROPY)
    secret_box = LocalSecretBox(active_protector)
    active_transport = transport or HttpDeviceTransport(
        config, store=store, secret_box=secret_box, require_pin=require_pin,
    )
    fp = fingerprint_sha256 or _default_machine_fingerprint()
    creds = await active_transport.enroll(
        EnrollmentInput(code=code.strip().upper(), fingerprint_sha256=fp, display_name=display_name.strip()),
    )
    store.save_encrypted_secret("child_id", str(creds.child_id), secret_box)
    if apply_acl and config.device_public_path.exists():
        acl.allow_public_file_read(config.device_public_path)
    _append_local_audit_log(config.data_dir, "enroll", f"device_id={creds.device_id}")
    return creds

def configure_scm_recovery(service_name: str = SERVICE_NAME, runner=None) -> None:
    run_fn = runner or (lambda args: subprocess.run(args, check=True, capture_output=True, text=True))
    run_fn([
        "sc.exe", "failure", service_name, "reset=", "86400",
        "actions=", "restart/5000/restart/15000//0",
    ])
    run_fn(["sc.exe", "failureflag", service_name, "1"])

class OpenGuardKidsService:
    _svc_name_ = SERVICE_NAME
    _svc_display_name_ = SERVICE_DISPLAY_NAME
    _svc_description_ = "OpenGuard Kids transparent supervision agent (LocalSystem)"

    def __init__(self, runner: AgentServiceRunner | None = None, runner_factory=None, service_backend=None) -> None:
        self._runner = runner
        self._runner_factory = runner_factory
        self._backend = service_backend
        self._stop_requested = False

    def SvcDoRun(self) -> str:
        if self._backend is not None:
            self._backend.report_status("RUNNING")
        try:
            if self._stop_requested:
                result = "stopped"
            else:
                if self._runner is None:
                    if self._runner_factory is not None:
                        self._runner = self._runner_factory()
                    else:
                        self._runner = build_service_runner(
                            AgentConfig.from_env(require_pin=True), apply_os_dns=True, require_pin=True,
                            enable_dns_guard=_env_flag("OGK_ENABLE_DNS_GUARD"),
                        )
                if self._stop_requested:
                    self._runner.request_stop()
                result = self._runner.run()
        except Exception:
            if self._backend is not None:
                self._backend.report_status("STOPPED", exit_code=1)
            raise
        if self._backend is not None:
            self._backend.report_status("STOPPED", exit_code=0)
        return result

    def SvcStop(self) -> None:
        self._stop_requested = True
        if self._backend is not None:
            self._backend.report_status("STOP_PENDING")
        if self._runner is not None:
            self._runner.request_stop()

    def SvcShutdown(self) -> None:
        self.SvcStop()


def install_service(config: AgentConfig | None = None, acl_manager=None, scm_backend=None, runner=None) -> None:
    cfg = config or AgentConfig.from_env()
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    acl = acl_manager or WindowsAclManager()
    acl.ensure_programdata_acl(cfg.data_dir)
    if cfg.device_public_path.exists():
        acl.allow_public_file_read(cfg.device_public_path)

    scm = scm_backend or WindowsScmBackend()
    scm.install_service(
        "agent.windows.Win32OpenGuardKidsService",
        SERVICE_NAME,
        SERVICE_DISPLAY_NAME,
        "OpenGuard Kids transparent supervision agent (LocalSystem)",
    )
    configure_scm_recovery(SERVICE_NAME, runner=runner)
    _append_local_audit_log(cfg.data_dir, "install_service", SERVICE_NAME)

def start_service(service_name: str = SERVICE_NAME, scm_backend=None) -> None:
    (scm_backend or WindowsScmBackend()).start_service(service_name)

def uninstall_service(config: AgentConfig | None = None, dns_manager=None, scm_backend=None, dns_guard=None) -> None:
    cfg = config or AgentConfig.from_env()
    scm = scm_backend or WindowsScmBackend()
    try:
        try:
            scm.stop_service(SERVICE_NAME)
        except Exception:
            pass
        scm.remove_service(SERVICE_NAME)
    finally:
        try:
            if dns_manager is not None:
                try:
                    if dns_guard is not None:
                        dns_guard.disable_outbound_dns_guard()
                finally:
                    dns_manager.rollback_dns_config()
            else:
                WindowsDnsConfigManager(cfg.dns_snapshot_path, dns_guard=dns_guard or WindowsDnsGuard()).rollback_dns_config()
        finally:
            _append_local_audit_log(cfg.data_dir, "uninstall_service", SERVICE_NAME)

def authorized_uninstall(config: AgentConfig | None = None, *, username: str | None = None,
                         password: str | None = None, device_id: UUID | None = None,
                         transport=None, dns_manager=None, scm_backend=None, dns_guard=None,
                         require_pin: bool = True, input_fn=None, password_fn=None,
                         is_admin_fn=None) -> dict:
    """Xác thực phụ huynh, thu hồi thiết bị phía server."""
    cfg = config or AgentConfig.from_env(require_pin=require_pin)
    admin_check = is_admin_fn if is_admin_fn is not None else (is_process_admin if scm_backend is None and dns_manager is None else None)
    if admin_check is not None and not admin_check():
        raise PermissionError("Cần chạy PowerShell bằng quyền Administrator để gỡ cài đặt")

    dev_id = device_id if device_id is not None else _read_device_id(cfg.device_public_path)
    raw_user = username if username is not None else (input_fn or input)("Tài khoản phụ huynh: ")
    raw_pass = password if password is not None else (password_fn or getpass.getpass)("Mật khẩu phụ huynh: ")
    clean_user = raw_user.strip() if isinstance(raw_user, str) else ""
    if not clean_user or not isinstance(raw_pass, str) or not raw_pass:
        raise ValueError("Cần nhập đầy đủ tài khoản và mật khẩu phụ huynh")

    active_transport = transport or HttpDeviceTransport(cfg, require_pin=require_pin)
    res = active_transport.revoke_device_as_parent(dev_id, clean_user, raw_pass)
    done = asyncio.run(res) if inspect.isawaitable(res) else res
    if not getattr(done, "completed", False):
        raise RuntimeError("Server chưa xác nhận thu hồi thiết bị")

    uninstall_service(cfg, dns_manager=dns_manager, scm_backend=scm_backend, dns_guard=dns_guard)
    for target in (
        cfg.db_path,
        cfg.db_path.with_name(cfg.db_path.name + "-wal"),
        cfg.db_path.with_name(cfg.db_path.name + "-shm"),
        cfg.device_public_path,
        cfg.dns_snapshot_path,
    ):
        try:
            target.unlink(missing_ok=True)
        except OSError:
            pass
    _append_local_audit_log(cfg.data_dir, "authorized_uninstall", f"device_id={dev_id} actor={clean_user}")
    return {"revoked": True, "uninstalled": True, "device_id": str(dev_id)}

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m agent.service")
    sub = parser.add_subparsers(dest="command", required=True)

    p_enroll = sub.add_parser("enroll", help="Đăng ký thiết bị bằng mã 8 ký tự từ Dashboard")
    p_enroll.add_argument("--code", required=True)
    p_enroll.add_argument("--device-name", default=socket.gethostname())
    p_enroll.add_argument("--fingerprint", default=None)
    p_enroll.add_argument("--no-acl", action="store_true")
    p_enroll.add_argument("--require-pin", action="store_true", default=True)

    p_fg = sub.add_parser("run-foreground", help="Chạy trực tiếp để test/harness (mặc định không đổi DNS)")
    p_fg.add_argument("--apply-os-dns", action="store_true")
    p_fg.add_argument("--enable-dns-guard", action="store_true")
    p_fg.add_argument("--ui-timeout", type=float, default=10.0)
    p_fg.add_argument("--require-pin", action="store_true", default=True)

    sub.add_parser("install-service", help="Khóa ACL, đăng ký service LocalSystem và cấu hình SCM Recovery")
    sub.add_parser("start-service", help="Khởi động Windows Service")
    sub.add_parser("uninstall-service", help="Dừng, gỡ Windows Service và hoàn nguyên DNS")
    p_auth_un = sub.add_parser("authorized-uninstall", help="Xác thực phụ huynh, thu hồi thiết bị, gỡ dịch vụ và dọn dữ liệu")
    p_auth_un.add_argument("--username", default=None)
    p_auth_un.add_argument("--require-pin", action="store_true", default=True)
    sub.add_parser("rollback-dns", help="Khôi phục khẩn cấp DNS về bản gốc")

    args = parser.parse_args(argv)
    if args.command == "enroll":
        cfg = AgentConfig.from_env(require_pin=args.require_pin)
        asyncio.run(enroll_device(
            cfg, args.code, args.device_name,
            fingerprint_sha256=args.fingerprint, apply_acl=not args.no_acl, require_pin=args.require_pin,
        ))
        return 0
    if args.command == "run-foreground":
        cfg = AgentConfig.from_env(require_pin=args.require_pin)
        runner = build_service_runner(
            cfg, apply_os_dns=args.apply_os_dns, startup_ui_timeout_sec=args.ui_timeout,
            require_pin=args.require_pin, enable_dns_guard=args.enable_dns_guard,
        )
        runner.run()
        return 0
    if args.command == "install-service":
        install_service(AgentConfig.from_env())
        return 0
    if args.command == "start-service":
        start_service()
        return 0
    if args.command == "uninstall-service":
        uninstall_service(AgentConfig.from_env())
        return 0
    if args.command == "authorized-uninstall":
        cfg = AgentConfig.from_env(require_pin=args.require_pin)
        authorized_uninstall(cfg, username=args.username, require_pin=args.require_pin)
        return 0
    if args.command == "rollback-dns":
        cfg = AgentConfig.from_env()
        try:
            WindowsDnsGuard().disable_outbound_dns_guard()
        finally:
            WindowsDnsConfigManager(cfg.dns_snapshot_path).rollback_dns_config()
        return 0
    return 1

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
