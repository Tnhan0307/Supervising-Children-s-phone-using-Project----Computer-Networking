import argparse
import asyncio
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import shutil
import ssl
import subprocess
import tempfile
import threading
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from agent.config import (
    AgentConfig,
    DnsAdapterManager,
    PipePeerIdentity,
    ProcessInspector,
    ProcessSnapshot,
    SecretProtector,
    SessionMonitor,
    WorkstationLocker,
)
from agent.crypto import LocalSecretBox, PolicyKeyRing, PolicyVerifier
from agent.ipc import NamedPipeServer, decode_frame, encode_frame
from agent.offline import LocalStateStore
from agent.orchestrator import AgentOrchestrator, DnsProxyController
from agent.runtime import AgentRuntime
from agent.service import AgentServiceRunner, enroll_device
from agent.transport import HttpDeviceTransport
from shared.models import (
    ActivityReport,
    AuditPage,
    BatchReceipt,
    ChildRequest,
    ChildRequestInput,
    Command,
    CommandAck,
    CommandKind,
    DeletionAck,
    Device,
    DeviceCredentials,
    Done,
    EnrollmentInput,
    EventBatch,
    EventReceipt,
    HeartbeatInput,
    HeartbeatOutput,
    IPCRequest,
    IPCResponse,
    Policy,
    ReportRange,
    SignedPolicy,
)
from shared.signing import canonical_policy_bytes
from tests.fakes import FakeClock
from tests.fixtures.examples import EXAMPLES, ID


def _find_openssl() -> str:
    found = shutil.which("openssl")
    if found:
        return found
    for candidate in (
        r"C:\Program Files\Git\usr\bin\openssl.exe",
        r"C:\Program Files\Git\mingw64\bin\openssl.exe",
        r"C:\msys64\ucrt64\bin\openssl.exe",
    ):
        if Path(candidate).exists():
            return candidate
    raise RuntimeError("Không tìm thấy openssl.exe (hãy cài Git for Windows hoặc thêm openssl vào PATH)")

def generate_self_signed_cert(cert_dir: Path, prefix: str = "harness") -> tuple[Path, Path, str]:
    openssl = _find_openssl()
    cert_dir.mkdir(parents=True, exist_ok=True)
    cert_path = cert_dir / f"{prefix}.pem"
    key_path = cert_dir / f"{prefix}.key"
    subprocess.run(
        [
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key_path), "-out", str(cert_path),
            "-days", "1", "-subj", "/CN=127.0.0.1",
            "-addext", "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    der = ssl.PEM_cert_to_DER_cert(cert_path.read_text(encoding="utf-8"))
    pin = hashlib.sha256(der).hexdigest().lower()
    return cert_path, key_path, pin

async def wait_until(predicate, timeout: float = 1.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        if loop.time() >= deadline:
            raise TimeoutError("Điều kiện chờ trong harness quá hạn")
        await asyncio.sleep(0.01)


def sign_policy(policy: Policy, key_hex: str) -> SignedPolicy:
    sig = hmac.new(bytes.fromhex(key_hex), canonical_policy_bytes(policy), hashlib.sha256).hexdigest()
    return SignedPolicy(payload=policy, signature=sig)


def make_signed_policy(device_id: UUID, child_id: UUID, *, version: int = 1,
                       weekday_sec: int = 5400, weekend_sec: int = 7200,
                       allowed_schedule: list[list[bool]] | None = None,
                       timezone_name: str = "UTC", app_rules: list[dict] | None = None,
                       effective_at: datetime | None = None, expires_at: datetime | None = None,
                       key_version: str = "lab-v1", key_hex: str = "11" * 32) -> SignedPolicy:
    eff = (effective_at or datetime(2026, 12, 5, 0, 0, 0, tzinfo=timezone.utc)).replace(microsecond=0)
    exp = (expires_at or (eff + timedelta(days=7))).replace(microsecond=0)
    data = deepcopy(EXAMPLES["Policy"])
    data["policy_id"] = str(uuid4())
    data["device_id"] = str(device_id)
    data["child_id"] = str(child_id)
    data["version"] = version
    data["effective_at"] = eff.isoformat().replace("+00:00", "Z")
    data["expires_at"] = exp.isoformat().replace("+00:00", "Z")
    data["key_version"] = key_version
    data["quota"] = {"weekday_sec": weekday_sec, "weekend_sec": weekend_sec}
    data["schedule"] = {
        "timezone": timezone_name,
        "allowed": allowed_schedule if allowed_schedule is not None else [[True] * 48 for _ in range(7)],
    }
    if app_rules is not None:
        data["app_rules"] = app_rules
    return sign_policy(Policy.model_validate(data), key_hex)


class HarnessSecretProtector(SecretProtector):
    def protect(self, plaintext: bytes) -> bytes:
        return b"HARNESS:" + bytes(b ^ 0x5A for b in plaintext)

    def unprotect(self, ciphertext: bytes) -> bytes:
        if not ciphertext.startswith(b"HARNESS:"):
            raise ValueError("Invalid harness ciphertext")
        return bytes(b ^ 0x5A for b in ciphertext[8:])


class HarnessProcessInspector(ProcessInspector):
    def __init__(self, foreground: ProcessSnapshot | None = None,
                 running: list[ProcessSnapshot] | None = None) -> None:
        self.foreground = foreground
        self.running = list(running) if running is not None else []
        self.terminated_pids: list[int] = []

    def get_foreground_process(self) -> ProcessSnapshot | None:
        return self.foreground

    def list_running_processes(self) -> list[ProcessSnapshot]:
        return list(self.running)

    def terminate_process(self, pid: int) -> None:
        self.terminated_pids.append(pid)
        self.running = [p for p in self.running if p.pid != pid]
        if self.foreground is not None and self.foreground.pid == pid:
            self.foreground = None


class HarnessSessionMonitor(SessionMonitor):
    def __init__(self, idle_seconds: float = 0.0, locked: bool = False, session_id: int = 1) -> None:
        self.idle_seconds = idle_seconds
        self.locked = locked
        self.session_id = session_id

    def get_idle_seconds(self) -> float:
        return self.idle_seconds

    def is_session_locked(self) -> bool:
        return self.locked

    def get_active_console_session_id(self) -> int | None:
        return self.session_id


class HarnessWorkstationLocker(WorkstationLocker):
    def __init__(self, session_monitor: HarnessSessionMonitor | None = None) -> None:
        self.lock_count = 0
        self._session_monitor = session_monitor

    def lock_workstation(self) -> None:
        self.lock_count += 1
        if self._session_monitor is not None:
            self._session_monitor.locked = True


class FakeDnsProxyController(DnsProxyController):
    def __init__(self, events: list[str] | None = None) -> None:
        self.running = False
        self.policies: list[Policy] = []
        self.events = events if events is not None else []

    def start(self) -> None:
        self.running = True
        self.events.append("dns_proxy.start")

    def stop(self) -> None:
        self.running = False
        self.events.append("dns_proxy.stop")

    def update_policy(self, policy: Policy) -> None:
        self.policies.append(policy)
        self.events.append(f"dns_proxy.update:{policy.version}")


class FakeDnsAdapter(DnsAdapterManager):
    def __init__(self, events: list[str] | None = None) -> None:
        self.snapshotted = False
        self.applied_host: str | None = None
        self.rollback_count = 0
        self.events = events if events is not None else []

    def snapshot_dns_config(self) -> None:
        self.snapshotted = True
        self.events.append("dns_adapter.snapshot")

    def apply_local_dns(self, host: str = "127.0.0.1") -> None:
        self.applied_host = host
        self.events.append(f"dns_adapter.apply:{host}")

    def rollback_dns_config(self) -> None:
        self.rollback_count += 1
        self.applied_host = None
        self.events.append("dns_adapter.rollback")


class LocalMockControlServer:
    def __init__(self, cert_path: Path, key_path: Path, pin_sha256: str, *,
                 device_id: UUID | None = None, child_id: UUID | None = None,
                 hmac_key_hex: str = "11" * 32, key_version: str = "lab-v1",
                 server_time: datetime | None = None,
                 current_policy: SignedPolicy | None = None) -> None:
        self.cert_path = cert_path
        self.key_path = key_path
        self.pin_sha256 = pin_sha256
        self.device_id = device_id or UUID(ID)
        self.child_id = child_id or UUID("11111111-1111-1111-1111-111111111111")
        self.hmac_key_hex = hmac_key_hex
        self.key_version = key_version
        self.server_time = server_time or datetime(2026, 12, 5, 10, 0, 0, tzinfo=timezone.utc)
        self.purge_generation = 0
        self.current_policy = current_policy or make_signed_policy(
            self.device_id, self.child_id, version=1,
            effective_at=self.server_time - timedelta(hours=1),
            expires_at=self.server_time + timedelta(days=7),
            key_version=self.key_version, key_hex=self.hmac_key_hex,
        )
        self.pending_commands: list[Command] = []
        self.server_down = False
        self.event_receipt_hook = None
        self.access_token = "harness-access-token"
        self.refresh_token = "harness-refresh-token"

        self._lock = threading.Lock()
        self.requests_log: list[dict] = []
        self.heartbeats: list[HeartbeatInput] = []
        self.event_batches: list[EventBatch] = []
        self.accepted_event_ids: set[UUID] = set()
        self.accepted_events: list = []
        self.command_acks: list[CommandAck] = []
        self.deletion_acks: list[DeletionAck] = []
        self.child_requests: list[ChildRequest] = []
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.origin = ""

    def __enter__(self) -> "LocalMockControlServer":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()

    def trigger_deletion(self, deletion_id: UUID | None = None, new_policy_version: int | None = None) -> Command:
        did = deletion_id or uuid4()
        with self._lock:
            self.purge_generation += 1
            gen = self.purge_generation
            if new_policy_version is not None:
                self.current_policy = make_signed_policy(
                    self.device_id, self.child_id, version=new_policy_version,
                    effective_at=self.server_time - timedelta(hours=1),
                    expires_at=self.server_time + timedelta(days=7),
                    key_version=self.key_version, key_hex=self.hmac_key_hex,
                )
            cmd = Command(
                kind=CommandKind.PURGE,
                command_id=did,
                device_id=self.device_id,
                issued_at=self.server_time,
                expires_at=self.server_time + timedelta(minutes=10),
                purge_generation=gen,
            )
            self.pending_commands.append(cmd)
            return cmd

    def _json_response(self, status: int, payload: dict | str, headers: dict | None = None):
        raw = payload.encode("utf-8") if isinstance(payload, str) else json.dumps(payload).encode("utf-8")
        return status, headers or {}, raw

    def _error(self, status: int, code: str, message: str, headers: dict | None = None):
        return self._json_response(
            status, {"error": {"code": code, "message": message, "owner": "N1"}}, headers=headers,
        )

    def _handle(self, method: str, raw_path: str, headers: dict, body: bytes):
        path = urlsplit(raw_path).path
        with self._lock:
            self.requests_log.append({"method": method, "path": path, "headers": headers})
            down = self.server_down
        if down:
            return self._error(503, "SERVICE_UNAVAILABLE", "Mock server down", headers={"Retry-After": "0"})
        if method == "POST" and not headers.get("idempotency-key"):
            return self._error(400, "MISSING_IDEMPOTENCY_KEY", "Thiếu Idempotency-Key")

        if method == "POST" and path == "/api/v1/enroll":
            EnrollmentInput.model_validate_json(body)
            with self._lock:
                creds = DeviceCredentials(
                    device_id=self.device_id,
                    child_id=self.child_id,
                    access_token=self.access_token,
                    refresh_token=self.refresh_token,
                    purge_generation=self.purge_generation,
                )
            data = json.loads(creds.model_dump_json())
            data["hmac_key"] = self.hmac_key_hex
            return self._json_response(200, data)

        if method == "POST" and path == "/api/v1/auth/device/refresh":
            with self._lock:
                self.access_token = f"harness-access-{uuid4().hex[:8]}"
                self.refresh_token = f"harness-refresh-{uuid4().hex[:8]}"
                creds = DeviceCredentials(
                    device_id=self.device_id,
                    child_id=self.child_id,
                    access_token=self.access_token,
                    refresh_token=self.refresh_token,
                    purge_generation=self.purge_generation,
                )
            return self._json_response(200, creds.model_dump_json())

        with self._lock:
            expected_token = self.access_token
        if headers.get("authorization") != f"Bearer {expected_token}":
            return self._error(401, "UNAUTHORIZED", "Thiếu hoặc sai device bearer token")

        if method == "GET" and path == f"/api/v1/devices/{self.device_id}":
            dev = Device(
                device_id=self.device_id, child_id=self.child_id, display_name="HarnessPC",
                revoked=False, policy_version=self.current_policy.payload.version,
                purge_generation=self.purge_generation,
            )
            return self._json_response(200, dev.model_dump_json())

        if method == "GET" and path == f"/api/v1/devices/{self.device_id}/policy":
            return self._json_response(200, self.current_policy.model_dump_json())

        if method == "POST" and path == f"/api/v1/devices/{self.device_id}/heartbeat":
            hb = HeartbeatInput.model_validate_json(body)
            with self._lock:
                self.heartbeats.append(hb)
                cmds = list(self.pending_commands)
                self.pending_commands.clear()
                out = HeartbeatOutput(
                    server_time=self.server_time,
                    policy_version=self.current_policy.payload.version,
                    purge_generation=self.purge_generation,
                    commands=cmds,
                )
            return self._json_response(200, out.model_dump_json())

        if method == "POST" and path == f"/api/v1/devices/{self.device_id}/events":
            batch = EventBatch.model_validate_json(body)
            with self._lock:
                if batch.purge_generation != self.purge_generation:
                    return self._error(409, "STALE_GENERATION", "Event batch purge_generation mismatch")
                self.event_batches.append(batch)
                hook = self.event_receipt_hook
            if hook is not None:
                receipt = hook(batch)
                for rec in receipt.items:
                    if rec.status == "accepted":
                        with self._lock:
                            self.accepted_event_ids.add(rec.event_id)
                            for item in batch.items:
                                if item.event_id == rec.event_id:
                                    self.accepted_events.append(item.event)
                return self._json_response(200, receipt.model_dump_json())

            receipts = []
            with self._lock:
                for item in batch.items:
                    if item.event_id in self.accepted_event_ids:
                        receipts.append(EventReceipt(event_id=item.event_id, status="duplicate"))
                    else:
                        self.accepted_event_ids.add(item.event_id)
                        self.accepted_events.append(item.event)
                        receipts.append(EventReceipt(event_id=item.event_id, status="accepted"))
            return self._json_response(200, BatchReceipt(batch_id=batch.batch_id, items=receipts).model_dump_json())

        if method == "POST" and path.startswith(f"/api/v1/devices/{self.device_id}/commands/") and path.endswith("/ack"):
            ack = CommandAck.model_validate_json(body)
            path_cmd_id = path.split("/")[-2]
            if str(ack.command_id) != path_cmd_id:
                return self._error(400, "COMMAND_ID_MISMATCH", "ack.command_id không khớp path")
            with self._lock:
                self.command_acks.append(ack)
            return self._json_response(200, Done(completed=True).model_dump_json())

        if method == "POST" and path == f"/api/v1/devices/{self.device_id}/deletions/ack":
            ack = DeletionAck.model_validate_json(body)
            with self._lock:
                self.deletion_acks.append(ack)
            return self._json_response(200, Done(completed=True).model_dump_json())

        if method == "POST" and path == f"/api/v1/devices/{self.device_id}/requests":
            req = ChildRequestInput.model_validate_json(body)
            created = ChildRequest(
                request_id=req.request_id, kind=req.kind, requested_sec=req.requested_sec,
                domain=req.domain, child_id=self.child_id, device_id=self.device_id,
                status="pending", response_reason=None,
            )
            with self._lock:
                self.child_requests.append(created)
            return self._json_response(200, created.model_dump_json())

        if method == "GET" and path == f"/api/v1/children/{self.child_id}/reports":
            rep = deepcopy(EXAMPLES["ActivityReport"])
            rep["child_id"] = str(self.child_id)
            return self._json_response(200, ActivityReport.model_validate(rep).model_dump_json())

        if method == "GET" and path == f"/api/v1/children/{self.child_id}/audit":
            page = deepcopy(EXAMPLES["AuditPage"])
            page["items"][0]["child_id"] = str(self.child_id)
            return self._json_response(200, AuditPage.model_validate(page).model_dump_json())

        return self._error(404, "NOT_FOUND", f"No mock route for {method} {path}")

    def start(self) -> None:
        if self._httpd is not None:
            return
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _dispatch(self, method: str) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length > 0 else b""
                headers = {k.lower(): v for k, v in self.headers.items()}
                status, resp_headers, resp_body = parent._handle(method, self.path, headers, body)
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                for k, v in resp_headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(resp_body)))
                self.end_headers()
                self.wfile.write(resp_body)

            def do_GET(self):
                self._dispatch("GET")

            def do_POST(self):
                self._dispatch("POST")

        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(self.cert_path), keyfile=str(self.key_path))
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        self._httpd = httpd
        self.origin = f"https://127.0.0.1:{httpd.server_address[1]}"
        self._thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._httpd is None:
            return
        self._httpd.shutdown()
        self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self._httpd = None
        self._thread = None


class MockTrayPipeClient:
    def __init__(self, ipc_server: NamedPipeServer, device_public_path: Path,
                 peer_identity: PipePeerIdentity | None = None) -> None:
        self.ipc_server = ipc_server
        data = json.loads(device_public_path.read_text(encoding="utf-8"))
        self.device_id = UUID(data["device_id"])
        self.peer_identity = peer_identity or PipePeerIdentity(sid="S-1-5-21-1000-1001", session_id=1, is_admin=False)

    def _call(self, req: IPCRequest) -> IPCResponse:
        raw_out = self.ipc_server.handle_raw_frame(
            encode_frame(req.model_dump_json().encode("utf-8")), self.peer_identity,
        )
        return IPCResponse.model_validate_json(decode_frame(raw_out))

    def get_status(self) -> IPCResponse:
        return self._call(IPCRequest(request_id=uuid4(), method="status"))

    def send_ui_presence(self, visible: bool = True) -> IPCResponse:
        return self._call(IPCRequest(request_id=uuid4(), method="ui_presence", ui_visible=visible))

    def request_more_time(self, sec: int = 900) -> IPCResponse:
        child_req = ChildRequestInput(request_id=uuid4(), kind="more_time", requested_sec=sec)
        return self._call(IPCRequest(request_id=uuid4(), method="more_time", child_request=child_req))

    def report_wrong_block(self, domain: str = "example.com") -> IPCResponse:
        child_req = ChildRequestInput(request_id=uuid4(), kind="wrong_block", domain=domain)
        return self._call(IPCRequest(request_id=uuid4(), method="wrong_block", child_request=child_req))

    def get_report(self, report_range: ReportRange | None = None) -> IPCResponse:
        return self._call(IPCRequest(request_id=uuid4(), method="report", report_range=report_range))

    def get_audit(self, cursor: str | None = None, limit: int = 5) -> IPCResponse:
        return self._call(IPCRequest(request_id=uuid4(), method="audit", audit_cursor=cursor, audit_limit=limit))


def build_harness_stack(tmp_path: Path, server: LocalMockControlServer, *,
                        clock: FakeClock | None = None,
                        process_inspector: HarnessProcessInspector | None = None,
                        session_monitor: HarnessSessionMonitor | None = None,
                        locker: HarnessWorkstationLocker | None = None,
                        backoff_sec: tuple[float, ...] = (0.01, 0.02)):
    data_dir = tmp_path / "progdata"
    cfg = AgentConfig(
        public_origin=server.origin,
        server_cert_sha256=server.pin_sha256,
        data_dir=data_dir,
        policy_key_version=server.key_version,
    )
    protector = HarnessSecretProtector()
    store = LocalStateStore(cfg.db_path)
    store.init_schema()
    box = LocalSecretBox(protector)
    transport = HttpDeviceTransport(cfg, store=store, secret_box=box, backoff_sec=backoff_sec)
    creds = asyncio.run(enroll_device(
        cfg, "ABCD1234", "HarnessPC", apply_acl=False, protector=protector, transport=transport,
    ))
    hmac_key = store.load_encrypted_secret("hmac_key", box)
    keyring = PolicyKeyRing()
    keyring.set_key(cfg.policy_key_version, hmac_key)
    verifier = PolicyVerifier(keyring)

    active_clock = clock or FakeClock()
    active_mon = session_monitor or HarnessSessionMonitor()
    active_proc = process_inspector or HarnessProcessInspector()
    active_locker = locker or HarnessWorkstationLocker(active_mon)
    runtime = AgentRuntime(
        active_clock, transport, store=store, verifier=verifier,
        process_inspector=active_proc, session_monitor=active_mon,
        workstation_locker=active_locker, device_id=creds.device_id, child_id=creds.child_id,
        wall_clock_fn=lambda: server.server_time,
    )
    runtime.time_tracker.sync_server_time(server.server_time)

    events: list[str] = []
    dns_proxy = FakeDnsProxyController(events=events)
    dns_adapter = FakeDnsAdapter(events=events)
    ipc_server = NamedPipeServer(
        runtime=runtime, expected_sid="S-1-5-21-1000-1001", expected_session_id=1,
    )
    orchestrator = AgentOrchestrator(
        runtime, transport, dns_proxy=dns_proxy, dns_adapter=dns_adapter, ipc_server=ipc_server,
        tick_interval_sec=0.02, heartbeat_interval_sec=60.0, outbox_interval_sec=60.0,
    )
    runner = AgentServiceRunner(
        cfg, orchestrator, startup_ui_timeout_sec=10.0, poll_interval_sec=0.02,
    )
    tray = MockTrayPipeClient(ipc_server, cfg.device_public_path)
    return {
        "config": cfg,
        "store": store,
        "transport": transport,
        "verifier": verifier,
        "clock": active_clock,
        "session_monitor": active_mon,
        "process_inspector": active_proc,
        "locker": active_locker,
        "runtime": runtime,
        "dns_proxy": dns_proxy,
        "dns_adapter": dns_adapter,
        "events": events,
        "ipc_server": ipc_server,
        "orchestrator": orchestrator,
        "runner": runner,
        "tray": tray,
    }


def run_smoke() -> dict:
    with tempfile.TemporaryDirectory(prefix="ogk_harness_") as raw_dir:
        base = Path(raw_dir)
        cert_path, key_path, pin = generate_self_signed_cert(base / "certs")
        with LocalMockControlServer(cert_path, key_path, pin) as server:
            env = build_harness_stack(base, server)
            tray: MockTrayPipeClient = env["tray"]
            runner: AgentServiceRunner = env["runner"]
            orch: AgentOrchestrator = env["orchestrator"]
            events: list[str] = env["events"]

            async def _run() -> dict:
                task = asyncio.create_task(runner.run_async())
                await wait_until(lambda: orch._loop is not None)
                pres = await asyncio.to_thread(tray.send_ui_presence, True)
                assert pres.error is None
                await orch.run_heartbeat_once()
                await wait_until(lambda: env["dns_proxy"].running)
                st = await asyncio.to_thread(tray.get_status)
                req = await asyncio.to_thread(tray.request_more_time, 600)
                assert st.error is None and req.error is None
                runner.request_stop()
                outcome = await asyncio.wait_for(task, timeout=3.0)
                assert outcome == "stopped"
                assert events.index("dns_adapter.rollback") < events.index("dns_proxy.stop")
                return {
                    "smoke": "ok",
                    "outcome": outcome,
                    "policy_version": env["runtime"].policy.version,
                    "dns_events": events,
                    "child_requests": len(server.child_requests),
                }

            return asyncio.run(_run())


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m tests.harness.mock_server_and_tray")
    parser.add_argument("--smoke", action="store_true")
    args = parser.parse_args(argv)
    if args.smoke:
        print(json.dumps(run_smoke(), ensure_ascii=False))
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
