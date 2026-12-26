import asyncio
import base64
import hashlib
import hmac
import http.client
from http.cookies import SimpleCookie
import inspect
import json
import math
import os
import random
import re
import ssl
import struct
import time
from urllib.parse import urlencode, urlsplit
from uuid import UUID, uuid4

from pydantic import ValidationError

from agent.config import AgentConfig
from agent.ipc import write_device_public_file
from shared.models import (
    ActivityReport, AuditPage, BatchReceipt, ChildRequest, ChildRequestInput,
    Command, CommandAck, DeletionAck, Device, DeviceCredentials, Done,
    EnrollmentInput, EventBatch, HeartbeatInput, HeartbeatOutput,
    LoginInput, ParentSession, RefreshInput, ReportRange, Role, SignedPolicy,
)

HTTP_TIMEOUT_SEC = 10.0
BACKOFF_SCHEDULE_SEC = (1.0, 2.0, 4.0)
WS_PING_INTERVAL_SEC = 20.0
WS_PONG_TIMEOUT_SEC = 10.0

class TransportError(RuntimeError):
    def __init__(self, message: str, status_code: int | None = None, error_code: str | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code

class DeviceRevokedError(TransportError):
    """Lỗi thiết bị đã bị thu hồi (HTTP/WSS 410), dừng mọi refresh và reconnect."""

class PinnedTLSContextFactory:
    """Tạo SSLContext TLS 1.2+ và xác minh SHA-256 chứng chỉ server."""
    def __init__(self, expected_sha256: str | None, ca_file: str | None = None, require_pin: bool = True) -> None:
        cleaned = expected_sha256.strip().lower() if expected_sha256 is not None else None
        if cleaned is not None and not re.fullmatch(r"[0-9a-f]{64}", cleaned):
            raise ValueError("expected_sha256 phải là SHA-256 hex thường 64 ký tự")
        if require_pin and cleaned is None:
            raise ValueError("Thiếu SHA-256 pin để ghim chứng chỉ TLS")
        self.expected_sha256 = cleaned
        self.ca_file = ca_file
        self.require_pin = require_pin

    def build_ssl_context(self) -> ssl.SSLContext:
        ctx = ssl.create_default_context(cafile=self.ca_file)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        if self.expected_sha256 is not None and self.ca_file is None:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        return ctx

    def verify_peer_cert_sha256(self, der_cert: bytes | None) -> None:
        if not der_cert:
            raise TransportError("Server không cung cấp chứng chỉ TLS", error_code="TLS_PIN_MISMATCH")
        if self.expected_sha256 is None:
            return
        digest = hashlib.sha256(der_cert).hexdigest().lower()
        if not hmac.compare_digest(digest, self.expected_sha256):
            raise TransportError("Chứng chỉ TLS không khớp SHA-256 đã ghim", error_code="TLS_PIN_MISMATCH")

def _extract_error_code(body: bytes) -> str | None:
    try:
        parsed = json.loads(body.decode("utf-8"))
        err = parsed.get("error") if isinstance(parsed, dict) else None
        if isinstance(err, dict) and isinstance(err.get("code"), str):
            return err["code"]
    except Exception:
        pass
    return None

def _parse_retry_after(raw: str | None) -> float | None:
    if raw is None:
        return None
    try:
        value = float(raw.strip())
    except ValueError:
        return None
    if not math.isfinite(value):
        return None
    return max(0.0, min(value, 60.0))

def _extract_cookie(raw_set_cookie: str | None, name: str = "ogk_session") -> str | None:
    if not raw_set_cookie:
        return None
    found: str | None = None
    for line in raw_set_cookie.splitlines():
        jar = SimpleCookie()
        try:
            jar.load(line)
        except Exception:
            continue
        if name in jar:
            found = jar[name].value
    return found or None

class HttpDeviceTransport:
    """Client HTTPS (TLS 1.2+ pinned)."""
    def __init__(self, config: AgentConfig, store=None, secret_box=None,
                 tls_factory: PinnedTLSContextFactory | None = None,
                 access_token: str | None = None, refresh_token: str | None = None,
                 device_id: UUID | None = None, timeout_sec: float = HTTP_TIMEOUT_SEC,
                 backoff_sec: tuple[float, ...] = BACKOFF_SCHEDULE_SEC,
                 jitter_fn=None, sleep_fn=None, require_pin: bool = True) -> None:
        if isinstance(timeout_sec, bool) or not isinstance(timeout_sec, (int, float)) or not math.isfinite(timeout_sec) or timeout_sec <= 0:
            raise ValueError("timeout_sec phải lớn hơn 0")
        parsed = urlsplit(config.public_origin)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("public_origin phải là HTTPS origin hợp lệ")
        self.config = config
        self._host = parsed.hostname
        self._port = parsed.port or 443
        self._netloc = parsed.netloc
        self.store = store
        self.secret_box = secret_box
        self.tls_factory = tls_factory or PinnedTLSContextFactory(config.server_cert_sha256, require_pin=require_pin)
        self.device_id = device_id
        self.access_token = access_token
        self.refresh_token = refresh_token
        self.timeout_sec = float(timeout_sec)
        self.backoff_sec = tuple(backoff_sec)
        self._jitter_fn = jitter_fn if jitter_fn is not None else (lambda: random.uniform(0.0, 0.25))
        self._sleep_fn = sleep_fn if sleep_fn is not None else asyncio.sleep
        self.revoked = False
        self.token_expires_mono: float | None = None
        self._refresh_lock: asyncio.Lock | None = None
        self._refresh_lock_loop: asyncio.AbstractEventLoop | None = None

        if self.store is not None and self.secret_box is not None:
            if self.access_token is None:
                self.access_token = self.store.load_encrypted_secret("access_token", self.secret_box)
            if self.refresh_token is None:
                self.refresh_token = self.store.load_encrypted_secret("refresh_token", self.secret_box)

    def _send_once_sync(self, method: str, path: str, headers: dict[str, str], body: bytes | None) -> tuple[int, dict[str, str], bytes]:
        ctx = self.tls_factory.build_ssl_context()
        conn = http.client.HTTPSConnection(self._host, self._port, timeout=self.timeout_sec, context=ctx)
        try:
            conn.connect()
            der_cert = conn.sock.getpeercert(binary_form=True) if conn.sock is not None else None
            self.tls_factory.verify_peer_cert_sha256(der_cert)
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            raw_body = resp.read()
            raw_headers = resp.getheaders()
            resp_headers = {k.lower(): v for k, v in raw_headers}
            set_cookies = [v for k, v in raw_headers if k.lower() == "set-cookie"]
            if set_cookies:
                resp_headers["set-cookie"] = "\n".join(set_cookies)
            return resp.status, resp_headers, raw_body
        finally:
            conn.close()

    async def _sleep_delay(self, delay: float) -> None:
        if delay <= 0:
            return
        res = self._sleep_fn(delay)
        if inspect.isawaitable(res):
            await res

    def _persist_credentials(self, raw_data: dict, creds: DeviceCredentials) -> None:
        self.device_id = creds.device_id
        self.access_token = creds.access_token.get_secret_value()
        self.refresh_token = creds.refresh_token.get_secret_value()
        self.token_expires_mono = time.monotonic() + float(creds.expires_in_sec)
        if self.store is not None and self.secret_box is not None:
            self.store.save_encrypted_secret("access_token", self.access_token, self.secret_box)
            self.store.save_encrypted_secret("refresh_token", self.refresh_token, self.secret_box)
            hmac_key = raw_data.get("hmac_key")
            if isinstance(hmac_key, str) and hmac_key.strip():
                self.store.save_encrypted_secret("hmac_key", hmac_key.strip(), self.secret_box)
                version = raw_data.get('policy_key_version')
                if isinstance(version, str) and version.strip():
                    self.store.save_encrypted_secret('policy_key_version', version.strip(), self.secret_box)

    def _get_refresh_lock(self) -> asyncio.Lock:
        running = asyncio.get_running_loop()
        if self._refresh_lock is None or self._refresh_lock_loop is not running:
            self._refresh_lock = asyncio.Lock()
            self._refresh_lock_loop = running
        return self._refresh_lock

    async def _refresh_if_needed(self, expected_access_token: str | None = None, only_if_expiring: bool = False) -> None:
        async with self._get_refresh_lock():
            if self.revoked:
                raise DeviceRevokedError("Thiết bị đã bị thu hồi", status_code=410, error_code="DEVICE_REVOKED")
            if expected_access_token is not None and self.access_token != expected_access_token:
                return
            if only_if_expiring and (self.token_expires_mono is None or time.monotonic() < self.token_expires_mono - 60.0):
                return
            await self._refresh_tokens_unlocked()

    async def _request_json(self, method: str, path: str, body_bytes: bytes | None = None,
                            auth_mode: str = "device", idempotency_key: str | None = None,
                            allow_refresh: bool = True,
                            extra_headers: dict[str, str] | None = None,
                            out_headers: dict[str, str] | None = None,
                            retry: bool = True) -> dict:
        if self.revoked and auth_mode in {"device", "reader"}:
            raise DeviceRevokedError("Thiết bị đã bị thu hồi", status_code=410, error_code="DEVICE_REVOKED")

        if (
            allow_refresh
            and auth_mode in {"device", "reader"}
            and self.token_expires_mono is not None
            and time.monotonic() >= self.token_expires_mono - 60.0
            and self.refresh_token
            and self.device_id is not None
        ):
            await self._refresh_if_needed(only_if_expiring=True)

        idem_key = idempotency_key
        if method == "POST" and idem_key is None:
            idem_key = str(uuid4())

        max_attempts = (len(self.backoff_sec) + 1) if retry else 1
        last_exc: Exception | None = None
        for attempt in range(max_attempts):
            headers = {"Accept": "application/json"}
            used_token: str | None = None
            if body_bytes is not None:
                headers["Content-Type"] = "application/json"
            if idem_key is not None and method == "POST":
                headers["Idempotency-Key"] = str(idem_key)
            if auth_mode in {"device", "reader"}:
                if not self.access_token:
                    raise TransportError("Thiếu access_token để gọi API thiết bị", status_code=401, error_code="MISSING_TOKEN")
                used_token = self.access_token
                headers["Authorization"] = f"Bearer {used_token}"
            if extra_headers:
                headers.update(extra_headers)

            try:
                status, resp_headers, raw_body = await asyncio.to_thread(self._send_once_sync, method, path, headers, body_bytes)
            except TransportError:
                raise
            except ssl.SSLCertVerificationError as exc:
                raise TransportError(f"Xác minh chứng chỉ TLS thất bại: {exc}", error_code="TLS_CERT_ERROR") from exc
            except (OSError, http.client.HTTPException, TimeoutError) as exc:
                last_exc = exc
                if attempt >= max_attempts - 1:
                    break
                delay = self.backoff_sec[attempt] + float(self._jitter_fn())
                await self._sleep_delay(delay)
                continue

            if 200 <= status < 300:
                if out_headers is not None:
                    out_headers.update(resp_headers)
                if not raw_body:
                    return {}
                try:
                    return json.loads(raw_body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise TransportError("Phản hồi JSON từ server không hợp lệ", status_code=status, error_code="BAD_JSON") from exc

            err_code = _extract_error_code(raw_body)
            if status == 410:
                self.revoked = True
                raise DeviceRevokedError("Thiết bị đã bị thu hồi", status_code=410, error_code=err_code or "DEVICE_REVOKED")

            if status == 401:
                if allow_refresh and auth_mode in {"device", "reader"} and self.refresh_token and self.device_id is not None:
                    await self._refresh_if_needed(expected_access_token=used_token)
                    return await self._request_json(
                        method, path, body_bytes=body_bytes, auth_mode=auth_mode,
                        idempotency_key=idem_key, allow_refresh=False,
                        extra_headers=extra_headers, out_headers=out_headers, retry=retry,
                    )
                msg = "Xác thực thất bại (401)" if auth_mode == "public" else "Xác thực thiết bị thất bại (401)"
                raise TransportError(msg, status_code=401, error_code=err_code or "UNAUTHORIZED")

            if status in {403, 404, 409, 422}:
                raise TransportError(f"Server từ chối yêu cầu ({status})", status_code=status, error_code=err_code)

            if status == 429:
                if attempt >= max_attempts - 1:
                    raise TransportError("Bị giới hạn tần suất (429)", status_code=429, error_code=err_code or "RATE_LIMITED")
                retry_after = _parse_retry_after(resp_headers.get("retry-after"))
                delay = retry_after if retry_after is not None else (self.backoff_sec[attempt] + float(self._jitter_fn()))
                await self._sleep_delay(delay)
                continue

            if 500 <= status < 600:
                if attempt >= max_attempts - 1:
                    raise TransportError(f"Lỗi máy chủ ({status})", status_code=status, error_code=err_code)
                retry_after = _parse_retry_after(resp_headers.get("retry-after")) if status == 503 else None
                delay = retry_after if retry_after is not None else (self.backoff_sec[attempt] + float(self._jitter_fn()))
                await self._sleep_delay(delay)
                continue

            raise TransportError(f"Phản hồi HTTP không mong đợi ({status})", status_code=status, error_code=err_code)

        raise TransportError(f"Không thể kết nối server: {last_exc}", error_code="NETWORK_ERROR") from last_exc

    def _parse_credentials(self, raw_data: dict) -> DeviceCredentials:
        if "hmac_key" in raw_data and "hmac_key" not in DeviceCredentials.model_fields:
            filtered = {k: v for k, v in raw_data.items() if k != "hmac_key"}
            return DeviceCredentials.model_validate(filtered)
        return DeviceCredentials.model_validate(raw_data)

    async def enroll(self, payload: EnrollmentInput, idempotency_key: UUID | str | None = None) -> DeviceCredentials:
        body = payload.model_dump_json().encode("utf-8")
        raw_data = await self._request_json(
            "POST", "/api/v1/enroll", body_bytes=body, auth_mode="public",
            idempotency_key=str(idempotency_key) if idempotency_key is not None else None,
            allow_refresh=False,
        )
        creds = self._parse_credentials(raw_data)
        self._persist_credentials(raw_data, creds)
        write_device_public_file(self.config.device_public_path, creds.device_id)
        return creds

    async def _refresh_tokens_unlocked(self, idempotency_key: UUID | str | None = None) -> DeviceCredentials:
        if self.revoked:
            raise DeviceRevokedError("Thiết bị đã bị thu hồi", status_code=410, error_code="DEVICE_REVOKED")
        if self.device_id is None or not self.refresh_token:
            raise TransportError("Thiếu device_id hoặc refresh_token", status_code=401, error_code="MISSING_REFRESH")
        RefreshInput(device_id=self.device_id, refresh_token=self.refresh_token)

        body = json.dumps({
            "schema_version": "1.0",
            "device_id": str(self.device_id),
            "refresh_token": self.refresh_token,
        }).encode("utf-8")
        raw_data = await self._request_json(
            "POST", "/api/v1/auth/device/refresh", body_bytes=body, auth_mode="public",
            idempotency_key=str(idempotency_key) if idempotency_key is not None else None,
            allow_refresh=False,
        )
        creds = self._parse_credentials(raw_data)
        self._persist_credentials(raw_data, creds)
        return creds

    async def refresh_tokens(self, idempotency_key: UUID | str | None = None,
                             expected_access_token: str | None = None) -> DeviceCredentials | None:
        async with self._get_refresh_lock():
            if expected_access_token is not None:
                if self.revoked:
                    raise DeviceRevokedError("Thiết bị đã bị thu hồi", status_code=410, error_code="DEVICE_REVOKED")
                if self.access_token != expected_access_token:
                    return None
            return await self._refresh_tokens_unlocked(idempotency_key=idempotency_key)

    async def get_device(self, device_id: UUID) -> Device:
        raw = await self._request_json("GET", f"/api/v1/devices/{device_id}", auth_mode="device")
        return Device.model_validate(raw)

    async def fetch_policy(self, device_id: UUID) -> SignedPolicy:
        raw = await self._request_json("GET", f"/api/v1/devices/{device_id}/policy", auth_mode="device")
        return SignedPolicy.model_validate(raw)

    async def send_heartbeat(self, device_id: UUID, payload: HeartbeatInput, idempotency_key: UUID | str | None = None) -> HeartbeatOutput:
        body = payload.model_dump_json().encode("utf-8")
        raw = await self._request_json(
            "POST", f"/api/v1/devices/{device_id}/heartbeat", body_bytes=body, auth_mode="device",
            idempotency_key=str(idempotency_key) if idempotency_key is not None else None,
        )
        return HeartbeatOutput.model_validate(raw)

    async def send_events(self, device_id: UUID, batch: EventBatch, idempotency_key: UUID | str | None = None) -> BatchReceipt:
        body = batch.model_dump_json().encode("utf-8")
        raw = await self._request_json(
            "POST", f"/api/v1/devices/{device_id}/events", body_bytes=body, auth_mode="device",
            idempotency_key=str(idempotency_key) if idempotency_key is not None else None,
        )
        return BatchReceipt.model_validate(raw)

    async def ack_command(self, device_id: UUID, command_id: UUID, ack: CommandAck, idempotency_key: UUID | str | None = None) -> Done:
        if ack.command_id != command_id:
            raise ValueError("ack.command_id phải khớp command_id trên path")
        body = ack.model_dump_json().encode("utf-8")
        raw = await self._request_json(
            "POST", f"/api/v1/devices/{device_id}/commands/{command_id}/ack", body_bytes=body, auth_mode="device",
            idempotency_key=str(idempotency_key) if idempotency_key is not None else None,
        )
        return Done.model_validate(raw)

    async def ack_deletion(self, device_id: UUID, ack: DeletionAck, idempotency_key: UUID | str | None = None) -> Done:
        body = ack.model_dump_json().encode("utf-8")
        raw = await self._request_json(
            "POST", f"/api/v1/devices/{device_id}/deletions/ack", body_bytes=body, auth_mode="device",
            idempotency_key=str(idempotency_key) if idempotency_key is not None else None,
        )
        return Done.model_validate(raw)

    async def submit_child_request(self, device_id: UUID, payload: ChildRequestInput, idempotency_key: UUID | str | None = None) -> ChildRequest:
        body = payload.model_dump_json().encode("utf-8")
        key = str(idempotency_key) if idempotency_key is not None else str(payload.request_id)
        raw = await self._request_json(
            "POST", f"/api/v1/devices/{device_id}/requests", body_bytes=body, auth_mode="device",
            idempotency_key=key,
        )
        return ChildRequest.model_validate(raw)

    async def fetch_child_report(self, child_id: UUID, report_range: ReportRange) -> ActivityReport:
        query = urlencode({
            "start_day": report_range.start_day.isoformat(),
            "end_day": report_range.end_day.isoformat(),
        })
        raw = await self._request_json("GET", f"/api/v1/children/{child_id}/reports?{query}", auth_mode="reader")
        return ActivityReport.model_validate(raw)

    async def fetch_child_audit(self, child_id: UUID, cursor: str | None = None, limit: int = 5) -> AuditPage:
        if isinstance(limit, bool) or not 1 <= limit <= 20:
            raise ValueError("audit limit phải trong khoảng 1..20")
        params: dict[str, str | int] = {"limit": limit}
        if cursor is not None:
            params["cursor"] = cursor
        raw = await self._request_json("GET", f"/api/v1/children/{child_id}/audit?{urlencode(params)}", auth_mode="reader")
        return AuditPage.model_validate(raw)

    async def revoke_device_as_parent(self, device_id: UUID, username: str, password: str,
                                      idempotency_key: UUID | str | None = None) -> Done:
        if (
            not isinstance(username, str)
            or not isinstance(password, str)
            or not 1 <= len(username.strip()) <= 64
            or not 10 <= len(password) <= 1024
        ):
            raise ValueError("Tài khoản hoặc mật khẩu phụ huynh không hợp lệ")
        try:
            login_in = LoginInput(username=username.strip(), password=password)
        except ValidationError:
            raise ValueError("Tài khoản hoặc mật khẩu phụ huynh không hợp lệ") from None

        login_body = json.dumps({
            "schema_version": "1.0",
            "username": login_in.username,
            "password": login_in.password.get_secret_value(),
        }).encode("utf-8")
        login_headers: dict[str, str] = {}
        raw_login = await self._request_json(
            "POST", "/api/v1/auth/login", body_bytes=login_body, auth_mode="public",
            allow_refresh=False, out_headers=login_headers,
        )
        session = ParentSession.model_validate(raw_login)
        cookie_val = _extract_cookie(login_headers.get("set-cookie"), "ogk_session")
        if not cookie_val:
            raise TransportError("Server không trả cookie phiên ogk_session", status_code=401, error_code="MISSING_SESSION_COOKIE")

        parent_headers = {
            "Cookie": f"ogk_session={cookie_val}",
            "X-CSRF-Token": session.csrf_token,
            "Origin": f"https://{self._netloc}",
        }
        try:
            if session.principal.role not in {Role.PARENT, Role.ADMIN}:
                raise TransportError("Tài khoản không có quyền phụ huynh để gỡ thiết bị", status_code=403, error_code="FORBIDDEN")
            raw_revoke = await self._request_json(
                "POST", f"/api/v1/devices/{device_id}/revoke", auth_mode="public",
                idempotency_key=str(idempotency_key) if idempotency_key is not None else None,
                allow_refresh=False, extra_headers=parent_headers,
            )
            return Done.model_validate(raw_revoke)
        finally:
            try:
                await self._request_json(
                    "POST", "/api/v1/auth/logout", auth_mode="public",
                    allow_refresh=False, extra_headers=parent_headers, retry=False,
                )
            except Exception:
                pass

def _encode_ws_client_frame(opcode: int, payload: bytes) -> bytes:
    if (opcode & 0x08) and len(payload) > 125:
        raise ValueError("Khung điều khiển WS vượt quá 125 byte")
    if len(payload) > 65536:
        raise ValueError("WS frame vượt quá 64 KiB")
    first = 0x80 | (opcode & 0x0F)
    mask_key = os.urandom(4)
    length = len(payload)
    if length < 126:
        header = struct.pack("!BB", first, 0x80 | length)
    elif length <= 65535:
        header = struct.pack("!BBH", first, 0x80 | 126, length)
    else:
        header = struct.pack("!BBQ", first, 0x80 | 127, length)
    masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return header + mask_key + masked

async def _read_ws_frame(reader: asyncio.StreamReader, max_payload_bytes: int = 65536) -> tuple[bool, int, bytes]:
    b0, b1 = await reader.readexactly(2)
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    is_masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    if length == 126:
        (length,) = struct.unpack("!H", await reader.readexactly(2))
    elif length == 127:
        (length,) = struct.unpack("!Q", await reader.readexactly(8))
    if length > max_payload_bytes:
        raise TransportError("Khung WSS vượt quá giới hạn 64 KiB", error_code="WS_FRAME_TOO_LARGE")
    mask_key = await reader.readexactly(4) if is_masked else None
    payload = await reader.readexactly(length) if length > 0 else b""
    if mask_key is not None:
        payload = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return fin, opcode, payload

class CommandWebSocketClient:
    """Client WSS (RFC 6455 + TLS pinning) nhận Command khẩn < 5s kèm Ping/Pong và reconnect."""
    def __init__(self, transport: HttpDeviceTransport, device_id: UUID, on_command,
                 ping_interval_sec: float = WS_PING_INTERVAL_SEC,
                 pong_timeout_sec: float = WS_PONG_TIMEOUT_SEC,
                 backoff_sec: tuple[float, ...] = BACKOFF_SCHEDULE_SEC,
                 jitter_fn=None, sleep_fn=None) -> None:
        for name, val in (("ping_interval_sec", ping_interval_sec), ("pong_timeout_sec", pong_timeout_sec)):
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val) or val <= 0:
                raise ValueError(f"{name} phải lớn hơn 0")
        if not backoff_sec:
            raise ValueError("backoff_sec không được rỗng")
        self.transport = transport
        self.device_id = device_id
        self.on_command = on_command
        self.ping_interval_sec = float(ping_interval_sec)
        self.pong_timeout_sec = float(pong_timeout_sec)
        self.backoff_sec = tuple(backoff_sec)
        self._jitter_fn = jitter_fn if jitter_fn is not None else (lambda: random.uniform(0.0, 0.25))
        self._sleep_fn = sleep_fn if sleep_fn is not None else asyncio.sleep
        self._stopped = False
        self._writer: asyncio.StreamWriter | None = None

    def stop(self) -> None:
        self._stopped = True
        if self._writer is not None:
            self._writer.close()

    async def _connect_and_handshake(self, access_token: str | None = None) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if self.transport.revoked:
            raise DeviceRevokedError("Thiết bị đã bị thu hồi", status_code=410, error_code="DEVICE_REVOKED")
        token = access_token if access_token is not None else self.transport.access_token
        if not token:
            raise TransportError("Thiếu access_token cho WSS", status_code=401, error_code="MISSING_TOKEN")

        ctx = self.transport.tls_factory.build_ssl_context()
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.transport._host, self.transport._port, ssl=ctx),
                timeout=self.transport.timeout_sec,
            )
        except ssl.SSLCertVerificationError as exc:
            raise TransportError(f"Xác minh chứng chỉ TLS WSS thất bại: {exc}", error_code="TLS_CERT_ERROR") from exc
        try:
            ssl_obj = writer.get_extra_info("ssl_object")
            der_cert = ssl_obj.getpeercert(binary_form=True) if ssl_obj is not None else None
            self.transport.tls_factory.verify_peer_cert_sha256(der_cert)

            ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
            path = f"/api/v1/devices/{self.device_id}/commands/ws"
            host_header = self.transport._netloc
            req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host_header}\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {ws_key}\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                f"Authorization: Bearer {token}\r\n\r\n"
            )
            writer.write(req.encode("ascii"))
            await writer.drain()

            try:
                raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=self.transport.timeout_sec)
            except asyncio.LimitOverrunError as exc:
                raise TransportError("Header phản hồi WSS vượt quá giới hạn", error_code="WS_HEADER_TOO_LARGE") from exc
            lines = raw_head.decode("iso-8859-1").split("\r\n")
            parts = lines[0].split(" ", 2)
            status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            if status == 410:
                self.transport.revoked = True
                raise DeviceRevokedError("Thiết bị đã bị thu hồi", status_code=410, error_code="DEVICE_REVOKED")
            if status == 401:
                raise TransportError("WSS bị từ chối xác thực (401)", status_code=401, error_code="UNAUTHORIZED")
            if status != 101:
                raise TransportError(f"WSS handshake thất bại ({status})", status_code=status, error_code="WS_HANDSHAKE_FAILED")

            conn_tokens = {p.strip().lower() for p in headers.get("connection", "").split(",")}
            if headers.get("upgrade", "").lower() != "websocket" or "upgrade" not in conn_tokens:
                raise TransportError("Header Upgrade/Connection không hợp lệ", error_code="WS_HANDSHAKE_FAILED")

            expected_accept = base64.b64encode(
                hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
            ).decode("ascii")
            if headers.get("sec-websocket-accept") != expected_accept:
                raise TransportError("Sec-WebSocket-Accept không hợp lệ", error_code="WS_HANDSHAKE_FAILED")
            return reader, writer
        except BaseException:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            raise

    async def _serve_connection(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._writer = writer
        last_pong = time.monotonic()
        awaiting_pong = False
        next_ping_at = time.monotonic() + self.ping_interval_sec
        fragments: list[bytes] = []
        frag_bytes = 0
        read_task: asyncio.Task | None = None
        try:
            while not self._stopped:
                now = time.monotonic()
                if awaiting_pong:
                    wait_sec = max(0.01, (last_pong + self.pong_timeout_sec) - now)
                else:
                    wait_sec = max(0.01, next_ping_at - now)
                if read_task is None:
                    read_task = asyncio.create_task(_read_ws_frame(reader))
                done, _ = await asyncio.wait({read_task}, timeout=wait_sec)
                if not done:
                    if awaiting_pong:
                        raise TransportError("Mất tín hiệu Pong từ server WSS", error_code="WS_PONG_TIMEOUT")
                    writer.write(_encode_ws_client_frame(0x9, b"ogk"))
                    await writer.drain()
                    awaiting_pong = True
                    last_pong = time.monotonic()
                    continue
                fin, opcode, payload = read_task.result()
                read_task = None

                if opcode == 0x9:
                    writer.write(_encode_ws_client_frame(0xA, payload[:125]))
                    await writer.drain()
                    continue
                if opcode == 0xA:
                    awaiting_pong = False
                    last_pong = time.monotonic()
                    next_ping_at = last_pong + self.ping_interval_sec
                    continue
                if opcode == 0x8:
                    close_code = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else 1000
                    try:
                        writer.write(_encode_ws_client_frame(0x8, payload[:2]))
                        await writer.drain()
                    except OSError:
                        pass
                    if close_code == 4410:
                        self.transport.revoked = True
                        raise DeviceRevokedError("Thiết bị đã bị thu hồi qua WSS", status_code=410, error_code="DEVICE_REVOKED")
                    if close_code == 4401:
                        raise TransportError("Token WSS hết hạn hoặc không hợp lệ", status_code=401, error_code="UNAUTHORIZED")
                    return
                if opcode == 0x1:
                    fragments = [payload]
                    frag_bytes = len(payload)
                    if not fin:
                        continue
                elif opcode == 0x0 and fragments:
                    frag_bytes += len(payload)
                    if frag_bytes > 65536:
                        fragments = []
                        frag_bytes = 0
                        raise TransportError("Thông điệp WSS vượt quá giới hạn 64 KiB", error_code="WS_FRAME_TOO_LARGE")
                    fragments.append(payload)
                    if not fin:
                        continue
                else:
                    continue

                cmd_bytes = b"".join(fragments)
                fragments = []
                frag_bytes = 0
                try:
                    command = Command.model_validate_json(cmd_bytes)
                except ValidationError:
                    continue
                try:
                    cb_res = self.on_command(command)
                    if inspect.isawaitable(cb_res):
                        await cb_res
                except DeviceRevokedError:
                    raise
                except Exception:
                    continue
        finally:
            if read_task is not None and not read_task.done():
                read_task.cancel()
                try:
                    await read_task
                except (asyncio.CancelledError, Exception):
                    pass
            self._writer = None
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _try_refresh_after_401(self, used_token: str) -> bool:
        if not self.transport.refresh_token or self.transport.device_id is None:
            return False
        if self.transport.access_token != used_token:
            return True
        try:
            if "expected_access_token" in inspect.signature(self.transport.refresh_tokens).parameters:
                await self.transport.refresh_tokens(expected_access_token=used_token)
            else:
                await self.transport.refresh_tokens()
            return True
        except DeviceRevokedError:
            self._stopped = True
            raise
        except TransportError as refresh_exc:
            if refresh_exc.error_code in {"TLS_PIN_MISMATCH", "TLS_CERT_ERROR"}:
                raise
            return False
        except ValidationError:
            return False

    async def run_forever(self, max_attempts: int | None = None) -> None:
        attempt = 0
        fail_idx = 0
        immediate_401_retry_used = False
        while not self._stopped and (max_attempts is None or attempt < max_attempts):
            attempt += 1
            used_token = self.transport.access_token
            try:
                reader, writer = await self._connect_and_handshake(used_token)
                fail_idx = 0
                immediate_401_retry_used = False
                await self._serve_connection(reader, writer)
            except DeviceRevokedError:
                self._stopped = True
                raise
            except TransportError as exc:
                if exc.error_code in {"TLS_PIN_MISMATCH", "TLS_CERT_ERROR"}:
                    raise
                if exc.status_code == 401 and await self._try_refresh_after_401(used_token) and not immediate_401_retry_used:
                    immediate_401_retry_used = True
                    continue
            except (asyncio.IncompleteReadError, OSError, TimeoutError, ValidationError):
                pass
            if self._stopped or (max_attempts is not None and attempt >= max_attempts):
                break
            idx = min(fail_idx, len(self.backoff_sec) - 1)
            delay = self.backoff_sec[idx] + float(self._jitter_fn())
            fail_idx += 1
            res = self._sleep_fn(delay)
            if inspect.isawaitable(res):
                await res
