import asyncio
import base64
from copy import deepcopy
from datetime import date
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import ssl
import struct
import threading
import time
from uuid import UUID, uuid4

import pytest

from agent.config import AgentConfig, SecretProtector
from agent.crypto import LocalSecretBox
from agent.offline import LocalStateStore
from agent.transport import (
    CommandWebSocketClient,
    DeviceRevokedError,
    HttpDeviceTransport,
    PinnedTLSContextFactory,
    TransportError,
    _encode_ws_client_frame,
    _parse_retry_after,
    _read_ws_frame,
)
from shared.models import (
    ActivityReport, AuditPage, BatchReceipt, ChildRequest, ChildRequestInput,
    Command, CommandAck, DeletionAck, Device, DeviceCredentials, Done,
    EnrollmentInput, EventBatch, HeartbeatInput, HeartbeatOutput,
    ReportRange, SignedPolicy,
)
from tests.fixtures.examples import EXAMPLES, ID
from tests.harness.mock_server_and_tray import generate_self_signed_cert


class _XorProtector(SecretProtector):
    def protect(self, plaintext: bytes) -> bytes:
        return b"ENC:" + bytes(b ^ 0x5A for b in plaintext)

    def unprotect(self, ciphertext: bytes) -> bytes:
        assert ciphertext.startswith(b"ENC:")
        return bytes(b ^ 0x5A for b in ciphertext[4:])


def _start_https_server(cert_path, key_path, handler_fn):
    recorded: list[dict] = []

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def _dispatch(self, method: str) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length > 0 else b""
            req_info = {
                "method": method,
                "path": self.path,
                "headers": {k.lower(): v for k, v in self.headers.items()},
                "body": body,
            }
            recorded.append(req_info)
            status, resp_headers, resp_body = handler_fn(req_info)
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            for k, v in (resp_headers or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(resp_body)))
            self.end_headers()
            self.wfile.write(resp_body)

        def do_GET(self) -> None:
            self._dispatch("GET")

        def do_POST(self) -> None:
            self._dispatch("POST")

    httpd = HTTPServer(("127.0.0.1", 0), _Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, port, recorded


def _make_config(tmp_path, port: int, pin: str) -> AgentConfig:
    return AgentConfig(
        public_origin=f"https://127.0.0.1:{port}",
        server_cert_sha256=pin,
        data_dir=tmp_path / "progdata",
    )


def _json_bytes(obj: dict) -> bytes:
    return json.dumps(obj).encode("utf-8")


def _encode_ws_server_frame(opcode: int, payload: bytes, fin: bool = True) -> bytes:
    first = (0x80 if fin else 0x00) | (opcode & 0x0F)
    length = len(payload)
    if length < 126:
        return struct.pack("!BB", first, length) + payload
    return struct.pack("!BBH", first, 126, length) + payload


async def _read_ws_client_frame(reader: asyncio.StreamReader) -> tuple[int, bytes]:
    b0, b1 = await reader.readexactly(2)
    opcode = b0 & 0x0F
    is_masked = bool(b1 & 0x80)
    length = b1 & 0x7F
    if length == 126:
        (length,) = struct.unpack("!H", await reader.readexactly(2))
    mask = await reader.readexactly(4) if is_masked else None
    payload = await reader.readexactly(length) if length else b""
    if mask is not None:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return opcode, payload


def test_tls_pin_accepts_matching_cert_and_rejects_wrong_pin_before_sending_token(tmp_path):
    cert_path, key_path, pin = generate_self_signed_cert(tmp_path)
    policy_bytes = _json_bytes(EXAMPLES["SignedPolicy"])

    def handle(req):
        return 200, {}, policy_bytes

    httpd, port, recorded = _start_https_server(cert_path, key_path, handle)
    try:
        wrong_pin = "f" * 64 if pin != "f" * 64 else "a" * 64
        bad_transport = HttpDeviceTransport(
            _make_config(tmp_path, port, wrong_pin),
            access_token="super-secret-token",
            device_id=UUID(ID),
        )
        with pytest.raises(TransportError) as exc_info:
            asyncio.run(bad_transport.fetch_policy(UUID(ID)))
        assert exc_info.value.error_code == "TLS_PIN_MISMATCH"
        assert recorded == []

        good_transport = HttpDeviceTransport(
            _make_config(tmp_path, port, pin),
            access_token="super-secret-token",
            device_id=UUID(ID),
        )
        pol = asyncio.run(good_transport.fetch_policy(UUID(ID)))
        assert pol == SignedPolicy.model_validate(EXAMPLES["SignedPolicy"])
        assert len(recorded) == 1
        assert recorded[0]["headers"]["authorization"] == "Bearer super-secret-token"
    finally:
        httpd.shutdown()
        httpd.server_close()

    with pytest.raises(ValueError):
        PinnedTLSContextFactory(None, require_pin=True)


def test_enroll_persists_encrypted_secrets_and_writes_device_public_file(tmp_path):
    cert_path, key_path, pin = generate_self_signed_cert(tmp_path)
    raw_creds = deepcopy(EXAMPLES["DeviceCredentials"])
    raw_creds["access_token"] = "real-access-token-abc123"
    raw_creds["refresh_token"] = "real-refresh-token-xyz789"
    raw_creds["hmac_key"] = "ab" * 32

    def handle(req):
        assert req["path"] == "/api/v1/enroll"
        assert "authorization" not in req["headers"]
        assert UUID(req["headers"]["idempotency-key"])
        return 200, {}, _json_bytes(raw_creds)

    httpd, port, recorded = _start_https_server(cert_path, key_path, handle)
    try:
        cfg = _make_config(tmp_path, port, pin)
        store = LocalStateStore(cfg.db_path)
        store.init_schema()
        box = LocalSecretBox(_XorProtector())
        transport = HttpDeviceTransport(cfg, store=store, secret_box=box)

        creds = asyncio.run(transport.enroll(EnrollmentInput.model_validate(EXAMPLES["EnrollmentInput"])))
        assert creds.device_id == UUID(ID)
        assert store.load_encrypted_secret("access_token", box) == "real-access-token-abc123"
        assert store.load_encrypted_secret("refresh_token", box) == "real-refresh-token-xyz789"
        assert store.load_encrypted_secret("hmac_key", box) == "ab" * 32

        pub = json.loads(cfg.device_public_path.read_text(encoding="utf-8"))
        assert pub == {"schema_version": "1.0", "device_id": ID}

        for db_file in (cfg.db_path, cfg.db_path.with_name(cfg.db_path.name + "-wal")):
            if db_file.exists():
                raw_disk = db_file.read_bytes()
                assert b"real-access-token-abc123" not in raw_disk
                assert b"real-refresh-token-xyz789" not in raw_disk
                assert (b"ab" * 32) not in raw_disk
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_retry_backoff_same_idempotency_key_429_retry_after_and_no_retry_on_4xx(tmp_path):
    cert_path, key_path, pin = generate_self_signed_cert(tmp_path)
    state = {"count_503": 0, "count_429": 0, "status_4xx": 409}

    def handle(req):
        if req["path"].endswith("/heartbeat"):
            state["count_503"] += 1
            if state["count_503"] <= 2:
                return 503, {}, _json_bytes({"schema_version": "1.0", "error": {"code": "DB_BUSY", "message": "busy"}})
            return 200, {}, _json_bytes(EXAMPLES["HeartbeatOutput"])
        if req["path"].endswith("/events"):
            state["count_429"] += 1
            if state["count_429"] == 1:
                return 429, {"Retry-After": "3"}, _json_bytes({"schema_version": "1.0", "error": {"code": "RATE_LIMIT", "message": "slow"}})
            return 200, {}, _json_bytes(EXAMPLES["BatchReceipt"])
        return state["status_4xx"], {}, _json_bytes({"schema_version": "1.0", "error": {"code": "STALE_GENERATION", "message": "err"}})

    httpd, port, recorded = _start_https_server(cert_path, key_path, handle)
    sleeps: list[float] = []
    try:
        transport = HttpDeviceTransport(
            _make_config(tmp_path, port, pin),
            access_token="tok",
            device_id=UUID(ID),
            jitter_fn=lambda: 0.0,
            sleep_fn=sleeps.append,
        )
        hb = asyncio.run(transport.send_heartbeat(UUID(ID), HeartbeatInput.model_validate(EXAMPLES["HeartbeatInput"])))
        assert hb == HeartbeatOutput.model_validate(EXAMPLES["HeartbeatOutput"])
        assert sleeps == [1.0, 2.0]
        hb_keys = [r["headers"]["idempotency-key"] for r in recorded if r["path"].endswith("/heartbeat")]
        assert len(hb_keys) == 3 and len(set(hb_keys)) == 1

        sleeps.clear()
        rc = asyncio.run(transport.send_events(UUID(ID), EventBatch.model_validate(EXAMPLES["EventBatch"])))
        assert rc == BatchReceipt.model_validate(EXAMPLES["BatchReceipt"])
        assert sleeps == [3.0]
        ev_keys = [r["headers"]["idempotency-key"] for r in recorded if r["path"].endswith("/events")]
        assert len(ev_keys) == 2 and len(set(ev_keys)) == 1

        for code in (403, 404, 409, 422):
            state["status_4xx"] = code
            before = len(recorded)
            with pytest.raises(TransportError) as exc_info:
                asyncio.run(transport.fetch_policy(UUID(ID)))
            assert exc_info.value.status_code == code
            assert len(recorded) - before == 1
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_401_triggers_single_refresh_rotation_and_410_stops_refresh_permanently(tmp_path):
    cert_path, key_path, pin = generate_self_signed_cert(tmp_path)
    mode = {"policy_status": 401}

    def handle(req):
        if req["path"] == "/api/v1/auth/device/refresh":
            payload = json.loads(req["body"].decode("utf-8"))
            assert payload["refresh_token"] == "old-refresh-real"
            creds = deepcopy(EXAMPLES["DeviceCredentials"])
            creds["access_token"] = "new-access-real"
            creds["refresh_token"] = "new-refresh-real"
            return 200, {}, _json_bytes(creds)
        if req["headers"].get("authorization") == "Bearer new-access-real" and mode["policy_status"] == 401:
            return 200, {}, _json_bytes(EXAMPLES["SignedPolicy"])
        return mode["policy_status"], {}, _json_bytes({"schema_version": "1.0", "error": {"code": "DEVICE_REVOKED", "message": "err"}})

    httpd, port, recorded = _start_https_server(cert_path, key_path, handle)
    try:
        cfg = _make_config(tmp_path, port, pin)
        store = LocalStateStore(cfg.db_path)
        store.init_schema()
        box = LocalSecretBox(_XorProtector())
        transport = HttpDeviceTransport(
            cfg, store=store, secret_box=box,
            device_id=UUID(ID), access_token="old-access-real", refresh_token="old-refresh-real",
        )
        pol = asyncio.run(transport.fetch_policy(UUID(ID)))
        assert pol == SignedPolicy.model_validate(EXAMPLES["SignedPolicy"])
        assert transport.access_token == "new-access-real"
        assert store.load_encrypted_secret("refresh_token", box) == "new-refresh-real"

        mode["policy_status"] = 410
        with pytest.raises(DeviceRevokedError):
            asyncio.run(transport.fetch_policy(UUID(ID)))
        assert transport.revoked is True

        count_after_revoke = len(recorded)
        with pytest.raises(DeviceRevokedError):
            asyncio.run(transport.refresh_tokens())
        with pytest.raises(DeviceRevokedError):
            asyncio.run(transport.fetch_policy(UUID(ID)))
        assert len(recorded) == count_after_revoke
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_all_agent_endpoints_ack_events_requests_and_reader_reports_audit(tmp_path):
    cert_path, key_path, pin = generate_self_signed_cert(tmp_path)

    def handle(req):
        path = req["path"]
        if path == f"/api/v1/devices/{ID}":
            return 200, {}, _json_bytes(EXAMPLES["Device"])
        if path.endswith("/ack"):
            return 200, {}, _json_bytes(EXAMPLES["Done"])
        if path.endswith("/requests"):
            return 200, {}, _json_bytes(EXAMPLES["ChildRequest"])
        if path.startswith(f"/api/v1/children/{ID}/reports?"):
            assert "start_day=2026-12-01" in path and "end_day=2026-12-05" in path
            return 200, {}, _json_bytes(EXAMPLES["ActivityReport"])
        if path.startswith(f"/api/v1/children/{ID}/audit?"):
            assert "limit=10" in path and "cursor=abc" in path
            return 200, {}, _json_bytes(EXAMPLES["AuditPage"])
        return 404, {}, b"{}"

    httpd, port, recorded = _start_https_server(cert_path, key_path, handle)
    try:
        transport = HttpDeviceTransport(_make_config(tmp_path, port, pin), device_id=UUID(ID), access_token="tok")
        assert asyncio.run(transport.get_device(UUID(ID))) == Device.model_validate(EXAMPLES["Device"])
        assert asyncio.run(transport.ack_command(UUID(ID), UUID(ID), CommandAck.model_validate(EXAMPLES["CommandAck"]))) == Done(completed=True)
        with pytest.raises(ValueError):
            asyncio.run(transport.ack_command(UUID(ID), uuid4(), CommandAck.model_validate(EXAMPLES["CommandAck"])))
        assert asyncio.run(transport.ack_deletion(UUID(ID), DeletionAck.model_validate(EXAMPLES["DeletionAck"]))) == Done(completed=True)
        req_in = ChildRequestInput.model_validate(EXAMPLES["ChildRequestInput"])
        assert asyncio.run(transport.submit_child_request(UUID(ID), req_in)) == ChildRequest.model_validate(EXAMPLES["ChildRequest"])
        assert recorded[-1]["headers"]["idempotency-key"] == str(req_in.request_id)

        rr = ReportRange(start_day=date(2026, 12, 1), end_day=date(2026, 12, 5))
        assert asyncio.run(transport.fetch_child_report(UUID(ID), rr)) == ActivityReport.model_validate(EXAMPLES["ActivityReport"])
        assert asyncio.run(transport.fetch_child_audit(UUID(ID), cursor="abc", limit=10)) == AuditPage.model_validate(EXAMPLES["AuditPage"])
        with pytest.raises(ValueError):
            asyncio.run(transport.fetch_child_audit(UUID(ID), limit=25))
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_wss_receives_command_reauths_on_401_reconnects_after_pong_timeout_and_stops_on_410(tmp_path):
    cert_path, key_path, pin = generate_self_signed_cert(tmp_path)
    cmd_obj = Command.model_validate(EXAMPLES["Command"])
    received: list[Command] = []
    handshakes: list[str] = []
    ping_opcodes: list[int] = []

    async def scenario():
        ws_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ws_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ws_ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        conn_num = 0

        async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
            nonlocal conn_num
            try:
                raw_head = await reader.readuntil(b"\r\n\r\n")
                lines = raw_head.decode("iso-8859-1").split("\r\n")
                headers = {}
                for line in lines[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        headers[k.strip().lower()] = v.strip()
                handshakes.append(headers.get("authorization", ""))
                conn_num += 1

                if conn_num == 1:
                    writer.write(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
                    await writer.drain()
                    return
                if conn_num == 4:
                    writer.write(b"HTTP/1.1 410 Gone\r\nContent-Length: 0\r\n\r\n")
                    await writer.drain()
                    return

                ws_key = headers["sec-websocket-key"]
                accept = base64.b64encode(
                    hashlib.sha1((ws_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()
                ).decode("ascii")
                resp = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                )
                writer.write(resp.encode("ascii"))
                await writer.drain()

                if conn_num == 2:
                    writer.write(_encode_ws_server_frame(0x1, cmd_obj.model_dump_json().encode("utf-8")))
                    await writer.drain()
                    op, _ = await _read_ws_client_frame(reader)
                    ping_opcodes.append(op)
                    await asyncio.sleep(1.0)
                    return

                writer.write(_encode_ws_server_frame(0x8, struct.pack("!H", 1000)))
                await writer.drain()
            except (asyncio.IncompleteReadError, OSError):
                pass
            finally:
                writer.close()

        ws_server = await asyncio.start_server(handle_client, "127.0.0.1", 0, ssl=ws_ctx)
        port = ws_server.sockets[0].getsockname()[1]
        async with ws_server:
            bad_tr = HttpDeviceTransport(_make_config(tmp_path, port, "e" * 64), device_id=UUID(ID), access_token="old-tok")
            bad_ws = CommandWebSocketClient(bad_tr, UUID(ID), received.append)
            with pytest.raises(TransportError) as pin_exc:
                await bad_ws.run_forever(max_attempts=1)
            assert pin_exc.value.error_code == "TLS_PIN_MISMATCH"
            assert handshakes == []

            good_tr = HttpDeviceTransport(
                _make_config(tmp_path, port, pin),
                device_id=UUID(ID),
                access_token="old-tok",
                refresh_token="ref-tok",
            )

            async def fake_refresh():
                good_tr.access_token = "fresh-tok"
                return DeviceCredentials.model_validate(EXAMPLES["DeviceCredentials"])

            good_tr.refresh_tokens = fake_refresh
            good_ws = CommandWebSocketClient(
                good_tr,
                UUID(ID),
                received.append,
                ping_interval_sec=0.05,
                pong_timeout_sec=0.08,
                backoff_sec=(0.01,),
                jitter_fn=lambda: 0.0,
            )
            t0 = time.monotonic()
            with pytest.raises(DeviceRevokedError):
                await good_ws.run_forever(max_attempts=6)
            assert time.monotonic() - t0 < 0.8
            assert ping_opcodes == [0x9]
            assert received == [cmd_obj]
            assert handshakes == ["Bearer old-tok", "Bearer fresh-tok", "Bearer fresh-tok", "Bearer fresh-tok"]
            assert good_tr.revoked is True

    asyncio.run(scenario())


def test_refresh_tokens_expected_token_dedup_and_65536_ws_frame(tmp_path):
    async def scenario():
        cfg = _make_config(tmp_path, 8443, "a" * 64)
        tr = HttpDeviceTransport(cfg, device_id=UUID(ID), access_token="tok-1", refresh_token="ref-1")
        calls = 0

        async def fake_unlocked(idempotency_key=None):
            nonlocal calls
            calls += 1
            await asyncio.sleep(0.02)
            tr.access_token = f"tok-{calls + 1}"
            return DeviceCredentials.model_validate(EXAMPLES["DeviceCredentials"])

        tr._refresh_tokens_unlocked = fake_unlocked
        await asyncio.gather(
            tr.refresh_tokens(expected_access_token="tok-1"),
            tr.refresh_tokens(expected_access_token="tok-1"),
        )
        assert calls == 1 and tr.access_token == "tok-2"

        tr.revoked = True
        with pytest.raises(DeviceRevokedError):
            await tr.refresh_tokens(expected_access_token="tok-2")

        with pytest.raises(ValueError, match="125"):
            _encode_ws_client_frame(0x9, b"p" * 126)

        payload = b"x" * 65536
        frame = _encode_ws_client_frame(0x1, payload)
        assert (frame[1] & 0x7F) == 127
        reader = asyncio.StreamReader()
        reader.feed_data(frame)
        reader.feed_eof()
        fin, opcode, decoded = await _read_ws_frame(reader)
        assert fin is True and opcode == 0x1 and decoded == payload

    asyncio.run(scenario())

    cfg2 = _make_config(tmp_path / "cross_loop", 8443, "a" * 64)
    tr2 = HttpDeviceTransport(cfg2, device_id=UUID(ID), access_token="tok-a", refresh_token="ref-a")

    async def fake_ok(idempotency_key=None):
        tr2.access_token = "tok-b"
        return DeviceCredentials.model_validate(EXAMPLES["DeviceCredentials"])

    tr2._refresh_tokens_unlocked = fake_ok
    asyncio.run(tr2.refresh_tokens(expected_access_token="tok-a"))
    asyncio.run(tr2.refresh_tokens(expected_access_token="tok-b"))
    assert tr2.access_token == "tok-b"

    assert _parse_retry_after("nan") is None and _parse_retry_after("inf") is None

    async def batch3_checks():
        with pytest.raises(ValueError) as pw_exc:
            await tr2.revoke_device_as_parent(UUID(ID), "parent1", "MySecret9")
        assert "MySecret9" not in str(pw_exc.value) and pw_exc.value.__cause__ is None

        calls = {"n": 0}
        ws_tr = HttpDeviceTransport(cfg2, device_id=UUID(ID), access_token="t1", refresh_token="r1")
        ws = CommandWebSocketClient(ws_tr, UUID(ID), lambda _c: None, backoff_sec=(0.001,), jitter_fn=lambda: 0.0)

        async def flaky_connect(_tok=None):
            calls["n"] += 1
            if calls["n"] == 1:
                raise TransportError("big hdr", error_code="WS_HEADER_TOO_LARGE")
            if calls["n"] == 2:
                raise TransportError("401", status_code=401, error_code="UNAUTHORIZED")
            raise DeviceRevokedError("revoked", status_code=410, error_code="DEVICE_REVOKED")

        async def bad_refresh(expected_access_token=None):
            DeviceCredentials.model_validate({})

        ws._connect_and_handshake = flaky_connect
        ws_tr.refresh_tokens = bad_refresh
        with pytest.raises(DeviceRevokedError):
            await ws.run_forever(max_attempts=4)
        assert calls["n"] == 3

        bad_reader = asyncio.StreamReader()
        frag1 = struct.pack("!BBH", 0x01, 126, 40000) + (b"a" * 40000)
        frag2 = struct.pack("!BBH", 0x80, 126, 30000) + (b"b" * 30000)
        bad_reader.feed_data(frag1 + frag2)
        bad_reader.feed_eof()
        dummy_writer = type("_W", (), {"close": lambda self: None, "wait_closed": lambda self: asyncio.sleep(0)})()
        ws_frag = CommandWebSocketClient(ws_tr, UUID(ID), lambda _c: None)
        with pytest.raises(TransportError) as frag_exc:
            await ws_frag._serve_connection(bad_reader, dummy_writer)
        assert frag_exc.value.error_code == "WS_FRAME_TOO_LARGE"

    asyncio.run(batch3_checks())
