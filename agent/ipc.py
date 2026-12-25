import asyncio
from datetime import datetime, timezone
import inspect
import json
import math
import os
from pathlib import Path
import struct
import threading
from uuid import UUID
from zoneinfo import ZoneInfo

from pydantic import ValidationError

from agent.config import PipePeerAuthenticator, PipePeerIdentity
from shared.models import Done, ErrorDetail, IPCRequest, IPCResponse, ReportRange

MAX_FRAME_BYTES = 65536
RPC_TIMEOUT_SEC = 2.0

def encode_frame(payload: bytes) -> bytes:
    if not isinstance(payload, (bytes, bytearray)) or not 1 <= len(payload) <= MAX_FRAME_BYTES:
        raise ValueError(f"Frame payload phải từ 1 tới {MAX_FRAME_BYTES} bytes")
    return struct.pack("<I", len(payload)) + bytes(payload)

def decode_frame(raw: bytes) -> bytes:
    if not isinstance(raw, (bytes, bytearray)) or len(raw) < 4:
        raise ValueError("Frame thiếu header độ dài 4 byte")
    length = struct.unpack("<I", raw[:4])[0]
    if not 1 <= length <= MAX_FRAME_BYTES:
        raise ValueError(f"Độ dài frame không hợp lệ: {length}")
    if len(raw) != 4 + length:
        raise ValueError("Kích thước frame không khớp header độ dài")
    return bytes(raw[4:])

def write_device_public_file(path: Path | str, device_id: UUID) -> Path:
    if not isinstance(device_id, UUID):
        raise ValueError("device_id phải là UUID hợp lệ")
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.with_name(f"{target.name}.tmp")
    content = json.dumps({"schema_version": "1.0", "device_id": str(device_id)}, indent=2) + "\n"
    tmp_path.write_text(content, encoding="utf-8")
    os.replace(tmp_path, target)
    return target

def _error_response(request_id: UUID, code: str, message: str) -> IPCResponse:
    return IPCResponse(request_id=request_id, error=ErrorDetail(code=code, message=message, owner="N2"))

def _extract_request_id(raw_or_payload: bytes, framed: bool = False) -> UUID:
    try:
        data = raw_or_payload[4:] if framed and len(raw_or_payload) >= 4 else raw_or_payload
        parsed = json.loads(data.decode("utf-8"))
        if isinstance(parsed, dict) and isinstance(parsed.get("request_id"), str):
            return UUID(parsed["request_id"])
    except Exception:
        pass
    return UUID(int=0)

class NamedPipeServer:
    """Máy chủ IPC Named Pipe: framing 64 KiB, allowlist 6 method, dedupe ghi và xác thực peer từ OS."""
    def __init__(self, runtime=None, expected_sid: str | None = None, expected_session_id: int | None = None,
                 peer_authenticator: PipePeerAuthenticator | None = None, on_child_request=None,
                 on_report=None, on_audit=None, session=None, rpc_timeout_sec: float = RPC_TIMEOUT_SEC) -> None:
        if isinstance(rpc_timeout_sec, bool) or not isinstance(rpc_timeout_sec, (int, float)) or not math.isfinite(rpc_timeout_sec) or rpc_timeout_sec <= 0:
            raise ValueError("rpc_timeout_sec phải lớn hơn 0")
        self.runtime = runtime
        self.expected_sid = expected_sid
        self.expected_session_id = expected_session_id
        self.peer_authenticator = peer_authenticator
        self._on_child_request = on_child_request
        self._on_report = on_report
        self._on_audit = on_audit
        self._session = session
        self.rpc_timeout_sec = float(rpc_timeout_sec)
        self._write_dedupe: dict[UUID, dict] = {}
        self._dedupe_lock = threading.Lock()

    @staticmethod
    def pipe_name(device_id: UUID, session_id: int) -> str:
        if not isinstance(device_id, UUID):
            raise ValueError("device_id phải là UUID hợp lệ")
        if isinstance(session_id, bool) or not isinstance(session_id, int) or session_id < 0:
            raise ValueError("session_id phải là số nguyên >= 0")
        return f"\\\\.\\pipe\\OGK.{device_id}.{session_id}"

    def verify_peer(self, peer: PipePeerIdentity) -> bool:
        if (
            not isinstance(peer, PipePeerIdentity)
            or not isinstance(peer.sid, str)
            or not peer.sid.strip()
            or isinstance(peer.session_id, bool)
            or not isinstance(peer.session_id, int)
            or peer.session_id < 0
            or not isinstance(peer.is_admin, bool)
        ):
            return False
        if self.expected_session_id is not None and peer.session_id != self.expected_session_id:
            return False
        if self.expected_sid is not None and peer.sid != self.expected_sid and not peer.is_admin:
            return False
        return True

    def _default_today_range(self) -> ReportRange:
        if self.runtime is not None:
            now_utc = self.runtime.time_tracker.estimated_utc()
            policy = self.runtime.policy
            if policy is not None:
                today = now_utc.astimezone(ZoneInfo(policy.schedule.timezone)).date()
                return ReportRange(start_day=today, end_day=today)
            today = now_utc.date()
            return ReportRange(start_day=today, end_day=today)
        today = datetime.now(timezone.utc).date()
        return ReportRange(start_day=today, end_day=today)

    def _remember_write(self, keys: tuple[UUID, ...], body_sig: tuple, result) -> None:
        record = {"body_sig": body_sig, "result": result}
        for key in keys:
            self._write_dedupe[key] = record
        while len(self._write_dedupe) > 512:
            oldest = next(iter(self._write_dedupe))
            del self._write_dedupe[oldest]

    def dispatch(self, request: IPCRequest) -> IPCResponse:
        req_id = request.request_id
        method = request.method
        if method not in {"status", "ui_presence", "more_time", "wrong_block", "report", "audit"}:
            return _error_response(req_id, "METHOD_NOT_ALLOWED", "Method IPC không được phép")

        try:
            if method == "status":
                if self.runtime is None:
                    return _error_response(req_id, "SERVICE_UNAVAILABLE", "AgentRuntime chưa sẵn sàng")
                return IPCResponse(request_id=req_id, result=self.runtime.get_tray_status())

            if method == "ui_presence":
                if self.runtime is None:
                    return _error_response(req_id, "SERVICE_UNAVAILABLE", "AgentRuntime chưa sẵn sàng")
                self.runtime.record_ui_presence(bool(request.ui_visible))
                return IPCResponse(request_id=req_id, result=Done(completed=True))

            if method in {"more_time", "wrong_block"}:
                child_req = request.child_request
                body_sig = (method, child_req.request_id, child_req.kind, child_req.requested_sec, child_req.domain)
                with self._dedupe_lock:
                    by_req = self._write_dedupe.get(req_id)
                    by_child = self._write_dedupe.get(child_req.request_id)
                    if by_req is not None and by_req["body_sig"] != body_sig:
                        return _error_response(req_id, "CONFLICT", "request_id đã được dùng cho nội dung khác")
                    if by_child is not None and by_child["body_sig"] != body_sig:
                        return _error_response(req_id, "CONFLICT", "request_id đã được dùng cho nội dung khác")
                    if by_req is not None and by_child is not None and by_req["result"] != by_child["result"]:
                        return _error_response(req_id, "CONFLICT", "request_id đã được dùng cho nội dung khác")
                    matched = by_req or by_child
                    if matched is not None:
                        if by_req is None:
                            self._remember_write((req_id,), body_sig, matched["result"])
                        return IPCResponse(request_id=req_id, result=matched["result"])
                if self._on_child_request is None:
                    return _error_response(req_id, "SERVICE_UNAVAILABLE", "Chưa nối handler gửi yêu cầu trẻ")
                created = self._on_child_request(child_req)
                with self._dedupe_lock:
                    self._remember_write((req_id, child_req.request_id), body_sig, created)
                return IPCResponse(request_id=req_id, result=created)

            if method == "report":
                if self._on_report is None:
                    return _error_response(req_id, "SERVICE_UNAVAILABLE", "Chưa nối handler lấy báo cáo")
                report_range = request.report_range or self._default_today_range()
                return IPCResponse(request_id=req_id, result=self._on_report(report_range))

            if self._on_audit is None:
                return _error_response(req_id, "SERVICE_UNAVAILABLE", "Chưa nối handler lấy nhật ký kiểm toán")
            return IPCResponse(request_id=req_id, result=self._on_audit(request.audit_cursor, request.audit_limit))
        except TimeoutError:
            return _error_response(req_id, "RPC_TIMEOUT", "Quá thời gian xử lý yêu cầu IPC")
        except Exception:
            return _error_response(req_id, "UPSTREAM_ERROR", "Không thể xử lý yêu cầu IPC")

    def handle_raw_frame(self, raw: bytes, peer_identity: PipePeerIdentity) -> bytes:
        if not self.verify_peer(peer_identity):
            err = _error_response(UUID(int=0), "UNAUTHORIZED_PEER", "Peer không được cấp quyền truy cập pipe")
            return encode_frame(err.model_dump_json().encode("utf-8"))

        if isinstance(raw, (bytes, bytearray)) and len(raw) >= 4:
            declared = struct.unpack("<I", raw[:4])[0]
            if declared > MAX_FRAME_BYTES:
                err = _error_response(UUID(int=0), "FRAME_TOO_LARGE", "Frame yêu cầu vượt quá giới hạn 64 KiB")
                return encode_frame(err.model_dump_json().encode("utf-8"))

        try:
            payload = decode_frame(raw)
        except ValueError:
            err = _error_response(UUID(int=0), "INVALID_FRAME", "Khung dữ liệu IPC không hợp lệ")
            return encode_frame(err.model_dump_json().encode("utf-8"))

        try:
            request = IPCRequest.model_validate_json(payload)
        except ValidationError:
            req_id = _extract_request_id(payload, framed=False)
            err = _error_response(req_id, "INVALID_REQUEST", "Yêu cầu IPC không đúng hợp đồng")
            return encode_frame(err.model_dump_json().encode("utf-8"))

        response = self.dispatch(request)
        resp_bytes = response.model_dump_json().encode("utf-8")
        if len(resp_bytes) > MAX_FRAME_BYTES:
            err = _error_response(
                request.request_id,
                "FRAME_TOO_LARGE",
                "Phản hồi vượt quá giới hạn 64 KiB; hãy giảm audit_limit hoặc mở child-view web",
            )
            resp_bytes = err.model_dump_json().encode("utf-8")
        return encode_frame(resp_bytes)

    async def serve_authenticated_session(self, session=None) -> None:
        active = session if session is not None else self._session
        if active is None or self.peer_authenticator is None:
            raise ValueError("Cần session và peer_authenticator để phục vụ phiên Named Pipe")
        try:
            handle = getattr(active, "pipe_handle", active)
            peer = None
            while True:
                try:
                    raw_frame = active.read_frame()
                    if inspect.isawaitable(raw_frame):
                        raw_frame = await raw_frame
                except (BrokenPipeError, ConnectionResetError, EOFError):
                    break
                if not raw_frame:
                    break
                if peer is None:
                    peer = self.peer_authenticator.authenticate_peer(handle)
                    if not self.verify_peer(peer):
                        raise PermissionError("Peer không được cấp quyền kết nối Named Pipe")
                try:
                    resp_raw = await asyncio.wait_for(
                        asyncio.to_thread(self.handle_raw_frame, raw_frame, peer),
                        timeout=self.rpc_timeout_sec,
                    )
                except TimeoutError:
                    req_id = _extract_request_id(raw_frame, framed=True)
                    err = _error_response(req_id, "RPC_TIMEOUT", "Quá thời gian xử lý RPC (2s)")
                    resp_raw = encode_frame(err.model_dump_json().encode("utf-8"))
                try:
                    write_res = active.write_frame(resp_raw)
                    if inspect.isawaitable(write_res):
                        await write_res
                except (BrokenPipeError, ConnectionResetError, EOFError):
                    break
        finally:
            close_fn = getattr(active, "close", None)
            if close_fn is not None:
                res = close_fn()
                if inspect.isawaitable(res):
                    await res
