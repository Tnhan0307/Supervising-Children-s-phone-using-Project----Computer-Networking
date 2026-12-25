"""N3 named-pipe client. Không có fallback TCP không xác thực."""

import asyncio
import hashlib
from pathlib import Path
import struct
import sys
import time
from shared.models import IPCRequest, IPCResponse

MAX_FRAME = 65536
# Match the child account's DACL, which excludes FILE_CREATE_PIPE_INSTANCE.
PIPE_CLIENT_ACCESS = 0x0012019B


def crossed_warnings(previous: int | None, current: int) -> list[int]:
    """Các ngưỡng 10/5/1 phút vừa đi qua, phục vụ UI; không tự tính quota."""
    if previous is None or current >= previous:
        return []
    return [seconds for seconds in (600, 300, 60) if previous > seconds >= current]


def encode_request(request: IPCRequest) -> bytes:
    payload = request.model_dump_json(exclude_none=True).encode("utf-8")
    if len(payload) > MAX_FRAME:
        raise ValueError("IPC frame vượt 64 KiB")
    return struct.pack("<I", len(payload)) + payload


def decode_response(frame: bytes, request: IPCRequest) -> IPCResponse:
    if len(frame) < 4:
        raise ValueError("Thiếu IPC length header")
    length = struct.unpack("<I", frame[:4])[0]
    if not 0 < length <= MAX_FRAME or len(frame) != length + 4:
        raise ValueError("IPC frame sai kích thước")
    response = IPCResponse.model_validate_json(frame[4:].decode("utf-8"))
    if response.request_id != request.request_id:
        raise ValueError("IPC response sai request_id")
    return response


class WindowsPipeChannel:
    def __init__(
        self, pipe_name, service_executable: Path, service_sha256, timeout_sec=2.0
    ):
        if not pipe_name.startswith("\\\\.\\pipe\\OGK."):
            raise ValueError("Cần pipe OGK của device và user session")
        if len(service_sha256) != 64 or any(
            char not in "0123456789abcdef" for char in service_sha256
        ):
            raise ValueError("Cần SHA-256 executable tin cậy")
        if not service_executable.is_absolute():
            raise ValueError("Cần đường dẫn tuyệt đối executable service")
        self.pipe_name, self.executable = pipe_name, service_executable
        self.sha256, self.timeout = service_sha256, timeout_sec

    def verify_server(self, handle):
        import ctypes
        from ctypes import wintypes
        import psutil
        import win32security

        descriptor = win32security.GetSecurityInfo(
            handle,
            win32security.SE_FILE_OBJECT,
            win32security.OWNER_SECURITY_INFORMATION,
        )
        sid = descriptor.GetSecurityDescriptorOwner()
        if sid is None or win32security.ConvertSidToStringSid(sid) != "S-1-5-18":
            raise PermissionError("Pipe phải thuộc sở hữu của LocalSystem")

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        get_pid = kernel.GetNamedPipeServerProcessId
        get_pid.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
        get_pid.restype = wintypes.BOOL
        pid = wintypes.ULONG()
        if not get_pid(int(handle), ctypes.byref(pid)):
            raise OSError(ctypes.get_last_error(), "Không xác minh được server pipe")
        executable = Path(psutil.Process(pid.value).exe())
        if executable.resolve() != self.executable.resolve():
            raise PermissionError("Executable server không khớp")
        with executable.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if digest != self.sha256:
            raise PermissionError("Hash executable server không khớp")

    def _open_pipe(self, deadline):
        import pywintypes
        import win32file
        import winerror

        for attempt in range(3):
            try:
                return win32file.CreateFile(
                    self.pipe_name, PIPE_CLIENT_ACCESS, 0, None, 3, 0x40000000, None
                )
            except pywintypes.error as exc:
                remaining = deadline - time.monotonic()
                if (
                    attempt == 2
                    or remaining <= 0
                    or exc.winerror
                    not in (winerror.ERROR_FILE_NOT_FOUND, winerror.ERROR_PIPE_BUSY)
                ):
                    raise
                time.sleep(min(0.04, remaining))

    def exchange(self, frame):
        if sys.platform != "win32":
            raise OSError("Named pipe cần Windows")
        import pywintypes
        import win32event
        import win32file
        import winerror

        deadline = time.monotonic() + self.timeout
        handle = self._open_pipe(deadline)

        def transfer(size=None, data=None):
            event = win32event.CreateEvent(None, True, False, None)
            overlapped = pywintypes.OVERLAPPED()
            overlapped.hEvent = event
            buffer = win32file.AllocateReadBuffer(size) if data is None else None
            try:
                status, _ = (
                    win32file.ReadFile(handle, buffer, overlapped)
                    if data is None
                    else win32file.WriteFile(handle, data, overlapped)
                )
                if status == 997:
                    remaining = max(0, int((deadline - time.monotonic()) * 1000))
                    if win32event.WaitForSingleObject(event, remaining) != 0:
                        # The request and cancellation run on the same worker thread.
                        win32file.CancelIo(handle)
                        try:
                            win32file.GetOverlappedResult(handle, overlapped, True)
                        except pywintypes.error as exc:
                            if exc.winerror != winerror.ERROR_OPERATION_ABORTED:
                                raise
                        raise TimeoutError("IPC server chưa phản hồi")
                count = win32file.GetOverlappedResult(handle, overlapped, False)
                return bytes(buffer[:count]) if data is None else count
            finally:
                event.Close()

        def read_exact(size):
            result = bytearray()
            while len(result) < size:
                block = transfer(size=size - len(result))
                if not block:
                    raise ConnectionError("Pipe đóng trước khi nhận đủ frame")
                result.extend(block)
            return bytes(result)

        try:
            self.verify_server(handle)
            offset = 0
            while offset < len(frame):
                count = transfer(data=frame[offset:])
                if not count:
                    raise ConnectionError("Không ghi được frame")
                offset += count
            header = read_exact(4)
            size = struct.unpack("<I", header)[0]
            if not 0 < size <= MAX_FRAME:
                raise ValueError("IPC response vượt giới hạn")
            return header + read_exact(size)
        finally:
            handle.Close()


class TrayClient:
    def __init__(self, channel):
        self.channel = channel

    async def call(self, request: IPCRequest) -> IPCResponse:
        frame = await asyncio.to_thread(self.channel.exchange, encode_request(request))
        response = decode_response(frame, request)
        if response.error:
            raise RuntimeError(response.error.message)
        return response
