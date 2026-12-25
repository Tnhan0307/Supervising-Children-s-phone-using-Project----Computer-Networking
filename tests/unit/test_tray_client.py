import asyncio
import json
from pathlib import Path
import struct
import sys
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import uuid4
import pytest
from dashboard.pipe_client import (
    TrayClient,
    WindowsPipeChannel,
    crossed_warnings,
    decode_response,
    encode_request,
)
from dashboard.preview_channel import PreviewAPIChannel
from shared.models import Done, IPCRequest, IPCResponse, TrayStatus


def response_frame(request, result):
    payload = (
        IPCResponse(request_id=request.request_id, result=result)
        .model_dump_json()
        .encode()
    )
    return struct.pack("<I", len(payload)) + payload


def test_warning_thresholds_only_when_crossing_down():
    assert crossed_warnings(None, 600) == []
    assert crossed_warnings(620, 590) == [600]
    assert crossed_warnings(600, 599) == []
    assert crossed_warnings(320, 55) == [300, 60]
    assert crossed_warnings(55, 900) == []


def test_ipc_frame_round_trip_and_correlation():
    request = IPCRequest(request_id=uuid4(), method="status")
    frame = encode_request(request)
    assert struct.unpack("<I", frame[:4])[0] == len(frame) - 4
    assert IPCRequest.model_validate_json(frame[4:]) == request
    other = IPCRequest(request_id=uuid4(), method="status")
    with pytest.raises(ValueError):
        decode_response(response_frame(other, Done(completed=True)), request)


@pytest.mark.parametrize(
    "frame", [b"", b"123", struct.pack("<I", 70000), struct.pack("<I", 2) + b"{}extra"]
)
def test_ipc_rejects_bad_length(frame):
    with pytest.raises(ValueError):
        decode_response(frame, IPCRequest(request_id=uuid4(), method="status"))


def test_native_transport_requires_trusted_server_configuration():
    with pytest.raises(ValueError):
        WindowsPipeChannel("tcp://localhost:1", Path("C:/service.exe"), "0" * 64)
    with pytest.raises(ValueError):
        WindowsPipeChannel(
            "\\\\.\\pipe\\OGK.device.session", Path("C:/service.exe"), "bad"
        )


class FakeWinError(OSError):
    def __init__(self, winerror):
        self.winerror = winerror


def test_pipe_open_retries_transient_errors_with_child_access(monkeypatch, tmp_path):
    from dashboard import pipe_client

    handle = object()
    create_file = Mock(side_effect=[FakeWinError(2), FakeWinError(231), handle])
    sleep = Mock()
    monkeypatch.setitem(
        sys.modules, "win32file", SimpleNamespace(CreateFile=create_file)
    )
    monkeypatch.setitem(sys.modules, "pywintypes", SimpleNamespace(error=FakeWinError))
    monkeypatch.setitem(
        sys.modules,
        "winerror",
        SimpleNamespace(ERROR_FILE_NOT_FOUND=2, ERROR_PIPE_BUSY=231),
    )
    monkeypatch.setattr(pipe_client.time, "sleep", sleep)
    channel = WindowsPipeChannel(
        r"\\.\pipe\OGK.device.session", tmp_path / "service.exe", "0" * 64
    )

    assert channel._open_pipe(pipe_client.time.monotonic() + 1) is handle
    assert create_file.call_count == sleep.call_count + 1 == 3
    assert create_file.call_args.args[1] == 0x0012019B
    create_file.reset_mock(side_effect=True)
    create_file.side_effect = FakeWinError(5)
    with pytest.raises(FakeWinError):
        channel._open_pipe(pipe_client.time.monotonic() + 1)
    create_file.assert_called_once()


def test_pipe_refuses_handle_with_non_system_owner(monkeypatch, tmp_path):
    security = SimpleNamespace(
        GetSecurityInfo=Mock(
            return_value=SimpleNamespace(
                GetSecurityDescriptorOwner=lambda: "S-1-5-21-1",
            )
        ),
        ConvertSidToStringSid=str,
        SE_FILE_OBJECT=1,
        OWNER_SECURITY_INFORMATION=1,
    )
    monkeypatch.setitem(sys.modules, "win32security", security)
    monkeypatch.setitem(sys.modules, "psutil", SimpleNamespace())
    channel = WindowsPipeChannel(
        r"\\.\pipe\OGK.device.session", tmp_path / "service.exe", "0" * 64
    )
    handle = object()
    with pytest.raises(PermissionError, match="LocalSystem"):
        channel.verify_server(handle)
    security.GetSecurityInfo.assert_called_once_with(handle, 1, 1)


def test_pipe_timeout_cancels_and_waits_before_closing(monkeypatch, tmp_path):
    handle = Mock()
    event = Mock()
    sequence = Mock()
    sequence.finish.side_effect = FakeWinError(995)
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setitem(
        sys.modules,
        "pywintypes",
        SimpleNamespace(error=FakeWinError, OVERLAPPED=SimpleNamespace),
    )
    monkeypatch.setitem(
        sys.modules, "winerror", SimpleNamespace(ERROR_OPERATION_ABORTED=995)
    )
    monkeypatch.setitem(
        sys.modules,
        "win32event",
        SimpleNamespace(
            CreateEvent=Mock(return_value=event),
            WaitForSingleObject=Mock(return_value=258),
        ),
    )
    monkeypatch.setitem(
        sys.modules,
        "win32file",
        SimpleNamespace(
            WriteFile=Mock(return_value=(997, None)),
            CancelIo=sequence.cancel,
            GetOverlappedResult=sequence.finish,
        ),
    )
    channel = WindowsPipeChannel(
        r"\\.\pipe\OGK.device.session", tmp_path / "service.exe", "0" * 64
    )
    monkeypatch.setattr(channel, "_open_pipe", Mock(return_value=handle))
    monkeypatch.setattr(channel, "verify_server", Mock())
    with pytest.raises(TimeoutError):
        channel.exchange(b"request")
    assert [call[0] for call in sequence.mock_calls] == ["cancel", "finish"]
    sequence.cancel.assert_called_once_with(handle)
    assert sequence.finish.call_args.args[2] is True
    event.Close.assert_called_once()
    handle.Close.assert_called_once()


def test_preview_channel_returns_typed_status_and_records_request(tmp_path):
    from shared.models import ChildRequestInput

    from fastapi.testclient import TestClient
    from dashboard.preview import create_preview_app

    http = TestClient(
        create_preview_app(tmp_path / "demo.json", allow_test_client=True)
    )
    client = TrayClient(PreviewAPIChannel(client=http))
    result = asyncio.run(client.call(IPCRequest(request_id=uuid4(), method="status")))
    assert isinstance(result.result, TrayStatus)
    assert result.result.remaining_sec == 2760
    request = IPCRequest(
        request_id=uuid4(),
        method="more_time",
        child_request=ChildRequestInput(
            request_id=uuid4(),
            kind="more_time",
            requested_sec=900,
            reason="Con cần làm bài tập.",
        ),
    )
    first = asyncio.run(client.call(request))
    second = asyncio.run(client.call(request))
    assert first.result.request_id == second.result.request_id
    assert first.result.reason == "Con cần làm bài tập."
    assert (
        len(
            json.loads((tmp_path / "demo.json").read_text(encoding="utf-8"))["requests"]
        )
        == 5
    )
    # Thay đổi từ web phải hiện ở tray, không dùng một JSON store bị stale.
    from dashboard.demo_store import CHILD_IDS

    child = str(CHILD_IDS[0])
    parent = TestClient(http.app)
    parent_session = parent.post(
        "/api/v1/auth/login",
        json={
            "username": "phuhuynh",
            "password": "OpenGuardParent",
        },
    ).json()
    view = parent.get(f"/api/v1/children/{child}/policy").json()
    view["policy"]["quota"]["weekday_sec"] += 600
    result = parent.put(
        f"/api/v1/children/{child}/policy",
        json=view["policy"],
        headers={
            "X-CSRF-Token": parent_session["csrf_token"],
            "Idempotency-Key": str(uuid4()),
            "If-Match": f'"{view["version"]}"',
        },
    )
    assert result.status_code == 200
    status = asyncio.run(client.call(IPCRequest(request_id=uuid4(), method="status")))
    assert status.result.remaining_sec == 3360
    http.close()
