import asyncio
import json
from pathlib import Path
import struct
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
    parent_session = parent.post("/api/v1/auth/login", json={
        "username": "phuhuynh", "password": "OpenGuardParent",
    }).json()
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
