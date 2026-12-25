from pathlib import Path
from uuid import uuid4
from fastapi.testclient import TestClient
import pytest
from dashboard.preview import create_preview_app
from dashboard.demo_store import CHILD_IDS, DEVICE_IDS


@pytest.fixture
def preview(tmp_path):
    app = create_preview_app(tmp_path / "demo.json", allow_test_client=True)
    with TestClient(app) as client:
        session = client.post("/api/v1/auth/login", json={
            "username": "phuhuynh", "password": "OpenGuardParent",
        }).json()
        client.headers.update({"X-CSRF-Token": session["csrf_token"]})
        yield client


def test_preview_is_loopback_only_by_default(tmp_path):
    with TestClient(create_preview_app(tmp_path / "demo.json")) as client:
        assert client.get("/").status_code == 403


def test_mutation_requires_csrf(preview):
    preview.headers.pop("X-CSRF-Token")
    response = preview.post(
        "/api/v1/children",
        json={"display_name": "Test"},
        headers={"Idempotency-Key": str(uuid4())},
    )
    assert response.status_code == 403


def test_complete_ui_data_and_policy_version_conflict(preview):
    child = str(CHILD_IDS[0])
    view = preview.get(f"/api/v1/children/{child}/policy").json()
    headers = {"Idempotency-Key": str(uuid4()), "If-Match": f'"{view["version"]}"'}
    view["policy"]["quota"]["weekday_sec"] = 8100
    response = preview.put(
        f"/api/v1/children/{child}/policy", json=view["policy"], headers=headers
    )
    assert response.status_code == 200
    assert response.json()["payload"]["version"] == view["version"] + 1
    assert (
        preview.put(
            f"/api/v1/children/{child}/policy", json=view["policy"], headers=headers
        ).json()
        == response.json()
    )
    headers["Idempotency-Key"] = str(uuid4())
    assert (
        preview.put(
            f"/api/v1/children/{child}/policy", json=view["policy"], headers=headers
        ).status_code
        == 409
    )
    assert len(preview.get(f"/api/v1/children/{child}/audit").json()["items"]) == 1


def test_child_request_and_repeated_decision_add_only_once(preview):
    child, device = str(CHILD_IDS[0]), str(DEVICE_IDS[0])
    row = {
        "request_id": str(uuid4()),
        "kind": "more_time",
        "requested_sec": 900,
        "domain": None,
        "reason": "Con cần hoàn thành bài tập Toán.",
    }
    posted = preview.post(
        f"/api/v1/devices/{device}/requests",
        json=row,
        headers={"Idempotency-Key": str(uuid4())},
    )
    assert posted.status_code == 200
    assert posted.json()["reason"] == row["reason"]
    requests = preview.get(f"/api/v1/children/{child}/requests").json()["items"]
    assert (
        next(item for item in requests if item["request_id"] == row["request_id"])[
            "reason"
        ]
        == row["reason"]
    )
    endpoint = f"/api/v1/children/{child}/requests/{row['request_id']}/decision"
    headers = {"Idempotency-Key": str(uuid4())}
    for _ in range(2):
        assert (
            preview.post(
                endpoint,
                json={"decision": "approved", "reason": "Đồng ý"},
                headers=headers,
            ).status_code
            == 200
        )
    assert preview.get("/api/v1/preview/context").json()["bonuses"][child] == 900


def test_deletion_keeps_pending_instead_of_claiming_agent_ack(preview):
    child = str(CHILD_IDS[0])
    response = preview.delete(
        f"/api/v1/children/{child}/data", headers={"Idempotency-Key": str(uuid4())}
    )
    assert response.status_code == 200 and response.json()["status"] == "pending_agent"
    report = preview.get(
        f"/api/v1/children/{child}/reports?start_day=2026-12-10&end_day=2026-12-10"
    ).json()
    assert report["days"][0]["active_sec"] == 0


def test_web_pages_and_static_assets_have_clear_preview_label(preview):
    for path in [
        "/",
        "/reports",
        "/policies",
        "/requests",
        "/devices",
        "/audit",
        "/privacy",
        "/child",
        "/login",
    ]:
        response = preview.get(path)
        assert response.status_code == 200
        assert 'data-mode="demo"' in response.text
        assert "Dữ liệu hư cấu" in response.text
    assert preview.get("/assets/app.js").status_code == 200
    assert preview.get("/assets/styles.css").status_code == 200


def test_child_session_is_scoped_and_can_request_time(preview):
    child_client = TestClient(preview.app)
    assert child_client.get("/api/v1/auth/session").status_code == 401
    assert child_client.post("/api/v1/auth/login", json={
        "username": "con", "password": "wrong-password",
    }).status_code == 401
    login = child_client.post("/api/v1/auth/login", json={
        "username": "con", "password": "OpenGuardChild",
    })
    assert login.json()["principal"]["role"] == "child-view"
    assert login.json()["principal"]["child_ids"] == [str(CHILD_IDS[0])]
    child_client.headers["X-CSRF-Token"] = login.json()["csrf_token"]
    own = f"/api/v1/children/{CHILD_IDS[0]}"
    other = f"/api/v1/children/{CHILD_IDS[1]}"
    assert child_client.get(other).status_code == 404
    assert child_client.get(other + "/reports/pdf", params={
        "start_day": "2026-12-10", "end_day": "2026-12-10",
    }).status_code == 404
    assert child_client.post("/api/v1/children", json={}).status_code == 403
    assert child_client.put(own + "/policy", json={}).status_code == 403
    request_id = str(uuid4())
    posted = child_client.post(own + "/requests", json={
        "request_id": request_id, "device_id": str(DEVICE_IDS[0]),
        "kind": "more_time", "requested_sec": 900, "reason": "Con cần làm bài.",
    }, headers={"Idempotency-Key": str(uuid4())})
    assert posted.status_code == 200, posted.text
    decision = own + f"/requests/{request_id}/decision"
    headers = {"Idempotency-Key": str(uuid4())}
    body = {"decision": "approved", "reason": "Đồng ý"}
    assert child_client.post(decision, json=body, headers=headers).status_code == 403
    assert preview.post(decision, json=body, headers=headers).status_code == 200
    assert child_client.get(own + "/requests").json()["items"][0]["response_reason"] == "Đồng ý"
    assert child_client.get("/api/v1/preview/context").json()["bonuses"] == {
        str(CHILD_IDS[0]): 900,
    }
    assert child_client.post("/api/v1/auth/logout").status_code == 200
    assert child_client.get(own).status_code == 401
    assert preview.get(own).status_code == 200
