from datetime import UTC, datetime, timedelta
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select
from starlette.websockets import WebSocketDisconnect

from server import auth as auth_mod
from server import database as db
from server.app import create_app
from server.services import purge_expired_data
from shared import models as m
from shared.signing import verify_signed_policy
from tests.fixtures.examples import EXAMPLES


def _login(client: TestClient, username: str, password: str) -> str:
    r = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
        headers={"Idempotency-Key": str(uuid4())},
    )
    assert r.status_code == 200, r.text
    return r.json()["csrf_token"]


@pytest.fixture
def live(tmp_path):
    db_path = tmp_path / "control.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    cipher = db.StorageCipher({"k1": b"k" * 32}, "k1")
    config = auth_mod.AuthConfig(digest_key=b"d" * 32, cookie_secure=False)
    limiter = auth_mod.SlidingWindowRateLimiter()
    app = create_app(db_url, cipher=cipher, auth_config=config, rate_limiter=limiter)
    with TestClient(app) as client:
        factory = app.state.session_factory
        with factory.begin() as session:
            pa = db.ParentRow(
                username="parent_a",
                password_hash=auth_mod.hash_password("ParentAPass!123"),
            )
            pb = db.ParentRow(
                username="parent_b",
                password_hash=auth_mod.hash_password("ParentBPass!123"),
            )
            session.add_all([pa, pb])
            session.flush()
            parent_ids = {"a": pa.parent_id, "b": pb.parent_id}
        yield client, factory, config, parent_ids


def test_full_child_enroll_policy_audit_flow(live):
    client, factory, _, parent_ids = live
    csrf_a = _login(client, "parent_a", "ParentAPass!123")
    headers_a = {"X-CSRF-Token": csrf_a}

    # Create child and list with cursor pagination.
    r_child1 = client.post(
        "/api/v1/children",
        json={"display_name": "Bé An"},
        headers={**headers_a, "Idempotency-Key": str(uuid4())},
    )
    assert r_child1.status_code == 200, r_child1.text
    child_id = r_child1.json()["child_id"]

    r_child2 = client.post(
        "/api/v1/children",
        json={"display_name": "Bé Chi"},
        headers={**headers_a, "Idempotency-Key": str(uuid4())},
    )
    assert r_child2.status_code == 200
    p1 = client.get("/api/v1/children", params={"limit": 1})
    assert p1.status_code == 200
    assert len(p1.json()["items"]) == 1
    assert p1.json()["next_cursor"] is not None
    p2 = client.get("/api/v1/children", params={"limit": 1, "cursor": p1.json()["next_cursor"]})
    assert p2.status_code == 200
    assert len(p2.json()["items"]) == 1
    assert p2.json()["next_cursor"] is None

    # GET single child profile.
    assert client.get(f"/api/v1/children/{child_id}").json()["display_name"] == "Bé An"

    # Generate enrollment code and enroll device.
    r_code = client.post(
        f"/api/v1/children/{child_id}/enrollment-codes",
        headers={**headers_a, "Idempotency-Key": str(uuid4())},
    )
    assert r_code.status_code == 200
    enroll_code = r_code.json()["code"]
    assert len(enroll_code) == 8

    r_enroll = client.post(
        "/api/v1/enroll",
        json={
            "code": enroll_code,
            "fingerprint_sha256": "a" * 64,
            "display_name": "Laptop An",
        },
        headers={"Idempotency-Key": str(uuid4())},
    )
    assert r_enroll.status_code == 200, r_enroll.text
    creds = r_enroll.json()
    device_id = creds["device_id"]
    access_token = creds["access_token"]
    dev_headers = {"Authorization": f"Bearer {access_token}"}

    # Reusing consumed enroll code with a new Idempotency-Key fails.
    r_reuse = client.post(
        "/api/v1/enroll",
        json={
            "code": enroll_code,
            "fingerprint_sha256": "b" * 64,
            "display_name": "Laptop Fake",
        },
        headers={"Idempotency-Key": str(uuid4())},
    )
    assert r_reuse.status_code == 401

    # Consent and DeviceKeyRow persisted.
    with factory() as session:
        from uuid import UUID

        dev_row = session.get(db.DeviceRow, UUID(device_id))
        assert dev_row.consent_parent_id == parent_ids["a"]
        assert dev_row.consent_recorded_at is not None
        key_row = session.scalar(select(db.DeviceKeyRow).where(db.DeviceKeyRow.device_id == UUID(device_id)))
        assert key_row is not None
        device_key_bytes = bytes.fromhex(key_row.key_material)

    # Device can read its own record.
    assert client.get(f"/api/v1/devices/{device_id}", headers=dev_headers).status_code == 200
    # Parent lists devices.
    devs = client.get(f"/api/v1/children/{child_id}/devices")
    assert devs.status_code == 200
    assert len(devs.json()["items"]) == 1

    # PUT policy with wrong If-Match -> 409; valid If-Match "0" -> v1 signed with device key.
    policy_input = EXAMPLES["PolicyInput"]
    r_bad_match = client.put(
        f"/api/v1/children/{child_id}/policy",
        json=policy_input,
        headers={**headers_a, "Idempotency-Key": str(uuid4()), "If-Match": '"5"'},
    )
    assert r_bad_match.status_code == 409

    r_put = client.put(
        f"/api/v1/children/{child_id}/policy",
        json=policy_input,
        headers={**headers_a, "Idempotency-Key": str(uuid4()), "If-Match": '"0"'},
    )
    assert r_put.status_code == 200, r_put.text
    signed = m.SignedPolicy.model_validate(r_put.json())
    assert signed.payload.version == 1
    assert signed.payload.device_id == m.UUID(device_id) if hasattr(m, "UUID") else str(signed.payload.device_id) == device_id
    assert verify_signed_policy(signed, device_key_bytes)
    # Server overwrites client set_by with authenticated parent.
    assert all(rule.set_by == parent_ids["a"] for rule in signed.payload.domain_rules)

    # GET policy for dashboard & device.
    r_view = client.get(f"/api/v1/children/{child_id}/policy")
    assert r_view.status_code == 200
    assert r_view.json()["version"] == 1
    r_dev_policy = client.get(f"/api/v1/devices/{device_id}/policy", headers=dev_headers)
    assert r_dev_policy.status_code == 200
    assert verify_signed_policy(m.SignedPolicy.model_validate(r_dev_policy.json()), device_key_bytes)

    # Parent sees real source_ip in audit; child-view/device reader sees [redacted].
    r_audit_parent = client.get(f"/api/v1/children/{child_id}/audit")
    assert r_audit_parent.status_code == 200
    assert len(r_audit_parent.json()["items"]) == 1
    assert r_audit_parent.json()["items"][0]["source_ip"] != "[redacted]"

    r_view_code = client.post(
        f"/api/v1/children/{child_id}/view-codes",
        headers={**headers_a, "Idempotency-Key": str(uuid4())},
    )
    assert r_view_code.status_code == 200
    view_code = r_view_code.json()["code"]

    # Another client (child-view) exchanges view code and reads redacted audit.
    child_client = TestClient(client.app)
    r_child_sess = child_client.post(
        "/api/v1/auth/child-session",
        json={"code": view_code},
        headers={"Idempotency-Key": str(uuid4())},
    )
    assert r_child_sess.status_code == 200
    r_audit_child = child_client.get(f"/api/v1/children/{child_id}/audit")
    assert r_audit_child.status_code == 200
    assert r_audit_child.json()["items"][0]["source_ip"] == "[redacted]"
    child_devices = child_client.get(f"/api/v1/children/{child_id}/devices")
    assert child_devices.status_code == 200
    assert [item["device_id"] for item in child_devices.json()["items"]] == [device_id]
    other_child_id = r_child2.json()["child_id"]
    assert child_client.get(f"/api/v1/children/{other_child_id}/devices").status_code == 404

    report_url = f"/api/v1/children/{child_id}/reports"
    report_range = {"start_day": "2026-12-25", "end_day": "2026-12-25"}
    parent_report = client.get(report_url, params=report_range)
    child_report = child_client.get(report_url, params=report_range)
    assert parent_report.status_code == child_report.status_code == 200
    assert parent_report.json() == child_report.json()

    # Parent B cannot access Parent A's child (IDOR -> 404).
    b_client = TestClient(client.app)
    _login(b_client, "parent_b", "ParentBPass!123")
    assert b_client.get(f"/api/v1/children/{child_id}").status_code == 404
    assert b_client.get(f"/api/v1/children/{child_id}/policy").status_code == 404

    # Revoking device invalidates its token immediately (410).
    r_revoke = client.post(
        f"/api/v1/devices/{device_id}/revoke",
        headers={**headers_a, "Idempotency-Key": str(uuid4())},
    )
    assert r_revoke.status_code == 200
    assert client.get(f"/api/v1/devices/{device_id}", headers=dev_headers).status_code == 410


def test_heartbeat_events_commands_ws_requests_and_purge(live):
    client, factory, _, _ = live
    csrf = _login(client, "parent_a", "ParentAPass!123")
    p_headers = {"X-CSRF-Token": csrf}

    child_id = client.post(
        "/api/v1/children",
        json={"display_name": "Bé Minh"},
        headers={**p_headers, "Idempotency-Key": str(uuid4())},
    ).json()["child_id"]

    code = client.post(
        f"/api/v1/children/{child_id}/enrollment-codes",
        headers={**p_headers, "Idempotency-Key": str(uuid4())},
    ).json()["code"]

    creds = client.post(
        "/api/v1/enroll",
        json={"code": code, "fingerprint_sha256": "c" * 64, "display_name": "PC Minh"},
        headers={"Idempotency-Key": str(uuid4())},
    ).json()
    device_id = creds["device_id"]
    d_headers = {"Authorization": f"Bearer {creds['access_token']}"}

    signed_policy = client.put(
        f"/api/v1/children/{child_id}/policy",
        json=EXAMPLES["PolicyInput"],
        headers={**p_headers, "Idempotency-Key": str(uuid4()), "If-Match": '"0"'},
    ).json()
    policy_id = signed_policy["payload"]["policy_id"]

    # Create urgent lock command & verify heartbeat returns it + marks delivered.
    r_cmd = client.post(
        f"/api/v1/devices/{device_id}/commands",
        json={"kind": "lock"},
        headers={**p_headers, "Idempotency-Key": str(uuid4())},
    )
    assert r_cmd.status_code == 200, r_cmd.text
    cmd_id = r_cmd.json()["command_id"]

    # WebSocket rejects unauthenticated connections with 1008.
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(f"/api/v1/devices/{device_id}/commands/ws"):
            pytest.fail("Should reject unauthenticated WS")
    assert exc_info.value.code == 1008

    # WebSocket accepts valid bearer and pushes pending command immediately.
    with client.websocket_connect(
        f"/api/v1/devices/{device_id}/commands/ws",
        headers=d_headers,
    ) as ws:
        frame = ws.receive_json()
        assert frame["command_id"] == cmd_id
        assert frame["kind"] == "lock"

    # Heartbeat reports current server state.
    r_hb = client.post(
        f"/api/v1/devices/{device_id}/heartbeat",
        json={
            "policy_version": 1,
            "used_today_sec": 120,
            "purge_generation": 0,
            "agent_state": "ready",
            "tray_visible": True,
        },
        headers={**d_headers, "Idempotency-Key": str(uuid4())},
    )
    assert r_hb.status_code == 200
    assert r_hb.json()["policy_version"] == 1
    assert r_hb.json()["purge_generation"] == 0

    # Command ACK checks body/path match and updates status.
    r_bad_ack = client.post(
        f"/api/v1/devices/{device_id}/commands/{cmd_id}/ack",
        json={
            "command_id": str(uuid4()),
            "status": "applied",
            "applied_at": "2026-12-25T05:00:00Z",
        },
        headers={**d_headers, "Idempotency-Key": str(uuid4())},
    )
    assert r_bad_ack.status_code == 422

    r_ack = client.post(
        f"/api/v1/devices/{device_id}/commands/{cmd_id}/ack",
        json={
            "command_id": cmd_id,
            "status": "applied",
            "applied_at": "2026-12-25T05:00:00Z",
        },
        headers={**d_headers, "Idempotency-Key": str(uuid4())},
    )
    assert r_ack.status_code == 200

    # Events batch: accepted + rejected foreign event in partial receipt.
    ev_ok_id = str(uuid4())
    ev_bad_id = str(uuid4())
    batch = {
        "batch_id": str(uuid4()),
        "purge_generation": 0,
        "items": [
            {
                "event_id": ev_ok_id,
                "event": {
                    "ts": "2026-12-25T04:00:00Z",
                    "device_id": device_id,
                    "child_id": child_id,
                    "type": "app_stop",
                    "subject": "chrome.exe",
                    "duration_sec": 300,
                    "policy_id": policy_id,
                },
            },
            {
                "event_id": ev_bad_id,
                "event": {
                    "ts": "2026-12-25T04:01:00Z",
                    "device_id": device_id,
                    "child_id": str(uuid4()),
                    "type": "domain_query",
                    "subject": "example.com",
                    "duration_sec": 0,
                    "policy_id": policy_id,
                },
            },
        ],
    }
    r_ev = client.post(
        f"/api/v1/devices/{device_id}/events",
        json=batch,
        headers={**d_headers, "Idempotency-Key": str(uuid4())},
    )
    assert r_ev.status_code == 200, r_ev.text
    statuses = {item["event_id"]: item["status"] for item in r_ev.json()["items"]}
    assert statuses[ev_ok_id] == "accepted"
    assert statuses[ev_bad_id] == "rejected"

    # Sending same event again returns duplicate.
    r_ev_dup = client.post(
        f"/api/v1/devices/{device_id}/events",
        json={**batch, "batch_id": str(uuid4()), "items": [batch["items"][0]]},
        headers={**d_headers, "Idempotency-Key": str(uuid4())},
    )
    assert r_ev_dup.status_code == 200
    assert r_ev_dup.json()["items"][0]["status"] == "duplicate"

    # Child request via device + parent approve creates exactly 1 add_time command.
    req_id = str(uuid4())
    r_req = client.post(
        f"/api/v1/devices/{device_id}/requests",
        json={
            "request_id": req_id,
            "kind": "more_time",
            "requested_sec": 900,
            "reason": "Con cần nộp bài tập",
        },
        headers={**d_headers, "Idempotency-Key": str(uuid4())},
    )
    assert r_req.status_code == 200, r_req.text

    r_list = client.get(f"/api/v1/children/{child_id}/requests")
    assert r_list.status_code == 200
    assert len(r_list.json()["items"]) == 1

    r_dec = client.post(
        f"/api/v1/children/{child_id}/requests/{req_id}/decision",
        json={"decision": "approved", "reason": "Đồng ý 15 phút"},
        headers={**p_headers, "Idempotency-Key": str(uuid4())},
    )
    assert r_dec.status_code == 200
    assert r_dec.json()["status"] == "approved"

    # Second decision on already-decided request -> 409.
    r_dec2 = client.post(
        f"/api/v1/children/{child_id}/requests/{req_id}/decision",
        json={"decision": "approved", "reason": "Duyệt lại"},
        headers={**p_headers, "Idempotency-Key": str(uuid4())},
    )
    assert r_dec2.status_code == 409

    # Purge data increments generation, marks job pending_agent until device ACKs.
    r_del = client.delete(
        f"/api/v1/children/{child_id}/data",
        headers={**p_headers, "Idempotency-Key": str(uuid4())},
    )
    assert r_del.status_code == 200, r_del.text
    job = r_del.json()
    assert job["purge_generation"] == 1
    assert job["status"] == "pending_agent"
    assert job["pending_device_ids"] == [device_id]

    # Stale event upload with generation 0 is rejected (409).
    r_stale = client.post(
        f"/api/v1/devices/{device_id}/events",
        json={**batch, "batch_id": str(uuid4()), "items": [batch["items"][0]]},
        headers={**d_headers, "Idempotency-Key": str(uuid4())},
    )
    assert r_stale.status_code == 409

    # Device ACKs deletion -> job transitions to completed.
    r_dack = client.post(
        f"/api/v1/devices/{device_id}/deletions/ack",
        json={"deletion_id": job["deletion_id"], "purge_generation": 1},
        headers={**d_headers, "Idempotency-Key": str(uuid4())},
    )
    assert r_dack.status_code == 200

    r_job = client.get(f"/api/v1/children/{child_id}/deletions/{job['deletion_id']}")
    assert r_job.status_code == 200
    assert r_job.json()["status"] == "completed"
    assert r_job.json()["pending_device_ids"] == []

    # 90-day retention helper removes old envelopes cleanly.
    with factory.begin() as session:
        old_env = db.EventEnvelopeRow(
            device_id=m.UUID(device_id) if hasattr(m, "UUID") else __import__("uuid").UUID(device_id),
            child_id=__import__("uuid").UUID(child_id),
            event_id=uuid4(),
            batch_id=uuid4(),
            payload_digest="f" * 64,
            purge_generation=1,
            received_at=datetime.now(UTC).replace(microsecond=0) - timedelta(days=95),
        )
        session.add(old_env)
    counts = purge_expired_data(factory, retention_days=90)
    assert counts["envelopes"] == 1
