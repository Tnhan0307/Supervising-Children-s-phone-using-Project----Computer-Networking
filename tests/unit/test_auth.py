from datetime import UTC, datetime, timedelta
from uuid import uuid4

from fastapi import Depends
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import select, update

from server import auth as auth_mod
from server import database as db
from server.app import create_app
from server.dependencies import require_device, require_parent, require_reader, require_viewer
from server.seed.__main__ import _password_hash
from shared.models import Principal, Role


@pytest.fixture
def env(tmp_path):
    db_path = tmp_path / "auth.db"
    db_url = f"sqlite:///{db_path.as_posix()}"
    cipher = db.StorageCipher({"test1": b"k" * 32}, "test1")
    config = auth_mod.AuthConfig(digest_key=b"d" * 32, cookie_secure=False)
    limiter = auth_mod.SlidingWindowRateLimiter()
    app = create_app(db_url, cipher=cipher, auth_config=config, rate_limiter=limiter)

    # Lightweight test-only probe routes to directly verify dependencies.
    @app.get("/_test/parent")
    def _probe_parent(p: Principal = Depends(require_parent)):
        return p.model_dump(mode="json")

    @app.post("/_test/parent-write")
    def _probe_parent_write(p: Principal = Depends(require_parent)):
        return p.model_dump(mode="json")

    @app.get("/_test/viewer")
    def _probe_viewer(p: Principal = Depends(require_viewer)):
        return p.model_dump(mode="json")

    @app.get("/_test/devices/{device_id}")
    def _probe_device(device_id: str, p: Principal = Depends(require_device)):
        return p.model_dump(mode="json")

    @app.get("/_test/reader")
    def _probe_reader_get(p: Principal = Depends(require_reader)):
        return p.model_dump(mode="json")

    @app.post("/_test/reader")
    def _probe_reader_post(p: Principal = Depends(require_reader)):
        return p.model_dump(mode="json")

    with TestClient(app) as client:
        factory = app.state.session_factory
        with factory.begin() as session:
            parent_a = db.ParentRow(
                username="parent_a",
                password_hash=auth_mod.hash_password("CorrectPassword123!"),
            )
            parent_b = db.ParentRow(
                username="parent_b",
                password_hash=auth_mod.hash_password("OtherPassword123!"),
            )
            session.add_all([parent_a, parent_b])
            session.flush()

            child_a = db.ChildRow(parent_id=parent_a.parent_id, display_name="An")
            child_b = db.ChildRow(parent_id=parent_b.parent_id, display_name="Bình")
            session.add_all([child_a, child_b])
            session.flush()

            device_a = db.DeviceRow(child_id=child_a.child_id, display_name="Laptop An")
            device_b = db.DeviceRow(child_id=child_b.child_id, display_name="Laptop Bình")
            session.add_all([device_a, device_b])
            session.flush()

            policy_a = db.PolicyRevisionRow(
                child_id=child_a.child_id,
                version=db.next_policy_version(session, child_a.child_id),
                timezone="Asia/Ho_Chi_Minh",
                template={},
                created_by=parent_a.parent_id,
                effective_at=datetime(2026, 1, 1, tzinfo=UTC),
                expires_at=datetime(2027, 1, 1, tzinfo=UTC),
            )
            session.add(policy_a)
            session.flush()

            access_a, refresh_a, _ = auth_mod.issue_device_tokens(
                session, config=config, device_id=device_a.device_id
            )
            ids = {
                "parent_a": parent_a.parent_id,
                "parent_b": parent_b.parent_id,
                "child_a": child_a.child_id,
                "child_b": child_b.child_id,
                "device_a": device_a.device_id,
                "device_b": device_b.device_id,
                "access_a": access_a,
                "refresh_a": refresh_a,
            }
        yield client, factory, config, limiter, ids


def test_scrypt_password_compat_with_seed(monkeypatch):
    monkeypatch.setenv("OGK_SEED_PASSWORD_A", "SeedSecretPass!99")
    seeded_hash = _password_hash("a", "demo_parent_a")
    assert auth_mod.verify_password("SeedSecretPass!99", seeded_hash)
    assert not auth_mod.verify_password("WrongPassword!99", seeded_hash)
    assert not auth_mod.verify_password("anything", "not-a-valid-hash")


def test_login_session_csrf_origin_and_logout(env):
    client, factory, config, _, ids = env
    login_key = str(uuid4())

    r = client.post(
        "/api/v1/auth/login",
        json={"username": "parent_a", "password": "CorrectPassword123!"},
        headers={"Idempotency-Key": login_key},
    )
    assert r.status_code == 200, r.text
    data = r.json()
    assert data["principal"]["role"] == "parent"
    assert data["principal"]["parent_id"] == str(ids["parent_a"])
    csrf = data["csrf_token"]
    assert len(csrf) >= 32
    assert "ogk_session" in client.cookies

    # Idempotent retry with same key and body returns same session payload.
    r_retry = client.post(
        "/api/v1/auth/login",
        json={"username": "parent_a", "password": "CorrectPassword123!"},
        headers={"Idempotency-Key": login_key},
    )
    assert r_retry.status_code == 200
    assert r_retry.json()["csrf_token"] == csrf

    # Reusing same Idempotency-Key with different payload -> 409.
    r_conflict = client.post(
        "/api/v1/auth/login",
        json={"username": "parent_a", "password": "DifferentPassword123!"},
        headers={"Idempotency-Key": login_key},
    )
    assert r_conflict.status_code == 409

    # GET /auth/session returns principal and same deterministic csrf_token.
    r_session = client.get("/api/v1/auth/session")
    assert r_session.status_code == 200
    assert r_session.json()["csrf_token"] == csrf

    # Unsafe parent request without CSRF -> 403.
    assert client.post("/_test/parent-write").status_code == 403
    # Wrong CSRF -> 403.
    assert client.post("/_test/parent-write", headers={"X-CSRF-Token": "wrong"}).status_code == 403
    # Mismatched Origin -> 403.
    assert (
        client.post(
            "/_test/parent-write",
            headers={"X-CSRF-Token": csrf, "Origin": "https://evil.example"},
        ).status_code
        == 403
    )
    # Matching CSRF -> 200.
    assert client.post("/_test/parent-write", headers={"X-CSRF-Token": csrf}).status_code == 200

    # Reports endpoint works live with ScopedSession and blocks IDOR.
    own_report = client.get(
        f"/api/v1/children/{ids['child_a']}/reports",
        params={"start_day": "2026-12-10", "end_day": "2026-12-10"},
    )
    assert own_report.status_code == 200
    other_report = client.get(
        f"/api/v1/children/{ids['child_b']}/reports",
        params={"start_day": "2026-12-10", "end_day": "2026-12-10"},
    )
    assert other_report.status_code == 404

    # Logout requires CSRF.
    assert (
        client.post("/api/v1/auth/logout", headers={"Idempotency-Key": str(uuid4())}).status_code
        == 403
    )
    old_cookie = client.cookies.get("ogk_session")
    r_logout = client.post(
        "/api/v1/auth/logout",
        headers={"Idempotency-Key": str(uuid4()), "X-CSRF-Token": csrf},
    )
    assert r_logout.status_code == 200
    assert r_logout.json() == {"schema_version": "1.0", "completed": True}

    # Even if old cookie is replayed, server-side revocation rejects it.
    client.cookies.set("ogk_session", old_cookie)
    assert client.get("/api/v1/auth/session").status_code == 401

    # Cookie stored in DB is only a digest, never plaintext.
    with factory() as session:
        stored = session.scalars(select(db.WebSessionRow.session_digest)).all()
        assert all(old_cookie not in d for d in stored)
        assert config.cookie_secure is False


def test_login_lockout_and_ip_rate_limit(env):
    client, _, _, limiter, _ = env
    for i in range(4):
        r = client.post(
            "/api/v1/auth/login",
            json={"username": "parent_a", "password": "WrongPassword123!"},
            headers={"Idempotency-Key": str(uuid4())},
        )
        assert r.status_code == 401, (i, r.text)

    # 5th failed attempt triggers 15-minute lockout -> 429 with Retry-After.
    r_lock = client.post(
        "/api/v1/auth/login",
        json={"username": "parent_a", "password": "WrongPassword123!"},
        headers={"Idempotency-Key": str(uuid4())},
    )
    assert r_lock.status_code == 429
    assert int(r_lock.headers["Retry-After"]) > 0

    # Even correct password is blocked while locked out.
    r_still_locked = client.post(
        "/api/v1/auth/login",
        json={"username": "parent_a", "password": "CorrectPassword123!"},
        headers={"Idempotency-Key": str(uuid4())},
    )
    assert r_still_locked.status_code == 429

    # IP rate limit triggers after 20 login requests in 60s.
    limiter.reset()
    for _ in range(20):
        client.post(
            "/api/v1/auth/login",
            json={"username": "no_such_user", "password": "SomePassword123!"},
            headers={"Idempotency-Key": str(uuid4())},
        )
    r_rl = client.post(
        "/api/v1/auth/login",
        json={"username": "no_such_user", "password": "SomePassword123!"},
        headers={"Idempotency-Key": str(uuid4())},
    )
    assert r_rl.status_code == 429
    assert "Retry-After" in r_rl.headers


def test_child_session_code_namespace_and_scope(env):
    client, factory, config, _, ids = env
    now = db.utc_now()
    view_code = "ABCD1234"
    enroll_code = "ENRL5678"

    with factory.begin() as session:
        session.add_all(
            [
                db.PairingCodeRow(
                    purpose="child-view",
                    code_digest=auth_mod.hash_secret(view_code, config.digest_key, "code:child-view"),
                    child_id=ids["child_a"],
                    created_by=ids["parent_a"],
                    created_at=now,
                    expires_at=now + timedelta(seconds=600),
                ),
                db.PairingCodeRow(
                    purpose="enroll",
                    code_digest=auth_mod.hash_secret(enroll_code, config.digest_key, "code:enroll"),
                    child_id=ids["child_a"],
                    created_by=ids["parent_a"],
                    created_at=now,
                    expires_at=now + timedelta(seconds=600),
                ),
            ]
        )

    # Enroll code cannot be used for child-view session.
    r_wrong_ns = client.post(
        "/api/v1/auth/child-session",
        json={"code": enroll_code},
        headers={"Idempotency-Key": str(uuid4())},
    )
    assert r_wrong_ns.status_code == 401

    # Valid child-view code succeeds once.
    r_ok = client.post(
        "/api/v1/auth/child-session",
        json={"code": view_code},
        headers={"Idempotency-Key": str(uuid4())},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["principal"]["role"] == Role.CHILD_VIEW.value
    assert r_ok.json()["principal"]["child_ids"] == [str(ids["child_a"])]

    # Child-view cannot call require_parent, can call require_viewer.
    assert client.get("/_test/parent").status_code == 403
    assert client.get("/_test/viewer").status_code == 200

    # Child-view code cannot be reused with a new Idempotency-Key.
    r_reuse = client.post(
        "/api/v1/auth/child-session",
        json={"code": view_code},
        headers={"Idempotency-Key": str(uuid4())},
    )
    assert r_reuse.status_code == 401


def test_device_refresh_rotation_reuse_and_binding(env):
    client, factory, _, _, ids = env
    device_a = str(ids["device_a"])
    device_b = str(ids["device_b"])
    access_a = ids["access_a"]
    refresh_a = ids["refresh_a"]

    # Device bearer works for own device_id, denied (404) for other device_id.
    assert (
        client.get(f"/_test/devices/{device_a}", headers={"Authorization": f"Bearer {access_a}"}).status_code
        == 200
    )
    assert (
        client.get(f"/_test/devices/{device_b}", headers={"Authorization": f"Bearer {access_a}"}).status_code
        == 404
    )

    # require_reader allows GET with device bearer, rejects POST (403).
    assert (
        client.get("/_test/reader", headers={"Authorization": f"Bearer {access_a}"}).status_code
        == 200
    )
    assert (
        client.post("/_test/reader", headers={"Authorization": f"Bearer {access_a}"}).status_code
        == 403
    )

    # Refresh rotates tokens and idempotent retry returns identical credentials.
    idem_key = str(uuid4())
    r1 = client.post(
        "/api/v1/auth/device/refresh",
        json={"device_id": device_a, "refresh_token": refresh_a},
        headers={"Idempotency-Key": idem_key},
    )
    assert r1.status_code == 200, r1.text
    creds = r1.json()
    assert creds["expires_in_sec"] == 900
    assert creds["access_token"] != access_a
    assert creds["refresh_token"] != refresh_a

    r1_retry = client.post(
        "/api/v1/auth/device/refresh",
        json={"device_id": device_a, "refresh_token": refresh_a},
        headers={"Idempotency-Key": idem_key},
    )
    assert r1_retry.status_code == 200
    assert r1_retry.json() == creds

    # Reuse of consumed refresh token with a NEW idempotency key revokes the whole family!
    r_reuse = client.post(
        "/api/v1/auth/device/refresh",
        json={"device_id": device_a, "refresh_token": refresh_a},
        headers={"Idempotency-Key": str(uuid4())},
    )
    assert r_reuse.status_code == 401

    # Newly issued access token in that family is now revoked -> 410.
    r_revoked_access = client.get(
        f"/_test/devices/{device_a}",
        headers={"Authorization": f"Bearer {creds['access_token']}"},
    )
    assert r_revoked_access.status_code == 410

    # Revoking device outright -> 410 on refresh.
    with factory.begin() as session:
        session.execute(
            update(db.DeviceRow).where(db.DeviceRow.device_id == ids["device_a"]).values(revoked_at=db.utc_now())
        )
    r_dev_revoked = client.post(
        "/api/v1/auth/device/refresh",
        json={"device_id": device_a, "refresh_token": creds["refresh_token"]},
        headers={"Idempotency-Key": str(uuid4())},
    )
    assert r_dev_revoked.status_code == 410
