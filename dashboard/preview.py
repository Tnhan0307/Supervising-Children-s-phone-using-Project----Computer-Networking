"""Preview loopback có dữ liệu hư cấu. python -m dashboard.preview."""

from copy import deepcopy
from datetime import UTC, datetime, timedelta
from pathlib import Path
import re
import secrets
from uuid import UUID, uuid4

from fastapi import FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from shared import models as m
from server.reporting import aggregate_report
from dashboard.demo_store import CHILD_IDS, PARENT_ID, TODAY, DemoStore
from dashboard.web import create_dashboard_router, mount_assets
from server.report_pdf import report_pdf_response

DEMO_ACCOUNTS = {
    "phuhuynh": ("OpenGuardParent", "parent"),
    "con": ("OpenGuardChild", "child-view"),
}
CHILD_READ_PATH = re.compile(
    r"/api/v1/children/[0-9a-f-]{36}(?:/(?:policy|devices|reports(?:/pdf)?|requests|audit))?"
)


def create_preview_app(path=None, *, allow_test_client=False):
    app = FastAPI(title="OpenGuard Kids - dữ liệu mô phỏng", version="1.0")
    store = DemoStore(
        Path(path) if path else Path(__file__).parents[1] / "work/preview-data.json"
    )
    app.state.store = store
    sessions: dict[str, m.ParentSession] = {}

    @app.middleware("http")
    async def local_only(request, call_next):
        allowed = {"127.0.0.1", "::1"}
        hosts = {"127.0.0.1", "::1", "localhost"}
        if allow_test_client:
            allowed.add("testclient")
            hosts.add("testserver")
        if request.client is None or request.client.host not in allowed or request.url.hostname not in hosts:
            return JSONResponse(
                {"detail": "Preview chỉ mở trên loopback"}, status_code=403
            )
        path = request.url.path
        if path.startswith("/api/"):
            if request.method not in {"GET", "HEAD"}:
                origin = request.headers.get("Origin")
                if origin and origin.rstrip("/") != str(request.base_url).rstrip("/"):
                    return JSONResponse(
                        {"detail": "Origin không hợp lệ"}, status_code=403
                    )
            if path != "/api/v1/auth/login":
                key = request.cookies.get("ogk_preview")
                session = sessions.get(key)
                if session is None or session.expires_at <= datetime.now(UTC):
                    sessions.pop(key, None)
                    return JSONResponse({"detail": "Mời đăng nhập"}, status_code=401)
                request.state.session = session
                if request.method not in {"GET", "HEAD"} and request.headers.get("X-CSRF-Token") != session.csrf_token:
                    return JSONResponse({"detail": "CSRF không hợp lệ"}, status_code=403)
                if session.principal.role == "child-view":
                    read = request.method == "GET" and CHILD_READ_PATH.fullmatch(path)
                    submit = request.method == "POST" and CHILD_READ_PATH.fullmatch(path) and path.endswith("/requests")
                    common = path in {"/api/v1/auth/session", "/api/v1/auth/logout", "/api/v1/preview/context"}
                    if not (read or submit or common):
                        return JSONResponse({"detail": "Góc của con không có quyền này"}, status_code=403)
        return await call_next(request)

    @app.exception_handler(HTTPException)
    async def error(request, exc):
        return JSONResponse(
            {
                "schema_version": "1.0",
                "error": {
                    "code": f"HTTP_{exc.status_code}",
                    "message": "Thao tác không hợp lệ hoặc dữ liệu đã đổi",
                    "owner": "N3",
                },
            },
            status_code=exc.status_code,
        )

    @app.post("/api/v1/auth/login", response_model=m.ParentSession)
    async def login(request: Request, credentials: m.LoginInput):
        account = DEMO_ACCOUNTS.get(credentials.username.strip().lower())
        if account is None or not secrets.compare_digest(
            account[0].encode(), credentials.password.get_secret_value().encode()
        ):
            raise HTTPException(401)
        role = account[1]
        now = datetime.now(UTC)
        for key, session in tuple(sessions.items()):
            if session.expires_at <= now:
                sessions.pop(key, None)
        sessions.pop(request.cookies.get("ogk_preview"), None)
        key = secrets.token_urlsafe(32)
        body = m.ParentSession(
            principal=m.Principal(
                actor_id=PARENT_ID if role == "parent" else CHILD_IDS[0],
                parent_id=PARENT_ID,
                role=role,
                child_ids=CHILD_IDS if role == "parent" else [CHILD_IDS[0]],
            ),
            expires_at=now.replace(microsecond=0) + timedelta(hours=12),
            csrf_token=secrets.token_urlsafe(32),
        )
        sessions[key] = body
        response = JSONResponse(body.model_dump(mode="json"))
        response.set_cookie(
            "ogk_preview", key, httponly=True, samesite="strict", max_age=43200
        )
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.get("/api/v1/auth/session", response_model=m.ParentSession)
    def session(request: Request):
        return JSONResponse(
            request.state.session.model_dump(mode="json"),
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/api/v1/auth/logout", response_model=m.Done)
    async def logout(request: Request):
        sessions.pop(request.cookies.get("ogk_preview"), None)
        response = JSONResponse(m.Done(completed=True).model_dump(mode="json"))
        response.delete_cookie("ogk_preview")
        return response

    @app.get("/api/v1/preview/context")
    def context(request: Request):
        principal = request.state.session.principal
        bonuses = store.data["bonuses"]
        if principal.role == "child-view":
            bonuses = {str(child): bonuses.get(str(child), 0) for child in principal.child_ids}
        return {
            "today": TODAY.isoformat(),
            "mode": "demo",
            "bonuses": bonuses,
        }

    @app.get("/api/v1/children", response_model=m.ChildList)
    def children():
        return {"items": store.data["children"]}

    @app.get("/api/v1/children/{child_id}", response_model=m.Child)
    def child_profile(request: Request, child_id: UUID):
        return store.authorize(request.state.session.principal, child_id)

    @app.post("/api/v1/children", response_model=m.Child)
    def add_child(
        body: m.ChildInput, idempotency_key: UUID = Header(alias="Idempotency-Key")
    ):
        def create():
            child = {
                "schema_version": "1.0",
                "child_id": str(uuid4()),
                "parent_id": str(PARENT_ID),
                "display_name": body.display_name,
            }
            store.data["children"].append(child)
            from dashboard.demo_store import default_policy

            store.data["policies"][child["child_id"]] = {
                "child_id": child["child_id"],
                "version": 0,
                "policy": default_policy(),
            }
            return child

        return store.mutate_once(
            "child", idempotency_key, body.model_dump(mode="json"), create
        )

    @app.get("/api/v1/children/{child_id}/devices", response_model=m.DeviceList)
    def devices(request: Request, child_id: UUID):
        store.authorize(request.state.session.principal, child_id)
        return {
            "items": [
                row for row in store.data["devices"] if row["child_id"] == str(child_id)
            ]
        }

    @app.get("/api/v1/children/{child_id}/policy", response_model=m.PolicyView)
    def policy(request: Request, child_id: UUID):
        store.authorize(request.state.session.principal, child_id)
        return store.data["policies"][str(child_id)]

    @app.put("/api/v1/children/{child_id}/policy", response_model=m.SignedPolicy)
    def save_policy(
        request: Request,
        child_id: UUID,
        body: m.PolicyInput,
        if_match: str = Header(alias="If-Match"),
        idempotency_key: UUID = Header(alias="Idempotency-Key"),
    ):
        store.authorize(request.state.session.principal, child_id)

        def save():
            current = store.data["policies"][str(child_id)]
            if if_match != f'"{current["version"]}"':
                raise HTTPException(409)
            before = deepcopy(current["policy"])
            current["policy"] = body.model_dump(mode="json")
            current["version"] += 1
            for device in store.data["devices"]:
                if device["child_id"] == str(child_id):
                    device["policy_version"] = current["version"]
            store.add_audit(child_id, before, current["policy"])
            now = datetime.now(UTC).replace(microsecond=0)
            payload = m.Policy(
                **body.model_dump(),
                policy_id=uuid4(),
                child_id=child_id,
                device_id=next(
                    (
                        UUID(row["device_id"])
                        for row in store.data["devices"]
                        if row["child_id"] == str(child_id)
                    ),
                    UUID(int=0),
                ),
                version=current["version"],
                effective_at=now,
                expires_at=now + timedelta(days=7),
                key_version="preview-public-key",
            )
            # Chữ ký công khai chỉ để kiểm tra schema trong preview. Không verify bằng khóa này ở agent thật.
            import hashlib, hmac
            from shared.signing import canonical_policy_bytes

            signature = hmac.new(
                b"PUBLIC-PREVIEW-ONLY-NOT-A-REAL-KEY",
                canonical_policy_bytes(payload),
                hashlib.sha256,
            ).hexdigest()
            return m.SignedPolicy(payload=payload, signature=signature).model_dump(
                mode="json"
            )

        return store.mutate_once(
            f"policy:{child_id}",
            idempotency_key,
            {"body": body.model_dump(mode="json"), "version": if_match},
            save,
        )

    @app.get("/api/v1/children/{child_id}/reports", response_model=m.ActivityReport)
    def report(request: Request, child_id: UUID, query: m.ReportRange = Query()):
        try:
            return aggregate_report(
                store, request.state.session.principal, child_id,
                query.start_day.isoformat(), query.end_day.isoformat(),
            )
        except ValueError as exc:
            raise HTTPException(422) from exc

    @app.get("/api/v1/children/{child_id}/reports/pdf")
    def report_pdf(request: Request, child_id: UUID, query: m.ReportRange = Query()):
        data = report(request, child_id, query)
        child = store.authorize(request.state.session.principal, child_id)
        return report_pdf_response(data, child["display_name"], demo=True)

    @app.get("/api/v1/children/{child_id}/requests", response_model=m.RequestList)
    def requests(request: Request, child_id: UUID):
        store.authorize(request.state.session.principal, child_id)
        return {
            "items": [
                row
                for row in store.data["requests"]
                if row["child_id"] == str(child_id)
            ]
        }

    @app.post("/api/v1/devices/{device_id}/requests", response_model=m.ChildRequest)
    def child_request(
        request: Request,
        device_id: UUID,
        body: m.ChildRequestInput,
        idempotency_key: UUID = Header(alias="Idempotency-Key"),
    ):
        device = next(
            (
                row
                for row in store.data["devices"]
                if row["device_id"] == str(device_id) and not row["revoked"]
            ),
            None,
        )
        if device is None:
            raise HTTPException(404)
        store.authorize(request.state.session.principal, UUID(device["child_id"]))

        def create():
            existing = next(
                (
                    row
                    for row in store.data["requests"]
                    if row["request_id"] == str(body.request_id)
                ),
                None,
            )
            if existing:
                if {
                    key: existing.get(key) for key in body.model_dump()
                } != body.model_dump(mode="json"):
                    raise HTTPException(409)
                return existing
            row = dict(
                body.model_dump(mode="json"),
                child_id=device["child_id"],
                device_id=str(device_id),
                status="pending",
                response_reason=None,
            )
            store.data["requests"].insert(0, row)
            return row

        return store.mutate_once(
            f"request:{device_id}",
            idempotency_key,
            body.model_dump(mode="json"),
            create,
        )

    @app.post("/api/v1/children/{child_id}/requests", response_model=m.ChildRequest)
    def web_child_request(
        request: Request, child_id: UUID, body: m.WebChildRequest,
        idempotency_key: UUID = Header(alias="Idempotency-Key"),
    ):
        store.authorize(request.state.session.principal, child_id)
        if not any(d["device_id"] == str(body.device_id) and d["child_id"] == str(child_id) for d in store.data["devices"]):
            raise HTTPException(404)
        payload = m.ChildRequestInput.model_validate(body.model_dump(exclude={"device_id"}))
        return child_request(request, body.device_id, payload, idempotency_key)

    @app.post(
        "/api/v1/children/{child_id}/requests/{request_id}/decision",
        response_model=m.ChildRequest,
    )
    def decision(
        request: Request,
        child_id: UUID,
        request_id: UUID,
        body: m.RequestDecision,
        idempotency_key: UUID = Header(alias="Idempotency-Key"),
    ):
        store.authorize(request.state.session.principal, child_id)

        def decide():
            row = next(
                (
                    row
                    for row in store.data["requests"]
                    if row["request_id"] == str(request_id)
                    and row["child_id"] == str(child_id)
                ),
                None,
            )
            if row is None:
                raise HTTPException(404)
            if row["status"] != "pending":
                raise HTTPException(409)
            row["status"], row["response_reason"] = body.decision, body.reason
            current = store.data["policies"][str(child_id)]
            before = deepcopy(current["policy"])
            if body.decision == "approved" and row["kind"] == "more_time":
                store.data["bonuses"][str(child_id)] = (
                    store.data["bonuses"].get(str(child_id), 0) + row["requested_sec"]
                )
            if body.decision == "approved" and row["kind"] == "wrong_block":
                current["policy"]["domain_rules"].append(
                    {
                        "domain": row["domain"],
                        "include_subdomains": True,
                        "action": "allow",
                        "reason": body.reason,
                        "set_by": str(PARENT_ID),
                    }
                )
                current["version"] += 1
            store.add_audit(child_id, before, current["policy"])
            return row

        return store.mutate_once(
            f"decision:{request_id}",
            idempotency_key,
            body.model_dump(mode="json"),
            decide,
        )

    @app.get("/api/v1/children/{child_id}/audit", response_model=m.AuditPage)
    def audit(
        request: Request,
        child_id: UUID,
        cursor: int = Query(default=0, ge=0),
        limit: int = Query(default=20, ge=1, le=100),
    ):
        principal = request.state.session.principal
        store.authorize(principal, child_id)
        rows = [row for row in store.data["audit"] if row["child_id"] == str(child_id)]
        items = rows[cursor : cursor + limit]
        if principal.role == "child-view":
            items = [dict(row, source_ip="[redacted]") for row in items]
        return {
            "items": items,
            "next_cursor": str(cursor + limit) if cursor + limit < len(rows) else None,
        }

    @app.post(
        "/api/v1/children/{child_id}/enrollment-codes", response_model=m.EnrollmentCode
    )
    def enroll(request: Request, child_id: UUID, idempotency_key: UUID = Header(alias="Idempotency-Key")):
        store.authorize(request.state.session.principal, child_id)
        return store.mutate_once(
            f"enroll:{child_id}",
            idempotency_key,
            {},
            lambda: {
                "schema_version": "1.0",
                "code": secrets.token_hex(4).upper(),
                "expires_at": (
                    datetime.now(UTC).replace(microsecond=0) + timedelta(minutes=10)
                ).isoformat(),
            },
        )

    @app.post("/api/v1/devices/{device_id}/commands", response_model=m.Command)
    def command(
        device_id: UUID,
        body: m.CommandInput,
        idempotency_key: UUID = Header(alias="Idempotency-Key"),
    ):
        if not any(
            row["device_id"] == str(device_id) and not row["revoked"]
            for row in store.data["devices"]
        ):
            raise HTTPException(404)

        def create():
            now = datetime.now(UTC).replace(microsecond=0)
            row = m.Command(
                **body.model_dump(),
                command_id=uuid4(),
                device_id=device_id,
                issued_at=now,
                expires_at=now + timedelta(minutes=5),
                purge_generation=0,
            ).model_dump(mode="json")
            store.data["commands"].append(row)
            return row

        return store.mutate_once(
            f"command:{device_id}",
            idempotency_key,
            body.model_dump(mode="json"),
            create,
        )

    @app.post("/api/v1/devices/{device_id}/revoke", response_model=m.Done)
    def revoke(
        device_id: UUID, idempotency_key: UUID = Header(alias="Idempotency-Key")
    ):
        def change():
            row = next(
                (
                    row
                    for row in store.data["devices"]
                    if row["device_id"] == str(device_id)
                ),
                None,
            )
            if row is None:
                raise HTTPException(404)
            row["revoked"] = True
            return {"completed": True}

        return store.mutate_once(f"revoke:{device_id}", idempotency_key, {}, change)

    @app.delete("/api/v1/children/{child_id}/data", response_model=m.DeletionJob)
    def delete(request: Request, child_id: UUID, idempotency_key: UUID = Header(alias="Idempotency-Key")):
        store.authorize(request.state.session.principal, child_id)

        def purge():
            store.data["events"] = [
                row
                for row in store.data["events"]
                if row["event"]["child_id"] != str(child_id)
            ]
            for key in ["requests", "audit"]:
                store.data[key] = [
                    row for row in store.data[key] if row["child_id"] != str(child_id)
                ]
            row = {
                "deletion_id": str(uuid4()),
                "child_id": str(child_id),
                "purge_generation": 1,
                "status": "pending_agent",
                "pending_device_ids": [
                    dev["device_id"]
                    for dev in store.data["devices"]
                    if dev["child_id"] == str(child_id)
                ],
            }
            store.data["deletions"].append(row)
            return row

        return store.mutate_once(f"purge:{child_id}", idempotency_key, {}, purge)

    mount_assets(app)
    app.include_router(create_dashboard_router(mode="demo"))
    return app


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(create_preview_app(), host="127.0.0.1", port=8765)
