import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
import os
from pathlib import Path
from uuid import UUID

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect, WebSocketException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.engine import make_url
from starlette.exceptions import HTTPException

from server.auth import AuthConfig, SlidingWindowRateLimiter, hash_secret
from server.database import (
    DeviceRow,
    DeviceTokenRow,
    StorageCipher,
    StorageError,
    create_database,
    utc_now,
)
from server.migrations import run_migrations
from server.routes.control import router as control_router
from server.routes.reports import router as report_router
from server.routes.ui_contracts import router as ui_router
from server.services import (
    command_row_to_dto,
    list_pending_commands,
    mark_commands_delivered,
    purge_expired_data,
)
from server.ws_hub import CommandHub


DEFAULT_DATABASE_PATH = Path(__file__).resolve().parents[1] / "work" / "openguard.db"


def _prepare_database_url(database_url: str | None) -> str:
    if database_url is None:
        database_url = os.getenv("OGK_DATABASE_URL", f"sqlite:///{DEFAULT_DATABASE_PATH.as_posix()}")
    url = make_url(database_url)
    if (
        url.drivername not in {"sqlite", "sqlite+pysqlite"}
        or not url.database
        or "uri" in url.query
    ):
        raise ValueError("OGK_DATABASE_URL phải trỏ đến một file SQLite.")
    Path(url.database).parent.mkdir(parents=True, exist_ok=True)
    return database_url


def create_app(
    database_url: str | None = None,
    *,
    cipher: StorageCipher | None = None,
    auth_config: AuthConfig | None = None,
    rate_limiter: SlidingWindowRateLimiter | None = None,
    command_hub: CommandHub | None = None,
) -> FastAPI:
    resolved_auth = auth_config if auth_config is not None else AuthConfig()
    resolved_limiter = rate_limiter if rate_limiter is not None else SlidingWindowRateLimiter()
    resolved_hub = command_hub if command_hub is not None else CommandHub()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        engine, session_factory = create_database(
            _prepare_database_url(database_url),
            cipher=cipher,
        )
        try:
            run_migrations(engine)
            app.state.session_factory = session_factory
            app.state.auth_config = resolved_auth
            app.state.rate_limiter = resolved_limiter
            app.state.command_hub = resolved_hub
            try:
                purge_expired_data(session_factory)
            except Exception:
                pass
            yield
        finally:
            if hasattr(app.state, "session_factory"):
                del app.state.session_factory
            engine.dispose()

    app = FastAPI(
        title="OpenGuard Kids API",
        version="1.0.0",
        description="API điều khiển, đồng bộ chính sách, sự kiện và báo cáo cho OpenGuard Kids.",
        lifespan=lifespan,
    )

    @app.exception_handler(NotImplementedError)
    async def not_implemented(request: Request, exc: NotImplementedError):
        owner = str(exc).partition(":")[0]
        return JSONResponse(status_code=501, content={"schema_version": "1.0", "error": {
            "code": "NOT_IMPLEMENTED", "message": str(exc),
            "owner": owner if owner in {"N1", "N2", "N3"} else None,
        }})

    @app.exception_handler(HTTPException)
    async def rejected_request(request: Request, exc: HTTPException):
        codes = {401: "UNAUTHENTICATED", 403: "FORBIDDEN_OR_CSRF", 404: "NOT_FOUND_OR_OUT_OF_SCOPE",
                 409: "CONFLICT_OR_STALE_GENERATION", 410: "REVOKED_OR_PURGED",
                 429: "RATE_LIMITED", 503: "SERVICE_UNAVAILABLE"}
        return JSONResponse(status_code=exc.status_code, headers=exc.headers,
                            content={"schema_version": "1.0", "error": {
                                "code": codes.get(exc.status_code, "REQUEST_REJECTED"),
                                "message": "Request bị từ chối", "owner": None,
                            }})

    @app.exception_handler(StorageError)
    async def storage_error(request: Request, exc: StorageError):
        return JSONResponse(
            status_code=503,
            headers={"Retry-After": "5"},
            content={"schema_version": "1.0", "error": {
                "code": "SERVICE_UNAVAILABLE",
                "message": "Cấu hình khóa lưu trữ chưa sẵn sàng",
                "owner": "N1",
            }},
        )

    @app.exception_handler(RequestValidationError)
    async def invalid_request(request: Request, exc: RequestValidationError):
        # Không phản chiếu password/token và request body trong lỗi validation.
        return JSONResponse(status_code=422, content={"schema_version": "1.0", "error": {
            "code": "VALIDATION_ERROR", "message": "Request không khớp schema v1", "owner": None,
        }})

    app.include_router(control_router, prefix="/api/v1")
    app.include_router(report_router, prefix="/api/v1")
    app.include_router(ui_router, prefix="/api/v1")
    from dashboard.web import create_dashboard_router, mount_assets
    mount_assets(app)
    app.include_router(create_dashboard_router(mode="live"))

    @app.get("/healthz", tags=["health"])
    async def health(request: Request):
        factory = getattr(request.app.state, "session_factory", None)
        if factory is None:
            return JSONResponse(
                status_code=503,
                content={"status": "unavailable", "business_ready": False},
            )
        try:
            with factory() as session:
                session.execute(select(1)).scalar_one()
        except Exception:
            return JSONResponse(
                status_code=503,
                content={"status": "db_error", "business_ready": False},
            )
        return {"status": "ok", "business_ready": True}

    @app.websocket("/api/v1/devices/{device_id}/commands/ws")
    async def commands_ws(websocket: WebSocket, device_id: str):
        factory = getattr(websocket.app.state, "session_factory", None)
        config: AuthConfig | None = getattr(websocket.app.state, "auth_config", None)
        hub: CommandHub | None = getattr(websocket.app.state, "command_hub", None)
        if factory is None or config is None or hub is None:
            raise WebSocketException(code=1011, reason="Server chưa sẵn sàng")

        try:
            target_device_id = UUID(device_id)
        except ValueError:
            raise WebSocketException(code=1008, reason="device_id không hợp lệ") from None

        auth_header = websocket.headers.get("authorization", "")
        scheme, _, raw_token = auth_header.partition(" ")
        if scheme.lower() != "bearer" or not raw_token:
            raise WebSocketException(code=1008, reason="Thiếu Bearer token")

        token_digest = hash_secret(raw_token.strip(), config.digest_key, "device-access")
        with factory() as session:
            token_row = session.scalar(
                select(DeviceTokenRow).where(
                    DeviceTokenRow.token_digest == token_digest,
                    DeviceTokenRow.token_kind == "access",
                )
            )
            now = utc_now()
            if token_row is None or token_row.revoked_at is not None or token_row.expires_at <= now:
                raise WebSocketException(code=1008, reason="Token không hợp lệ hoặc đã hết hạn")
            device = session.get(DeviceRow, token_row.device_id)
            if device is None or device.revoked_at is not None or device.device_id != target_device_id:
                raise WebSocketException(code=1008, reason="Thiết bị không khớp hoặc đã thu hồi")

        await websocket.accept()
        loop = asyncio.get_running_loop()
        hub.register(target_device_id, websocket, loop)
        try:
            # Flush pending commands immediately on connect.
            with factory.begin() as session:
                pending_rows = list_pending_commands(session, target_device_id)
                payloads = [command_row_to_dto(row).model_dump(mode="json") for row in pending_rows]
                mark_commands_delivered(session, [row.command_id for row in pending_rows])
            for payload in payloads:
                await websocket.send_json(payload)

            while True:
                try:
                    await asyncio.wait_for(websocket.receive_text(), timeout=20.0)
                except TimeoutError:
                    await websocket.send_json({"type": "ping"})
        except WebSocketDisconnect:
            pass
        finally:
            hub.unregister(target_device_id, websocket)

    return app

