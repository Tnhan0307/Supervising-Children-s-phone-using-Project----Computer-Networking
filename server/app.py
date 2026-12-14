from fastapi import FastAPI, Request, WebSocket, WebSocketException
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

from server.routes.control import router as control_router
from server.routes.reports import router as report_router
from server.routes.ui_contracts import router as ui_router


def create_app() -> FastAPI:
    app = FastAPI(title="OpenGuard Kids - contract scaffold", version="1.0.0",
                  description="Chỉ bộ khung. Nghiệp vụ chưa hiện thực trả 501.")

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

    @app.get("/healthz", tags=["scaffold"])
    async def health():
        return {"status": "scaffold_only", "business_ready": False}

    @app.websocket("/api/v1/devices/{device_id}/commands/ws")
    async def commands_ws(websocket: WebSocket, device_id: str):
        # TODO N1: Authorization header, bind device_id, TTL/revoke trước accept.
        raise WebSocketException(code=1008, reason="N1: WebSocket auth/delivery chưa hiện thực")

    return app
