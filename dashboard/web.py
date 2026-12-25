"""N3. HTML shell cùng origin. Dữ liệu được lấy qua API có auth của N1."""

from pathlib import Path
from fastapi import APIRouter, FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

ROOT = Path(__file__).resolve().parent
TEMPLATES = Jinja2Templates(directory=str(ROOT / "templates"))


def mount_assets(app: FastAPI) -> None:
    app.mount("/assets", StaticFiles(directory=str(ROOT / "static")), name="assets")


def create_dashboard_router(mode="live"):
    router = APIRouter()

    async def page(request: Request):
        response = TEMPLATES.TemplateResponse(
            request=request, name="app.html", context={"mode": mode}
        )
        response.headers["Cache-Control"] = "no-store"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; connect-src 'self'; font-src 'self'; "
            "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        return response

    for path in [
        "/",
        "/parent",
        "/reports",
        "/policies",
        "/requests",
        "/devices",
        "/audit",
        "/privacy",
        "/child",
        "/login",
    ]:
        router.add_api_route(path, page, methods=["GET"], include_in_schema=False)
    return router
