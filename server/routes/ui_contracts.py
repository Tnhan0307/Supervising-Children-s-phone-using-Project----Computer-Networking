"""Read policy cho dashboard. N1 nối DB/auth, N3 đã chuẩn bị caller."""

from uuid import UUID
from fastapi import APIRouter, Depends, Header
from server.dependencies import pending, require_viewer
from server.routes import ERROR_RESPONSES
from shared.models import Child, ChildRequest, PolicyView, Principal, WebChildRequest

router = APIRouter()


@router.get(
    "/children/{child_id}/policy",
    response_model=PolicyView,
    responses=ERROR_RESPONSES,
    tags=["control"],
    openapi_extra={
        "x-contract": {
            "owner": "N1",
            "caller": "dashboard/child-view",
            "auth": "viewer",
            "checks": "Query scope parent/child-view trước trả policy/version; N1 hiện thực",
            "timeout_sec": 10,
            "retry": "GET retry 1/2/4s; không ghi dữ liệu",
            "schema_version": "1.0",
            "implemented": False,
        }
    },
)
async def get_parent_policy(
    child_id: UUID, principal: Principal = Depends(require_viewer)
):
    pending("N1", "read policy/version cho form dashboard")


@router.get(
    "/children/{child_id}",
    response_model=Child,
    responses=ERROR_RESPONSES,
    openapi_extra={
        "x-contract": {
            "owner": "N1",
            "caller": "dashboard/child-view",
            "auth": "viewer",
            "checks": "Query scope trước trả biệt danh; ngoài scope 404",
            "timeout_sec": 10,
            "retry": "GET retry 1/2/4s",
            "schema_version": "1.0",
            "implemented": False,
        }
    },
)
async def get_child_profile(
    child_id: UUID, principal: Principal = Depends(require_viewer)
):
    pending("N1", "đọc một hồ sơ trong scope")


@router.post(
    "/children/{child_id}/requests",
    response_model=ChildRequest,
    responses=ERROR_RESPONSES,
    openapi_extra={
        "x-contract": {
            "owner": "N1",
            "caller": "child-view web",
            "auth": "viewer",
            "checks": "CSRF, child/session/device ownership; tạo request, không áp lệnh trực tiếp",
            "timeout_sec": 10,
            "retry": "Cùng Idempotency-Key và request_id",
            "schema_version": "1.0",
            "implemented": False,
        }
    },
)
async def web_child_request(
    child_id: UUID,
    body: WebChildRequest,
    principal: Principal = Depends(require_viewer),
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
):
    pending("N1", "web child request dùng chung service với device request")
