"""Read policy/profile and web child request endpoints for dashboard."""

from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException
from sqlalchemy.orm import Session, sessionmaker

from server.database import owned_child, owned_device
from server.dependencies import get_db_session, get_session_factory, require_viewer
from server.idempotency import run_idempotent
from server.routes import ERROR_RESPONSES
from server.services import create_child_request_row, get_latest_policy_revision
from shared.models import (
    Child,
    ChildRequest,
    ChildRequestInput,
    PolicyInput,
    PolicyView,
    Principal,
    WebChildRequest,
)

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
            "implemented": True,
        }
    },
)
def get_parent_policy(
    child_id: UUID,
    principal: Principal = Depends(require_viewer),
    session: Session = Depends(get_db_session),
):
    owned_child(session, principal, child_id)
    revision = get_latest_policy_revision(session, child_id)
    if revision is None:
        raise HTTPException(status_code=404, detail="Hồ sơ chưa có chính sách")
    return PolicyView(
        child_id=child_id,
        version=revision.version,
        policy=PolicyInput.model_validate(revision.template),
    )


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
            "implemented": True,
        }
    },
)
def get_child_profile(
    child_id: UUID,
    principal: Principal = Depends(require_viewer),
    session: Session = Depends(get_db_session),
):
    child = owned_child(session, principal, child_id)
    return Child(
        child_id=child.child_id,
        parent_id=child.parent_id,
        display_name=child.display_name,
    )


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
            "implemented": True,
        }
    },
)
def web_child_request(
    child_id: UUID,
    body: WebChildRequest,
    principal: Principal = Depends(require_viewer),
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
    factory: sessionmaker = Depends(get_session_factory),
):
    def _create(session: Session):
        child = owned_child(session, principal, child_id)
        device = owned_device(session, principal, body.device_id)
        if device.child_id != child.child_id:
            raise HTTPException(status_code=404, detail="Thiết bị không thuộc hồ sơ này")
        input_req = ChildRequestInput(
            request_id=body.request_id,
            kind=body.kind,
            reason=body.reason,
            requested_sec=body.requested_sec,
            domain=body.domain,
        )
        dto = create_child_request_row(
            session,
            child=child,
            device_id=device.device_id,
            body=input_req,
        )
        return 200, dto.model_dump(mode="json")

    _, payload, _ = run_idempotent(
        factory,
        scope_key=f"actor:{principal.actor_id}:child:{child_id}",
        operation="web_child_request",
        idempotency_key=idempotency_key,
        request_payload=body.model_dump(mode="json"),
        action=_create,
    )
    return ChildRequest.model_validate(payload)

