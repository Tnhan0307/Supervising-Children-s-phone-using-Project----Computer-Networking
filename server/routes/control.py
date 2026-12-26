"""Router hợp đồng. TODO theo owner, endpoint chưa làm trả 501."""
from datetime import UTC, datetime, timedelta
from sqlite3 import SQLITE_BUSY, SQLITE_LOCKED
from time import sleep
from uuid import UUID
from typing import Annotated
from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response
from sqlalchemy import and_, delete, or_, select, update
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker
from shared import models as m
from server.auth import (
    LOCKOUT_DURATION,
    MAX_FAILED_LOGIN_ATTEMPTS,
    AuthConfig,
    SlidingWindowRateLimiter,
    clear_session_cookie,
    create_web_session,
    derive_csrf_token,
    dummy_verify_password,
    get_client_ip,
    hash_secret,
    issue_device_tokens,
    revoke_all_device_tokens,
    revoke_token_family,
    set_session_cookie,
    verify_password,
)
from server.database import (
    ActivityEventRow,
    AuditRow,
    ChildRequestRow,
    ChildRow,
    CommandRow,
    DeletionDeviceRow,
    DeletionJobRow,
    DeviceRow,
    DeviceTokenRow,
    EventEnvelopeRow,
    PairingCodeRow,
    ParentRow,
    PolicyRevisionRow,
    WebSessionRow,
    owned_child,
    owned_device,
    next_policy_version,
    store_event,
    utc_now,
)
from server.dependencies import (
    get_auth_config,
    get_command_hub,
    get_db_session,
    get_rate_limiter,
    get_scoped_session,
    get_session_factory,
    pending,
    require_device,
    require_parent,
    require_reader,
    require_viewer,
)
from server.idempotency import run_idempotent
from server.routes import ERROR_RESPONSES
from server.services import (
    COMMAND_DEFAULT_TTL,
    CONSENT_NOTICE_VERSION,
    POLICY_VALIDITY,
    child_request_row_to_dto,
    command_row_to_dto,
    create_child_request_row,
    create_pairing_code_row,
    decode_cursor,
    encode_cursor,
    ensure_device_key,
    get_latest_policy_revision,
    list_pending_commands,
    mark_commands_delivered,
    parse_if_match_version,
    sign_policy_for_device,
    sign_policy_without_device,
)
from server.ws_hub import CommandHub
from shared.protocols import ScopedSession

router = APIRouter()

@router.post('/auth/login', response_model=m.ParentSession,
    tags=['control'], operation_id='post_auth_login',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'public',
                'checks': 'Tạo cookie session; rate limit IP; scrypt + lockout 5 lần sai/15 phút',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def post_auth_login(
    body: m.LoginInput,
    request: Request,
    response: Response,
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
    factory: sessionmaker = Depends(get_session_factory),
    config: AuthConfig = Depends(get_auth_config),
    limiter: SlidingWindowRateLimiter = Depends(get_rate_limiter),
):
    client_ip = get_client_ip(request)
    limiter.check("login", client_ip, limit=20, window_sec=60)

    username = body.username.strip()
    password = body.password.get_secret_value()
    ip_scope = hash_secret(f"{client_ip}:{username.lower()}", config.digest_key, "login-scope")

    def _authenticate(session: Session):
        now = utc_now()
        parent = session.scalar(select(ParentRow).where(ParentRow.username == username))
        if parent is None:
            dummy_verify_password(password)
            raise HTTPException(status_code=401, detail="Tài khoản hoặc mật khẩu không đúng")

        if parent.locked_until is not None and parent.locked_until > now:
            retry_after = max(1, int((parent.locked_until - now).total_seconds()))
            raise HTTPException(
                status_code=429,
                detail="Tài khoản tạm khóa do đăng nhập sai nhiều lần",
                headers={"Retry-After": str(retry_after)},
            )

        if not verify_password(password, parent.password_hash):
            attempts = (parent.failed_attempts or 0) + 1
            values: dict = {"failed_attempts": attempts}
            locked_headers = None
            if attempts >= MAX_FAILED_LOGIN_ATTEMPTS:
                values["locked_until"] = now + LOCKOUT_DURATION
                locked_headers = {"Retry-After": str(int(LOCKOUT_DURATION.total_seconds()))}
            session.execute(
                update(ParentRow)
                .where(ParentRow.parent_id == parent.parent_id)
                .values(**values)
            )
            session.commit()
            if locked_headers is not None:
                raise HTTPException(
                    status_code=429,
                    detail="Tài khoản tạm khóa do đăng nhập sai nhiều lần",
                    headers=locked_headers,
                )
            raise HTTPException(status_code=401, detail="Tài khoản hoặc mật khẩu không đúng")

        session.execute(
            update(ParentRow)
            .where(ParentRow.parent_id == parent.parent_id)
            .values(failed_attempts=0, locked_until=None)
        )
        ws, raw_token, csrf_token = create_web_session(
            session,
            config=config,
            parent_id=parent.parent_id,
            role=m.Role.PARENT,
            now=now,
        )
        payload = m.ParentSession(
            principal=m.Principal(
                actor_id=parent.parent_id,
                parent_id=parent.parent_id,
                role=m.Role.PARENT,
                child_ids=[],
            ),
            expires_at=ws.expires_at,
            csrf_token=csrf_token,
        ).model_dump(mode="json")
        payload["_session_cookie"] = raw_token
        return 200, payload

    _, cached_body, _ = run_idempotent(
        factory,
        scope_key=f"public:login:{ip_scope}",
        operation="login",
        idempotency_key=idempotency_key,
        request_payload={"username": username, "password": password},
        action=_authenticate,
    )
    cookie_value = cached_body.pop("_session_cookie", None)
    if cookie_value:
        set_session_cookie(response, cookie_value, config=config)
    return m.ParentSession.model_validate(cached_body)


@router.get('/auth/session', response_model=m.ParentSession,
    tags=['control'], operation_id='get_auth_session',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'viewer',
                'checks': 'Session server-side; role và child scope',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def get_auth_session(
    request: Request,
    principal: m.Principal = Depends(require_viewer),
    session: Session = Depends(get_db_session),
    config: AuthConfig = Depends(get_auth_config),
):
    session_id = getattr(request.state, "web_session_id", None)
    ws = session.get(WebSessionRow, session_id) if session_id is not None else None
    if ws is None or ws.revoked_at is not None or ws.expires_at <= utc_now():
        raise HTTPException(status_code=401, detail="Phiên không hợp lệ hoặc đã hết hạn")
    csrf_token = derive_csrf_token(ws.session_id, config.digest_key)
    return m.ParentSession(
        principal=principal,
        expires_at=ws.expires_at,
        csrf_token=csrf_token,
    )


@router.post('/auth/logout', response_model=m.Done,
    tags=['control'], operation_id='post_auth_logout',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard/child-view',
                'auth': 'viewer',
                'checks': 'Hủy session phía server và cookie; CSRF',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def post_auth_logout(
    request: Request,
    response: Response,
    principal: m.Principal = Depends(require_viewer),
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
    factory: sessionmaker = Depends(get_session_factory),
    config: AuthConfig = Depends(get_auth_config),
):
    session_id = getattr(request.state, "web_session_id", None)
    if session_id is None:
        raise HTTPException(status_code=401, detail="Phiên không hợp lệ")

    def _logout(session: Session):
        session.execute(
            update(WebSessionRow)
            .where(WebSessionRow.session_id == session_id, WebSessionRow.revoked_at.is_(None))
            .values(revoked_at=utc_now())
        )
        return 200, m.Done(completed=True).model_dump(mode="json")

    _, body, _ = run_idempotent(
        factory,
        scope_key=f"session:{session_id}",
        operation="logout",
        idempotency_key=idempotency_key,
        request_payload={"logout": True},
        action=_logout,
    )
    clear_session_cookie(response, config=config)
    return m.Done.model_validate(body)


@router.post('/auth/device/refresh', response_model=m.DeviceCredentials,
    tags=['control'], operation_id='post_auth_device_refresh',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'agent',
                'auth': 'public',
                'checks': 'Refresh rotation, device binding, revoke; retry cùng key',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def post_auth_device_refresh(
    body: m.RefreshInput,
    request: Request,
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
    factory: sessionmaker = Depends(get_session_factory),
    config: AuthConfig = Depends(get_auth_config),
    limiter: SlidingWindowRateLimiter = Depends(get_rate_limiter),
):
    client_ip = get_client_ip(request)
    limiter.check("device-refresh", client_ip, limit=30, window_sec=60)
    raw_refresh = body.refresh_token.get_secret_value()
    refresh_digest = hash_secret(raw_refresh, config.digest_key, "device-refresh")

    def _refresh(session: Session):
        now = utc_now()
        device = session.get(DeviceRow, body.device_id)
        if device is None:
            raise HTTPException(status_code=401, detail="Thiết bị hoặc token không hợp lệ")
        if device.revoked_at is not None:
            raise HTTPException(status_code=410, detail="Thiết bị đã bị thu hồi")

        token_row = session.scalar(
            select(DeviceTokenRow).where(
                DeviceTokenRow.token_digest == refresh_digest,
                DeviceTokenRow.token_kind == "refresh",
                DeviceTokenRow.device_id == body.device_id,
            )
        )
        if token_row is None:
            raise HTTPException(status_code=401, detail="Refresh token không hợp lệ")
        if token_row.consumed_at is not None:
            # Refresh token reuse: revoke the entire rotation family and persist immediately.
            revoke_token_family(session, token_row.family_id, now=now)
            session.commit()
            raise HTTPException(status_code=401, detail="Refresh token đã được sử dụng; family đã bị thu hồi")
        if token_row.revoked_at is not None:
            raise HTTPException(status_code=410, detail="Refresh token đã bị thu hồi")
        if token_row.expires_at <= now:
            raise HTTPException(status_code=401, detail="Refresh token đã hết hạn")

        consumed = session.execute(
            update(DeviceTokenRow)
            .where(
                DeviceTokenRow.token_id == token_row.token_id,
                DeviceTokenRow.consumed_at.is_(None),
                DeviceTokenRow.revoked_at.is_(None),
            )
            .values(consumed_at=now)
        )
        if consumed.rowcount != 1:
            revoke_token_family(session, token_row.family_id, now=now)
            session.commit()
            raise HTTPException(status_code=401, detail="Refresh token đã được sử dụng; family đã bị thu hồi")

        child = session.get(ChildRow, device.child_id)
        if child is None:
            raise HTTPException(status_code=401, detail="Hồ sơ không tồn tại")

        new_access, new_refresh, expires_in = issue_device_tokens(
            session,
            config=config,
            device_id=device.device_id,
            family_id=token_row.family_id,
            previous_refresh_id=token_row.token_id,
            now=now,
        )
        signing_key = ensure_device_key(session, device.device_id, now=now)
        creds = m.DeviceCredentials(
            device_id=device.device_id,
            child_id=child.child_id,
            access_token=new_access,
            refresh_token=new_refresh,
            hmac_key=signing_key.key_material,
            policy_key_version=signing_key.key_version,
            expires_in_sec=expires_in,
            purge_generation=child.purge_generation,
        )
        return 200, creds.model_dump(mode="json")

    _, payload, _ = run_idempotent(
        factory,
        scope_key=f"public:refresh:{body.device_id}",
        operation="device_refresh",
        idempotency_key=idempotency_key,
        request_payload={"device_id": str(body.device_id), "refresh_digest": refresh_digest},
        action=_refresh,
    )
    return m.DeviceCredentials.model_validate(payload)


@router.post('/auth/child-session', response_model=m.ParentSession,
    tags=['control'], operation_id='post_auth_child_session',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'tray handoff',
                'auth': 'public',
                'checks': 'Mã child-view do parent tạo; 8 ký tự, TTL 600s; namespace '
                          'khác mã enroll thiết bị',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def post_auth_child_session(
    body: m.ChildSessionInput,
    request: Request,
    response: Response,
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
    factory: sessionmaker = Depends(get_session_factory),
    config: AuthConfig = Depends(get_auth_config),
    limiter: SlidingWindowRateLimiter = Depends(get_rate_limiter),
):
    client_ip = get_client_ip(request)
    limiter.check("child-session", client_ip, limit=20, window_sec=60)
    code_digest = hash_secret(body.code, config.digest_key, "code:child-view")

    def _redeem(session: Session):
        now = utc_now()
        code_row = session.scalar(
            select(PairingCodeRow).where(
                PairingCodeRow.purpose == "child-view",
                PairingCodeRow.code_digest == code_digest,
            )
        )
        if code_row is None or code_row.consumed_at is not None or code_row.expires_at <= now:
            raise HTTPException(status_code=401, detail="Mã xem của con không hợp lệ hoặc đã hết hạn")

        consumed = session.execute(
            update(PairingCodeRow)
            .where(
                PairingCodeRow.code_id == code_row.code_id,
                PairingCodeRow.consumed_at.is_(None),
                PairingCodeRow.expires_at > now,
            )
            .values(consumed_at=now)
        )
        if consumed.rowcount != 1:
            raise HTTPException(status_code=401, detail="Mã xem của con đã được sử dụng")

        child = session.get(ChildRow, code_row.child_id)
        if child is None:
            raise HTTPException(status_code=401, detail="Hồ sơ không tồn tại")

        ws, raw_token, csrf_token = create_web_session(
            session,
            config=config,
            parent_id=child.parent_id,
            role=m.Role.CHILD_VIEW,
            scoped_child_id=child.child_id,
            now=now,
        )
        payload = m.ParentSession(
            principal=m.Principal(
                actor_id=child.parent_id,
                parent_id=child.parent_id,
                role=m.Role.CHILD_VIEW,
                child_ids=[child.child_id],
            ),
            expires_at=ws.expires_at,
            csrf_token=csrf_token,
        ).model_dump(mode="json")
        payload["_session_cookie"] = raw_token
        return 200, payload

    _, cached_body, _ = run_idempotent(
        factory,
        scope_key=f"public:child-session:{code_digest}",
        operation="child_session",
        idempotency_key=idempotency_key,
        request_payload={"code_digest": code_digest},
        action=_redeem,
    )
    cookie_value = cached_body.pop("_session_cookie", None)
    if cookie_value:
        set_session_cookie(response, cookie_value, config=config)
    return m.ParentSession.model_validate(cached_body)


@router.post('/children', response_model=m.Child,
    tags=['control'], operation_id='post_children',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'parent_id lấy từ principal',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def post_children(
    body: m.ChildInput,
    principal: m.Principal = Depends(require_parent),
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
    factory: sessionmaker = Depends(get_session_factory),
):
    def _create(session: Session):
        row = ChildRow(parent_id=principal.parent_id, display_name=body.display_name.strip())
        session.add(row)
        session.flush()
        return 200, m.Child(
            child_id=row.child_id,
            parent_id=row.parent_id,
            display_name=row.display_name,
        ).model_dump(mode="json")

    _, payload, _ = run_idempotent(
        factory,
        scope_key=f"parent:{principal.parent_id}",
        operation="create_child",
        idempotency_key=idempotency_key,
        request_payload=body.model_dump(mode="json"),
        action=_create,
    )
    return m.Child.model_validate(payload)


@router.get('/children', response_model=m.ChildList,
    tags=['control'], operation_id='get_children',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Chỉ children thuộc parent',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def get_children(
    principal: m.Principal = Depends(require_parent),
    cursor: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
    session: Session = Depends(get_db_session),
):
    scope = f"children:{principal.parent_id}"
    cursor_data = decode_cursor(cursor, scope)
    query = select(ChildRow).where(ChildRow.parent_id == principal.parent_id)
    if cursor_data is not None:
        query = query.where(ChildRow.child_id > UUID(cursor_data["id"]))
    rows = list(session.scalars(query.order_by(ChildRow.child_id.asc()).limit(limit + 1)))
    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor = encode_cursor({"s": scope, "id": str(page[-1].child_id)}) if has_more and page else None
    return m.ChildList(
        items=[
            m.Child(child_id=row.child_id, parent_id=row.parent_id, display_name=row.display_name)
            for row in page
        ],
        next_cursor=next_cursor,
    )


@router.get('/children/{child_id}/devices', response_model=m.DeviceList,
    tags=['control'], operation_id='get_children_child_id_devices',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard/child-view',
                'auth': 'viewer',
                'checks': 'Chỉ đọc thiết bị thuộc hồ sơ mà phiên được phép xem',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def get_children_child_id_devices(
    child_id: UUID,
    principal: m.Principal = Depends(require_viewer),
    cursor: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
    session: Session = Depends(get_db_session),
):
    child = owned_child(session, principal, child_id)
    scope = f"devices:{principal.actor_id}:{child_id}"
    cursor_data = decode_cursor(cursor, scope)
    query = select(DeviceRow).where(DeviceRow.child_id == child.child_id)
    if cursor_data is not None:
        query = query.where(DeviceRow.device_id > UUID(cursor_data["id"]))
    rows = list(session.scalars(query.order_by(DeviceRow.device_id.asc()).limit(limit + 1)))
    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor = encode_cursor({"s": scope, "id": str(page[-1].device_id)}) if has_more and page else None
    return m.DeviceList(
        items=[
            m.Device(
                device_id=row.device_id,
                child_id=row.child_id,
                display_name=row.display_name,
                revoked=row.revoked_at is not None,
                policy_version=child.policy_version,
                purge_generation=child.purge_generation,
            )
            for row in page
        ],
        next_cursor=next_cursor,
    )


@router.post('/children/{child_id}/enrollment-codes', response_model=m.EnrollmentCode,
    tags=['control'], operation_id='post_children_child_id_enrollment_codes',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Mã enroll 8 ký tự, 600 giây, dùng một lần',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def post_children_child_id_enrollment_codes(
    child_id: UUID,
    principal: m.Principal = Depends(require_parent),
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
    factory: sessionmaker = Depends(get_session_factory),
    config: AuthConfig = Depends(get_auth_config),
):
    def _create(session: Session):
        owned_child(session, principal, child_id)
        code = create_pairing_code_row(
            session,
            config=config,
            purpose="enroll",
            child_id=child_id,
            created_by=principal.parent_id,
        )
        return 200, code.model_dump(mode="json")

    _, payload, _ = run_idempotent(
        factory,
        scope_key=f"parent:{principal.parent_id}:child:{child_id}",
        operation="create_enrollment_code",
        idempotency_key=idempotency_key,
        request_payload={"child_id": str(child_id), "purpose": "enroll"},
        action=_create,
    )
    return m.EnrollmentCode.model_validate(payload)


@router.post('/children/{child_id}/view-codes', response_model=m.EnrollmentCode,
    tags=['control'], operation_id='post_children_child_id_view_codes',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Mã child-view 8 ký tự, 600 giây, dùng một lần, giới hạn đúng '
                          'child',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def post_children_child_id_view_codes(
    child_id: UUID,
    principal: m.Principal = Depends(require_parent),
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
    factory: sessionmaker = Depends(get_session_factory),
    config: AuthConfig = Depends(get_auth_config),
):
    def _create(session: Session):
        owned_child(session, principal, child_id)
        code = create_pairing_code_row(
            session,
            config=config,
            purpose="child-view",
            child_id=child_id,
            created_by=principal.parent_id,
        )
        return 200, code.model_dump(mode="json")

    _, payload, _ = run_idempotent(
        factory,
        scope_key=f"parent:{principal.parent_id}:child:{child_id}",
        operation="create_view_code",
        idempotency_key=idempotency_key,
        request_payload={"child_id": str(child_id), "purpose": "child-view"},
        action=_create,
    )
    return m.EnrollmentCode.model_validate(payload)


@router.post('/enroll', response_model=m.DeviceCredentials,
    tags=['control'], operation_id='post_enroll',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'agent',
                'auth': 'public',
                'checks': 'Rate limit; tiêu thụ mã và lưu consent trong một transaction',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def post_enroll(
    body: m.EnrollmentInput,
    request: Request,
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
    factory: sessionmaker = Depends(get_session_factory),
    config: AuthConfig = Depends(get_auth_config),
    limiter: SlidingWindowRateLimiter = Depends(get_rate_limiter),
):
    client_ip = get_client_ip(request)
    limiter.check("enroll", client_ip, limit=20, window_sec=60)
    code_digest = hash_secret(body.code, config.digest_key, "code:enroll")
    fingerprint_digest = hash_secret(body.fingerprint_sha256, config.digest_key, "device-fingerprint")

    def _enroll(session: Session):
        now = utc_now()
        code_row = session.scalar(
            select(PairingCodeRow).where(
                PairingCodeRow.purpose == "enroll",
                PairingCodeRow.code_digest == code_digest,
            )
        )
        if code_row is None or code_row.consumed_at is not None or code_row.expires_at <= now:
            raise HTTPException(status_code=401, detail="Mã ghép thiết bị không hợp lệ hoặc đã hết hạn")

        consumed = session.execute(
            update(PairingCodeRow)
            .where(
                PairingCodeRow.code_id == code_row.code_id,
                PairingCodeRow.consumed_at.is_(None),
                PairingCodeRow.expires_at > now,
            )
            .values(consumed_at=now)
        )
        if consumed.rowcount != 1:
            raise HTTPException(status_code=401, detail="Mã ghép thiết bị đã được sử dụng")

        child = session.get(ChildRow, code_row.child_id)
        if child is None:
            raise HTTPException(status_code=401, detail="Hồ sơ không tồn tại")

        device = DeviceRow(
            child_id=child.child_id,
            display_name=body.display_name.strip(),
            fingerprint_digest=fingerprint_digest,
            enrolled_at=now,
            consent_parent_id=code_row.created_by,
            consent_notice_version=CONSENT_NOTICE_VERSION,
            consent_recorded_at=now,
        )
        session.add(device)
        session.flush()

        signing_key = ensure_device_key(session, device.device_id, now=now)
        latest_revision = get_latest_policy_revision(session, child.child_id)
        if latest_revision is not None:
            sign_policy_for_device(session, revision=latest_revision, device_id=device.device_id, now=now)

        access_token, refresh_token, expires_in = issue_device_tokens(
            session,
            config=config,
            device_id=device.device_id,
            now=now,
        )
        creds = m.DeviceCredentials(
            device_id=device.device_id,
            child_id=child.child_id,
            access_token=access_token,
            refresh_token=refresh_token,
            hmac_key=signing_key.key_material,
            policy_key_version=signing_key.key_version,
            expires_in_sec=expires_in,
            purge_generation=child.purge_generation,
        )
        return 200, creds.model_dump(mode="json")

    _, payload, _ = run_idempotent(
        factory,
        scope_key=f"public:enroll:{code_digest}",
        operation="enroll",
        idempotency_key=idempotency_key,
        request_payload={
            "code_digest": code_digest,
            "fingerprint_sha256": body.fingerprint_sha256,
            "display_name": body.display_name.strip(),
        },
        action=_enroll,
    )
    return m.DeviceCredentials.model_validate(payload)


@router.get('/devices/{device_id}', response_model=m.Device,
    tags=['control'], operation_id='get_devices_device_id',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'agent',
                'auth': 'device',
                'checks': 'Device token chỉ truy cập đúng device_id',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def get_devices_device_id(
    device_id: UUID,
    principal: m.Principal = Depends(require_device),
    session: Session = Depends(get_db_session),
):
    device = session.get(DeviceRow, device_id)
    if device is None:
        raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị")
    child = session.get(ChildRow, device.child_id)
    if child is None:
        raise HTTPException(status_code=404, detail="Không tìm thấy hồ sơ")
    return m.Device(
        device_id=device.device_id,
        child_id=device.child_id,
        display_name=device.display_name,
        revoked=device.revoked_at is not None,
        policy_version=child.policy_version,
        purge_generation=child.purge_generation,
    )


@router.post('/devices/{device_id}/revoke', response_model=m.Done,
    tags=['control'], operation_id='post_devices_device_id_revoke',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Ownership qua device.child.parent_id, thu hồi toàn bộ token',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def post_devices_device_id_revoke(
    device_id: UUID,
    principal: m.Principal = Depends(require_parent),
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
    factory: sessionmaker = Depends(get_session_factory),
):
    def _revoke(session: Session):
        device = owned_device(session, principal, device_id)
        now = utc_now()
        if device.revoked_at is None:
            device.revoked_at = now
        revoke_all_device_tokens(session, device.device_id, now=now)
        session.flush()
        return 200, m.Done(completed=True).model_dump(mode="json")

    _, payload, _ = run_idempotent(
        factory,
        scope_key=f"parent:{principal.parent_id}:device:{device_id}",
        operation="revoke_device",
        idempotency_key=idempotency_key,
        request_payload={"device_id": str(device_id)},
        action=_revoke,
    )
    return m.Done.model_validate(payload)


@router.put('/children/{child_id}/policy', response_model=m.SignedPolicy,
    tags=['control'], operation_id='put_children_child_id_policy',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Query ownership, If-Match version; audit cùng transaction',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def put_children_child_id_policy(
    child_id: UUID,
    body: m.PolicyInput,
    request: Request,
    principal: m.Principal = Depends(require_parent),
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
    if_match: str = Header(alias="If-Match"),
    factory: sessionmaker = Depends(get_session_factory),
    config: AuthConfig = Depends(get_auth_config),
):
    expected_version = parse_if_match_version(if_match)
    source_ip = get_client_ip(request)

    def _put_policy(session: Session):
        child = owned_child(session, principal, child_id)
        if child.policy_version != expected_version:
            raise HTTPException(
                status_code=409,
                detail="Phiên bản chính sách đã thay đổi, vui lòng tải lại",
            )

        previous_revision = get_latest_policy_revision(session, child.child_id)
        policy_before = previous_revision.template if previous_revision is not None else None

        # Force set_by from authenticated principal (never trust client-supplied set_by).
        normalized_body = body.model_copy(
            update={
                "app_rules": [
                    rule.model_copy(update={"set_by": principal.actor_id}) for rule in body.app_rules
                ],
                "domain_rules": [
                    rule.model_copy(update={"set_by": principal.actor_id}) for rule in body.domain_rules
                ],
            }
        )
        template_dict = normalized_body.model_dump(mode="json")

        now = utc_now()
        new_version = next_policy_version(session, child.child_id)
        revision = PolicyRevisionRow(
            child_id=child.child_id,
            version=new_version,
            timezone=normalized_body.schedule.timezone,
            template=template_dict,
            created_by=principal.actor_id,
            effective_at=now,
            expires_at=now + POLICY_VALIDITY,
        )
        session.add(revision)
        session.flush()

        session.add(
            AuditRow(
                actor_id=principal.actor_id,
                child_id=child.child_id,
                ts=now,
                source_ip=source_ip,
                policy_before=policy_before,
                policy_after=template_dict,
            )
        )

        active_devices = list(
            session.scalars(
                select(DeviceRow)
                .where(DeviceRow.child_id == child.child_id, DeviceRow.revoked_at.is_(None))
                .order_by(DeviceRow.device_id.asc())
            )
        )
        signed_first: m.SignedPolicy | None = None
        for device in active_devices:
            signed = sign_policy_for_device(session, revision=revision, device_id=device.device_id, now=now)
            if signed_first is None:
                signed_first = signed
        if signed_first is None:
            signed_first = sign_policy_without_device(revision=revision, config=config)

        session.flush()
        return 200, signed_first.model_dump(mode="json")

    _, payload, _ = run_idempotent(
        factory,
        scope_key=f"parent:{principal.parent_id}:child:{child_id}",
        operation="put_policy",
        idempotency_key=idempotency_key,
        request_payload={"if_match": expected_version, "body": body.model_dump(mode="json")},
        action=_put_policy,
    )
    return m.SignedPolicy.model_validate(payload)


@router.get('/devices/{device_id}/policy', response_model=m.SignedPolicy,
    tags=['control'], operation_id='get_devices_device_id_policy',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'agent',
                'auth': 'device',
                'checks': 'Bind device_id; signed payload; reject downgrade',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def get_devices_device_id_policy(
    device_id: UUID,
    principal: m.Principal = Depends(require_device),
    factory: sessionmaker = Depends(get_session_factory),
):
    with factory.begin() as session:
        device = session.get(DeviceRow, device_id)
        if device is None or device.revoked_at is not None:
            raise HTTPException(status_code=410, detail="Thiết bị đã bị thu hồi")
        revision = get_latest_policy_revision(session, device.child_id)
        if revision is None:
            raise HTTPException(status_code=404, detail="Hồ sơ chưa có chính sách")
        return sign_policy_for_device(session, revision=revision, device_id=device.device_id)


@router.post('/devices/{device_id}/heartbeat', response_model=m.HeartbeatOutput,
    tags=['control'], operation_id='post_devices_device_id_heartbeat',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'agent',
                'auth': 'device',
                'checks': 'Không dùng heartbeat để cộng duration báo cáo',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def post_devices_device_id_heartbeat(
    device_id: UUID,
    body: m.HeartbeatInput,
    principal: m.Principal = Depends(require_device),
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
    factory: sessionmaker = Depends(get_session_factory),
):
    def _heartbeat(session: Session):
        now = utc_now()
        device = session.get(DeviceRow, device_id)
        if device is None or device.revoked_at is not None:
            raise HTTPException(status_code=410, detail="Thiết bị đã bị thu hồi")
        child = session.get(ChildRow, device.child_id)
        if child is None:
            raise HTTPException(status_code=404, detail="Không tìm thấy hồ sơ")

        device.last_seen_at = now
        device.reported_policy_version = body.policy_version
        device.reported_used_sec = body.used_today_sec
        device.agent_state = body.agent_state
        device.tray_visible = body.tray_visible

        pending_rows = list_pending_commands(session, device.device_id, now=now)
        mark_commands_delivered(session, [row.command_id for row in pending_rows], now=now)
        session.flush()

        out = m.HeartbeatOutput(
            server_time=now,
            policy_version=child.policy_version,
            purge_generation=child.purge_generation,
            commands=[command_row_to_dto(row) for row in pending_rows],
        )
        return 200, out.model_dump(mode="json")

    _, payload, _ = run_idempotent(
        factory,
        scope_key=f"device:{device_id}",
        operation="heartbeat",
        idempotency_key=idempotency_key,
        request_payload=body.model_dump(mode="json"),
        action=_heartbeat,
    )
    return m.HeartbeatOutput.model_validate(payload)


@router.post('/devices/{device_id}/events', response_model=m.BatchReceipt,
    tags=['control'], operation_id='post_devices_device_id_events',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'agent',
                'auth': 'device',
                'checks': 'Event device/child khớp token, generation barrier, unique '
                          'event_id',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def post_devices_device_id_events(
    device_id: UUID,
    body: m.EventBatch,
    principal: m.Principal = Depends(require_device),
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
    factory: sessionmaker = Depends(get_session_factory),
):
    def _ingest(session: Session):
        receipts: list[m.EventReceipt] = []
        for item in body.items:
            sp = session.begin_nested()
            try:
                status = store_event(session, device_id, body.batch_id, body.purge_generation, item)
                sp.commit()
                receipts.append(m.EventReceipt(event_id=item.event_id, status=status))
            except HTTPException as exc:
                sp.rollback()
                if exc.status_code == 410:
                    raise
                if exc.status_code == 409 and "STALE_GENERATION" in str(exc.detail):
                    raise
                code = "CONFLICT" if exc.status_code == 409 else "OUT_OF_SCOPE"
                receipts.append(
                    m.EventReceipt(event_id=item.event_id, status="rejected", error_code=code)
                )
        return 200, m.BatchReceipt(batch_id=body.batch_id, items=receipts).model_dump(mode="json")

    for attempt in range(3):
        try:
            _, payload, _ = run_idempotent(
                factory,
                scope_key=f"device:{device_id}",
                operation="events",
                idempotency_key=idempotency_key,
                request_payload=body.model_dump(mode="json"),
                action=_ingest,
            )
            return m.BatchReceipt.model_validate(payload)
        except OperationalError as exc:
            code = getattr(exc.orig, "sqlite_errorcode", 0) & 0xFF
            if code not in (SQLITE_BUSY, SQLITE_LOCKED) or attempt == 2:
                raise HTTPException(
                    status_code=503,
                    detail="Database đang bận, vui lòng thử lại",
                    headers={"Retry-After": "1"},
                ) from None
            sleep(0.05 * (attempt + 1))


@router.post('/devices/{device_id}/commands', response_model=m.Command,
    tags=['control'], operation_id='post_devices_device_id_commands',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Ownership; command_id bền vững; TTL',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def post_devices_device_id_commands(
    device_id: UUID,
    body: m.CommandInput,
    principal: m.Principal = Depends(require_parent),
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
    factory: sessionmaker = Depends(get_session_factory),
    hub: CommandHub = Depends(get_command_hub),
):
    def _create_command(session: Session):
        device = owned_device(session, principal, device_id)
        if device.revoked_at is not None:
            raise HTTPException(status_code=410, detail="Thiết bị đã bị thu hồi")
        child = session.get(ChildRow, device.child_id)
        if child is None:
            raise HTTPException(status_code=404, detail="Không tìm thấy hồ sơ")
        now = utc_now()
        row = CommandRow(
            device_id=device.device_id,
            kind=body.kind.value,
            additional_sec=body.additional_sec,
            issued_at=now,
            expires_at=now + COMMAND_DEFAULT_TTL,
            purge_generation=child.purge_generation,
            status="pending",
        )
        session.add(row)
        session.flush()
        return 200, command_row_to_dto(row).model_dump(mode="json")

    _, payload, replayed = run_idempotent(
        factory,
        scope_key=f"parent:{principal.parent_id}:device:{device_id}",
        operation="create_command",
        idempotency_key=idempotency_key,
        request_payload=body.model_dump(mode="json"),
        action=_create_command,
    )
    if not replayed:
        hub.notify_from_sync(device_id, payload)
    return m.Command.model_validate(payload)


@router.post('/devices/{device_id}/commands/{command_id}/ack', response_model=m.Done,
    tags=['control'], operation_id='post_devices_device_id_commands_command_id_ack',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'agent',
                'auth': 'device',
                'checks': 'ACK body/path cùng command_id; chỉ lệnh của device',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def post_devices_device_id_commands_command_id_ack(
    device_id: UUID,
    command_id: UUID,
    body: m.CommandAck,
    principal: m.Principal = Depends(require_device),
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
    factory: sessionmaker = Depends(get_session_factory),
):
    if body.command_id != command_id:
        raise HTTPException(status_code=422, detail="command_id trong body và path không khớp")

    def _ack(session: Session):
        row = session.scalar(
            select(CommandRow).where(
                CommandRow.command_id == command_id,
                CommandRow.device_id == device_id,
            )
        )
        if row is None:
            raise HTTPException(status_code=404, detail="Không tìm thấy lệnh của thiết bị")

        if body.status in {"applied", "already_applied"}:
            row.status = "applied"
            row.ack_status = body.status
            if row.applied_at is None:
                row.applied_at = body.applied_at
            row.error_code = None
        else:
            row.status = body.status
            row.ack_status = body.status
            row.error_code = body.error_code
        session.flush()
        return 200, m.Done(completed=True).model_dump(mode="json")

    _, payload, _ = run_idempotent(
        factory,
        scope_key=f"device:{device_id}:command:{command_id}",
        operation="command_ack",
        idempotency_key=idempotency_key,
        request_payload=body.model_dump(mode="json"),
        action=_ack,
    )
    return m.Done.model_validate(payload)


@router.post('/devices/{device_id}/requests', response_model=m.ChildRequest,
    tags=['control'], operation_id='post_devices_device_id_requests',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'agent via IPC',
                'auth': 'device',
                'checks': 'child_id từ token; request_id unique; retry giữ nguyên body',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def post_devices_device_id_requests(
    device_id: UUID,
    body: m.ChildRequestInput,
    principal: m.Principal = Depends(require_device),
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
    factory: sessionmaker = Depends(get_session_factory),
):
    def _create(session: Session):
        device = session.get(DeviceRow, device_id)
        if device is None or device.revoked_at is not None:
            raise HTTPException(status_code=410, detail="Thiết bị đã bị thu hồi")
        child = session.get(ChildRow, device.child_id)
        if child is None:
            raise HTTPException(status_code=404, detail="Không tìm thấy hồ sơ")
        dto = create_child_request_row(
            session,
            child=child,
            device_id=device.device_id,
            body=body,
        )
        return 200, dto.model_dump(mode="json")

    _, payload, _ = run_idempotent(
        factory,
        scope_key=f"device:{device_id}",
        operation="create_request",
        idempotency_key=idempotency_key,
        request_payload=body.model_dump(mode="json"),
        action=_create,
    )
    return m.ChildRequest.model_validate(payload)


@router.get('/children/{child_id}/requests', response_model=m.RequestList,
    tags=['control'], operation_id='get_children_child_id_requests',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard/child-view',
                'auth': 'viewer',
                'checks': 'Parent sở hữu child hoặc viewer bị scope đúng child',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def get_children_child_id_requests(
    child_id: UUID,
    principal: m.Principal = Depends(require_viewer),
    cursor: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
    session: Session = Depends(get_db_session),
):
    child = owned_child(session, principal, child_id)
    scope = f"requests:{principal.actor_id}:{child_id}"
    cursor_data = decode_cursor(cursor, scope)
    query = select(ChildRequestRow).where(
        ChildRequestRow.child_id == child.child_id,
        ChildRequestRow.purge_generation == child.purge_generation,
    )
    if cursor_data is not None:
        cursor_ts = datetime.fromisoformat(cursor_data["ts"])
        cursor_id = UUID(cursor_data["id"])
        query = query.where(
            or_(
                ChildRequestRow.created_at < cursor_ts,
                and_(
                    ChildRequestRow.created_at == cursor_ts,
                    ChildRequestRow.request_id < cursor_id,
                ),
            )
        )
    rows = list(
        session.scalars(
            query.order_by(ChildRequestRow.created_at.desc(), ChildRequestRow.request_id.desc()).limit(
                limit + 1
            )
        )
    )
    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor = (
        encode_cursor(
            {"s": scope, "ts": page[-1].created_at.isoformat(), "id": str(page[-1].request_id)}
        )
        if has_more and page
        else None
    )
    return m.RequestList(
        items=[child_request_row_to_dto(row) for row in page],
        next_cursor=next_cursor,
    )


@router.post('/children/{child_id}/requests/{request_id}/decision', response_model=m.ChildRequest,
    tags=['control'], operation_id='post_children_child_id_requests_request_id_decision',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Ownership request/child; quyết định và command cùng '
                          'transaction',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def post_children_child_id_requests_request_id_decision(
    child_id: UUID,
    request_id: UUID,
    body: m.RequestDecision,
    principal: m.Principal = Depends(require_parent),
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
    factory: sessionmaker = Depends(get_session_factory),
    hub: CommandHub = Depends(get_command_hub),
):
    pushed_command: tuple[UUID, dict] | None = None

    def _decide(session: Session):
        nonlocal pushed_command
        child = owned_child(session, principal, child_id)
        req_row = session.scalar(
            select(ChildRequestRow).where(
                ChildRequestRow.child_id == child.child_id,
                ChildRequestRow.request_id == request_id,
            )
        )
        if req_row is None:
            raise HTTPException(status_code=404, detail="Không tìm thấy yêu cầu")
        if req_row.status != "pending":
            raise HTTPException(status_code=409, detail="Yêu cầu đã được xử lý trước đó")

        now = utc_now()
        command_id: UUID | None = None
        if body.decision == "approved" and req_row.kind == "more_time":
            cmd_row = CommandRow(
                device_id=req_row.device_id,
                kind="add_time",
                additional_sec=req_row.requested_sec,
                issued_at=now,
                expires_at=now + COMMAND_DEFAULT_TTL,
                purge_generation=child.purge_generation,
                status="pending",
            )
            session.add(cmd_row)
            session.flush()
            command_id = cmd_row.command_id
            pushed_command = (req_row.device_id, command_row_to_dto(cmd_row).model_dump(mode="json"))

        req_row.status = body.decision
        req_row.response_reason = body.reason.strip()
        req_row.decided_at = now
        req_row.command_id = command_id
        session.flush()
        return 200, child_request_row_to_dto(req_row).model_dump(mode="json")

    _, payload, replayed = run_idempotent(
        factory,
        scope_key=f"parent:{principal.parent_id}:child:{child_id}:request:{request_id}",
        operation="request_decision",
        idempotency_key=idempotency_key,
        request_payload=body.model_dump(mode="json"),
        action=_decide,
    )
    if not replayed and pushed_command is not None:
        hub.notify_from_sync(pushed_command[0], pushed_command[1])
    return m.ChildRequest.model_validate(payload)


@router.get('/children/{child_id}/audit', response_model=m.AuditPage,
    tags=['control'], operation_id='get_children_child_id_audit',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard/child-view/agent IPC',
                'auth': 'reader',
                'checks': 'Query scoped; cookie hoặc device map child-view; che '
                          'source_ip cho child-view',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def get_children_child_id_audit(
    child_id: UUID,
    principal: m.Principal = Depends(require_reader),
    cursor: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100),
    session: Session = Depends(get_db_session),
):
    child = owned_child(session, principal, child_id)
    scope = f"audit:{principal.actor_id}:{child_id}"
    cursor_data = decode_cursor(cursor, scope)
    query = select(AuditRow).where(AuditRow.child_id == child.child_id)
    if cursor_data is not None:
        cursor_ts = datetime.fromisoformat(cursor_data["ts"])
        cursor_id = UUID(cursor_data["id"])
        query = query.where(
            or_(
                AuditRow.ts < cursor_ts,
                and_(AuditRow.ts == cursor_ts, AuditRow.audit_id < cursor_id),
            )
        )
    rows = list(
        session.scalars(
            query.order_by(AuditRow.ts.desc(), AuditRow.audit_id.desc()).limit(limit + 1)
        )
    )
    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor = (
        encode_cursor({"s": scope, "ts": page[-1].ts.isoformat(), "id": str(page[-1].audit_id)})
        if has_more and page
        else None
    )
    mask_ip = principal.role == m.Role.CHILD_VIEW
    items = [
        m.AuditEntry(
            audit_id=row.audit_id,
            actor_id=row.actor_id,
            child_id=row.child_id,
            ts=row.ts,
            source_ip="[redacted]" if mask_ip else row.source_ip,
            policy_before=m.PolicyInput.model_validate(row.policy_before)
            if row.policy_before is not None
            else None,
            policy_after=m.PolicyInput.model_validate(row.policy_after)
            if row.policy_after is not None
            else None,
        )
        for row in page
    ]
    return m.AuditPage(items=items, next_cursor=next_cursor)


@router.delete('/children/{child_id}/data', response_model=m.DeletionJob,
    tags=['control'], operation_id='delete_children_child_id_data',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Purge generation tăng, server purge + pending agent + '
                          'tombstone',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def delete_children_child_id_data(
    child_id: UUID,
    principal: m.Principal = Depends(require_parent),
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
    factory: sessionmaker = Depends(get_session_factory),
    hub: CommandHub = Depends(get_command_hub),
):
    pushed_commands: list[tuple[UUID, dict]] = []

    def _purge(session: Session):
        child = owned_child(session, principal, child_id)
        now = utc_now()
        new_generation = session.scalar(
            update(ChildRow)
            .where(ChildRow.child_id == child.child_id)
            .values(purge_generation=ChildRow.purge_generation + 1)
            .returning(ChildRow.purge_generation)
        )

        # Remove stored activity, envelopes, and child requests for this child.
        child_envelopes = select(EventEnvelopeRow.envelope_id).where(
            EventEnvelopeRow.child_id == child.child_id
        )
        session.execute(
            delete(ActivityEventRow).where(ActivityEventRow.envelope_id.in_(child_envelopes))
        )
        session.execute(delete(EventEnvelopeRow).where(EventEnvelopeRow.child_id == child.child_id))
        session.execute(delete(ChildRequestRow).where(ChildRequestRow.child_id == child.child_id))

        devices = list(session.scalars(select(DeviceRow).where(DeviceRow.child_id == child.child_id)))
        job = DeletionJobRow(
            child_id=child.child_id,
            purge_generation=new_generation,
            created_at=now,
            status="pending_agent" if devices else "completed",
        )
        session.add(job)
        session.flush()

        pending_device_ids: list[UUID] = []
        for device in devices:
            cmd = CommandRow(
                device_id=device.device_id,
                kind="purge_data",
                additional_sec=None,
                issued_at=now,
                expires_at=now + timedelta(days=30),
                purge_generation=new_generation,
                status="pending",
            )
            session.add(cmd)
            session.flush()
            session.add(
                DeletionDeviceRow(
                    deletion_id=job.deletion_id,
                    device_id=device.device_id,
                    child_id=child.child_id,
                    command_id=cmd.command_id,
                )
            )
            pending_device_ids.append(device.device_id)
            if device.revoked_at is None:
                pushed_commands.append((device.device_id, command_row_to_dto(cmd).model_dump(mode="json")))

        session.flush()
        return 200, m.DeletionJob(
            deletion_id=job.deletion_id,
            child_id=child.child_id,
            purge_generation=new_generation,
            status=job.status,
            pending_device_ids=pending_device_ids,
        ).model_dump(mode="json")

    _, payload, replayed = run_idempotent(
        factory,
        scope_key=f"parent:{principal.parent_id}:child:{child_id}",
        operation="delete_child_data",
        idempotency_key=idempotency_key,
        request_payload={"child_id": str(child_id)},
        action=_purge,
    )
    if not replayed:
        for dev_id, cmd_payload in pushed_commands:
            hub.notify_from_sync(dev_id, cmd_payload)
    return m.DeletionJob.model_validate(payload)


@router.get('/children/{child_id}/deletions/{deletion_id}', response_model=m.DeletionJob,
    tags=['control'], operation_id='get_children_child_id_deletions_deletion_id',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Ownership; chỉ completed khi mọi device ACK purge',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def get_children_child_id_deletions_deletion_id(
    child_id: UUID,
    deletion_id: UUID,
    principal: m.Principal = Depends(require_parent),
    session: Session = Depends(get_db_session),
):
    child = owned_child(session, principal, child_id)
    job = session.scalar(
        select(DeletionJobRow).where(
            DeletionJobRow.deletion_id == deletion_id,
            DeletionJobRow.child_id == child.child_id,
        )
    )
    if job is None:
        raise HTTPException(status_code=404, detail="Không tìm thấy tác vụ xóa dữ liệu")
    pending_ids = list(
        session.scalars(
            select(DeletionDeviceRow.device_id)
            .where(
                DeletionDeviceRow.deletion_id == job.deletion_id,
                DeletionDeviceRow.acked_at.is_(None),
            )
            .order_by(DeletionDeviceRow.device_id.asc())
        )
    )
    return m.DeletionJob(
        deletion_id=job.deletion_id,
        child_id=job.child_id,
        purge_generation=job.purge_generation,
        status=job.status,
        pending_device_ids=pending_ids,
    )


@router.post('/devices/{device_id}/deletions/ack', response_model=m.Done,
    tags=['control'], operation_id='post_devices_device_id_deletions_ack',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'agent',
                'auth': 'device',
                'checks': 'ACK generation sau khi xóa cache, outbox, command ledger cũ',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
def post_devices_device_id_deletions_ack(
    device_id: UUID,
    body: m.DeletionAck,
    principal: m.Principal = Depends(require_device),
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
    factory: sessionmaker = Depends(get_session_factory),
):
    def _ack_deletion(session: Session):
        device = session.get(DeviceRow, device_id)
        if device is None or device.revoked_at is not None:
            raise HTTPException(status_code=410, detail="Thiết bị đã bị thu hồi")
        job = session.scalar(
            select(DeletionJobRow).where(
                DeletionJobRow.deletion_id == body.deletion_id,
                DeletionJobRow.child_id == device.child_id,
                DeletionJobRow.purge_generation == body.purge_generation,
            )
        )
        if job is None:
            raise HTTPException(status_code=404, detail="Không tìm thấy tác vụ xóa khớp generation")
        dd = session.scalar(
            select(DeletionDeviceRow).where(
                DeletionDeviceRow.deletion_id == job.deletion_id,
                DeletionDeviceRow.device_id == device.device_id,
            )
        )
        if dd is None:
            raise HTTPException(status_code=404, detail="Thiết bị không nằm trong tác vụ xóa")

        now = utc_now()
        if dd.acked_at is None:
            dd.acked_at = now
        if dd.command_id is not None:
            cmd = session.get(CommandRow, dd.command_id)
            if cmd is not None and cmd.status != "applied":
                cmd.status = "applied"
                cmd.ack_status = "applied"
                cmd.applied_at = now
        session.flush()

        remaining = session.scalar(
            select(DeletionDeviceRow.device_id)
            .where(
                DeletionDeviceRow.deletion_id == job.deletion_id,
                DeletionDeviceRow.acked_at.is_(None),
            )
            .limit(1)
        )
        if remaining is None and job.status != "completed":
            job.status = "completed"
            session.flush()
        return 200, m.Done(completed=True).model_dump(mode="json")

    _, payload, _ = run_idempotent(
        factory,
        scope_key=f"device:{device_id}:deletion:{body.deletion_id}",
        operation="deletion_ack",
        idempotency_key=idempotency_key,
        request_payload=body.model_dump(mode="json"),
        action=_ack_deletion,
    )
    return m.Done.model_validate(payload)


@router.get('/children/{child_id}/proxy-config', response_model=m.ProxyConfig,
    tags=['control'], operation_id='get_children_child_id_proxy_config',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Tùy chọn, tắt mặc định; signed-device transport chờ D10 '
                          'review',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def get_children_child_id_proxy_config(
    child_id: UUID,
    principal: m.Principal = Depends(require_parent)
):
    pending('N1', 'Tùy chọn, tắt mặc định; signed-device transport chờ D10 review')


@router.put('/children/{child_id}/proxy-config', response_model=m.ProxyConfig,
    tags=['control'], operation_id='put_children_child_id_proxy_config',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Tùy chọn; ownership + CSRF + audit; chưa phát hành tới agent',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def put_children_child_id_proxy_config(
    child_id: UUID,
    body: m.ProxyConfig,
    principal: m.Principal = Depends(require_parent),
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
    if_match: str = Header(alias="If-Match")
):
    pending('N1', 'Tùy chọn; ownership + CSRF + audit; chưa phát hành tới agent')

