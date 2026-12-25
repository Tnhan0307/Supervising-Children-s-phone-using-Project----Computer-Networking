"""FastAPI auth and database dependencies for N1."""

from collections.abc import Iterator
import hmac
from typing import NoReturn
from uuid import UUID

from fastapi import Depends, Header, HTTPException, Request
from fastapi.security import APIKeyCookie, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from server.auth import (
    SESSION_COOKIE_NAME,
    UNSAFE_METHODS,
    AuthConfig,
    SlidingWindowRateLimiter,
    build_device_principal,
    build_principal_from_session,
    check_origin,
    hash_secret,
)
from server.database import (
    ChildRow,
    DeviceRow,
    DeviceTokenRow,
    ScopedSession as ServerScopedSession,
    WebSessionRow,
    utc_now,
)
from server.ws_hub import CommandHub
from shared.models import Principal, Role
from shared.protocols import ScopedSession

parent_cookie = APIKeyCookie(name=SESSION_COOKIE_NAME, auto_error=False)
device_bearer = HTTPBearer(auto_error=False)


def pending(owner: str, feature: str) -> NoReturn:
    raise NotImplementedError(f"{owner}: {feature}")


def get_session_factory(request: Request) -> sessionmaker:
    factory = getattr(request.app.state, "session_factory", None)
    if factory is None:
        raise HTTPException(
            status_code=503,
            detail="Database chưa sẵn sàng",
            headers={"Retry-After": "5"},
        )
    return factory


def get_auth_config(request: Request) -> AuthConfig:
    config = getattr(request.app.state, "auth_config", None)
    if config is None:
        raise HTTPException(
            status_code=503,
            detail="Cấu hình xác thực chưa sẵn sàng",
            headers={"Retry-After": "5"},
        )
    return config


def get_rate_limiter(request: Request) -> SlidingWindowRateLimiter:
    limiter = getattr(request.app.state, "rate_limiter", None)
    if limiter is None:
        raise HTTPException(
            status_code=503,
            detail="Rate limiter chưa sẵn sàng",
            headers={"Retry-After": "5"},
        )
    return limiter


def get_command_hub(request: Request) -> CommandHub:
    hub = getattr(request.app.state, "command_hub", None)
    if hub is None:
        raise HTTPException(
            status_code=503,
            detail="Command hub chưa sẵn sàng",
            headers={"Retry-After": "5"},
        )
    return hub


def get_db_session(
    factory: sessionmaker = Depends(get_session_factory),
) -> Iterator[Session]:
    with factory() as session:
        yield session


def _load_valid_web_session(
    request: Request,
    cookie: str | None,
    csrf_token: str | None,
    *,
    session: Session,
    config: AuthConfig,
    require_csrf: bool,
) -> tuple[WebSessionRow, Principal]:
    if not cookie:
        raise HTTPException(status_code=401, detail="Chưa đăng nhập")

    digest = hash_secret(cookie, config.digest_key, "web-session")
    ws = session.scalar(select(WebSessionRow).where(WebSessionRow.session_digest == digest))
    now = utc_now()
    if ws is None or ws.revoked_at is not None or ws.expires_at <= now:
        raise HTTPException(status_code=401, detail="Phiên không hợp lệ hoặc đã hết hạn")

    if require_csrf and request.method.upper() in UNSAFE_METHODS:
        check_origin(request, config.allowed_origins)
        if not csrf_token:
            raise HTTPException(status_code=403, detail="Thiếu X-CSRF-Token")
        supplied_digest = hash_secret(csrf_token, config.digest_key, "web-csrf")
        if not hmac.compare_digest(supplied_digest, ws.csrf_digest):
            raise HTTPException(status_code=403, detail="CSRF token không hợp lệ")

    principal = build_principal_from_session(session, ws)
    request.state.web_session_id = ws.session_id
    return ws, principal


def _authenticate_device(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None,
    *,
    session: Session,
    config: AuthConfig,
) -> Principal:
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise HTTPException(status_code=401, detail="Thiếu Bearer token thiết bị")

    token_digest = hash_secret(credentials.credentials, config.digest_key, "device-access")
    token_row = session.scalar(
        select(DeviceTokenRow).where(
            DeviceTokenRow.token_digest == token_digest,
            DeviceTokenRow.token_kind == "access",
        )
    )
    if token_row is None:
        raise HTTPException(status_code=401, detail="Token thiết bị không hợp lệ")

    device = session.get(DeviceRow, token_row.device_id)
    if device is None or device.revoked_at is not None or token_row.revoked_at is not None:
        raise HTTPException(status_code=410, detail="Thiết bị hoặc token đã bị thu hồi")

    now = utc_now()
    if token_row.expires_at <= now:
        raise HTTPException(status_code=401, detail="Token thiết bị đã hết hạn")

    raw_device_id = request.path_params.get("device_id")
    if raw_device_id is not None:
        try:
            path_device_id = UUID(str(raw_device_id))
        except ValueError:
            raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị") from None
        if path_device_id != device.device_id:
            raise HTTPException(status_code=404, detail="Thiết bị ngoài phạm vi token")

    child = session.get(ChildRow, device.child_id)
    if child is None:
        raise HTTPException(status_code=404, detail="Không tìm thấy hồ sơ thiết bị")

    request.state.device_id = device.device_id
    request.state.purge_generation = child.purge_generation
    return build_device_principal(device.device_id, child)


def require_parent(
    request: Request,
    cookie: str | None = Depends(parent_cookie),
    csrf_token: str | None = Header(default=None, alias="X-CSRF-Token"),
    session: Session = Depends(get_db_session),
    config: AuthConfig = Depends(get_auth_config),
) -> Principal:
    _, principal = _load_valid_web_session(
        request,
        cookie,
        csrf_token,
        session=session,
        config=config,
        require_csrf=True,
    )
    if principal.role != Role.PARENT:
        raise HTTPException(status_code=403, detail="Chỉ phụ huynh có quyền thực hiện")
    return principal


def require_viewer(
    request: Request,
    cookie: str | None = Depends(parent_cookie),
    csrf_token: str | None = Header(default=None, alias="X-CSRF-Token"),
    session: Session = Depends(get_db_session),
    config: AuthConfig = Depends(get_auth_config),
) -> Principal:
    _, principal = _load_valid_web_session(
        request,
        cookie,
        csrf_token,
        session=session,
        config=config,
        require_csrf=True,
    )
    return principal


def require_device(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(device_bearer),
    session: Session = Depends(get_db_session),
    config: AuthConfig = Depends(get_auth_config),
) -> Principal:
    return _authenticate_device(request, credentials, session=session, config=config)


def require_reader(
    request: Request,
    cookie: str | None = Depends(parent_cookie),
    credentials: HTTPAuthorizationCredentials | None = Depends(device_bearer),
    session: Session = Depends(get_db_session),
    config: AuthConfig = Depends(get_auth_config),
) -> Principal:
    if cookie:
        _, principal = _load_valid_web_session(
            request,
            cookie,
            None,
            session=session,
            config=config,
            require_csrf=False,
        )
        return principal

    if credentials is not None:
        if request.method.upper() not in {"GET", "HEAD"}:
            raise HTTPException(status_code=403, detail="Token thiết bị chỉ được phép đọc")
        return _authenticate_device(request, credentials, session=session, config=config)

    raise HTTPException(status_code=401, detail="Chưa xác thực")


def get_scoped_session(
    session: Session = Depends(get_db_session),
) -> ScopedSession:
    return ServerScopedSession(session)



def get_scoped_session(principal=Depends(require_reader)) -> ScopedSession:
    pending("N1", "SQLAlchemy session có scope; giao diện cho N3")
