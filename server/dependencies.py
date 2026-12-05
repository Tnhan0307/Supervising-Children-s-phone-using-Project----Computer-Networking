from typing import NoReturn

from fastapi import Depends, Header
from fastapi.security import APIKeyCookie, HTTPBearer

from shared.models import Principal
from shared.protocols import ScopedSession

parent_cookie = APIKeyCookie(name="ogk_session", auto_error=False)
device_bearer = HTTPBearer(auto_error=False)


def pending(owner: str, feature: str) -> NoReturn:
    raise NotImplementedError(f"{owner}: {feature}")


def require_parent(cookie=Depends(parent_cookie),
                   csrf_token: str | None = Header(default=None, alias="X-CSRF-Token")) -> Principal:
    """TODO N1: session server-side, role parent, CSRF cho mọi thao tác ghi."""
    pending("N1", "parent session, ownership và CSRF")


def require_viewer(cookie=Depends(parent_cookie),
                   csrf_token: str | None = Header(default=None, alias="X-CSRF-Token")) -> Principal:
    """TODO N1: parent/child-view/admin, scope child trong truy vấn."""
    pending("N1", "viewer session và phạm vi child-view")


def require_device(credentials=Depends(device_bearer)) -> Principal:
    """TODO N1: token, device_id trên path, ownership, revoke và purge generation."""
    pending("N1", "xác thực device và ràng buộc device_id")


def require_reader(cookie=Depends(parent_cookie), credentials=Depends(device_bearer)) -> Principal:
    """TODO N1: cookie scoped hoặc device được map child-view, chỉ reports/audit GET."""
    pending("N1", "read-only report/audit scope cho web hoặc service qua IPC")


def get_scoped_session(principal=Depends(require_reader)) -> ScopedSession:
    pending("N1", "SQLAlchemy session có scope; giao diện cho N3")
