"""Authentication, password hashing, session/token helpers, CSRF, and rate limiting for N1."""

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from hashlib import sha256
import hmac
import hashlib
import os
import secrets
import threading
import time
from uuid import UUID

from fastapi import HTTPException, Request, Response
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from server.database import (
    ChildRow,
    DeviceTokenRow,
    WebSessionRow,
    WebSessionScopeRow,
    digest_secret,
    utc_now,
)
from shared.models import Principal, Role

SESSION_COOKIE_NAME = "ogk_session"
SESSION_TTL = timedelta(hours=12)
ACCESS_TOKEN_TTL_SEC = 900
ACCESS_TOKEN_TTL = timedelta(seconds=ACCESS_TOKEN_TTL_SEC)
REFRESH_TOKEN_TTL = timedelta(days=30)
MAX_FAILED_LOGIN_ATTEMPTS = 5
LOCKOUT_DURATION = timedelta(minutes=15)

# Keep in sync with server/seed/__main__.py.
_SCRYPT_N = 2**17
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_SCRYPT_MAXMEM = 256 * 1024**2
_DUMMY_SCRYPT_HASH = (
    f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}$"
    + ("00" * 16)
    + "$"
    + ("00" * 32)
)

UNSAFE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def _parse_bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _load_digest_key() -> bytes:
    raw = os.getenv("OGK_DIGEST_KEY")
    if raw:
        raw = raw.strip()
        try:
            key = bytes.fromhex(raw)
        except ValueError:
            import base64

            try:
                key = base64.b64decode(raw, validate=True)
            except ValueError as exc:
                raise ValueError("OGK_DIGEST_KEY phải là hex hoặc base64 hợp lệ (>= 32 byte).") from exc
        if len(key) < 32:
            raise ValueError("OGK_DIGEST_KEY phải có ít nhất 32 byte.")
        return key
    # Ephemeral per-process key when env is unset (safe for local dev / contract tests; no hardcoded secret).
    return secrets.token_bytes(32)


def _load_allowed_origins() -> set[str] | None:
    raw = os.getenv("OGK_ALLOWED_ORIGINS")
    if not raw:
        return None
    origins = {item.strip().rstrip("/") for item in raw.split(",") if item.strip()}
    return origins or None


@dataclass(slots=True)
class AuthConfig:
    digest_key: bytes = field(default_factory=_load_digest_key)
    cookie_secure: bool = field(default_factory=lambda: _parse_bool_env("OGK_COOKIE_SECURE", True))
    allowed_origins: set[str] | None = field(default_factory=_load_allowed_origins)
    session_ttl: timedelta = SESSION_TTL
    access_token_ttl: timedelta = ACCESS_TOKEN_TTL
    refresh_token_ttl: timedelta = REFRESH_TOKEN_TTL


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter keyed by (bucket, client_ip)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._events: dict[tuple[str, str], deque[float]] = {}

    def check(self, bucket: str, client_key: str, *, limit: int, window_sec: int) -> None:
        now = time.monotonic()
        cutoff = now - window_sec
        key = (bucket, client_key)
        with self._lock:
            dq = self._events.get(key)
            if dq is None:
                dq = deque()
                self._events[key] = dq
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= limit:
                retry_after = max(1, int(window_sec - (now - dq[0])) + 1)
                raise HTTPException(
                    status_code=429,
                    detail="Quá nhiều yêu cầu",
                    headers={"Retry-After": str(retry_after)},
                )
            dq.append(now)

    def reset(self) -> None:
        with self._lock:
            self._events.clear()


def hash_password(password: str) -> str:
    """Hash password using scrypt format compatible with server/seed/__main__.py."""
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
        maxmem=_SCRYPT_MAXMEM,
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify password against scrypt$N$r$p$salt_hex$digest_hex in constant time."""
    try:
        scheme, n_str, r_str, p_str, salt_hex, expected_hex = stored_hash.split("$", 5)
        if scheme != "scrypt":
            return False
        n = int(n_str)
        r = int(r_str)
        p = int(p_str)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(expected_hex)
        if n <= 0 or r <= 0 or p <= 0 or not salt or not expected:
            return False
        computed = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            dklen=len(expected),
            maxmem=_SCRYPT_MAXMEM,
        )
        return hmac.compare_digest(computed, expected)
    except (ValueError, TypeError):
        return False


def dummy_verify_password(password: str) -> None:
    """Equalize timing when an account does not exist."""
    verify_password(password, _DUMMY_SCRYPT_HASH)


def hash_secret(value: str, key: bytes, purpose: str) -> str:
    return digest_secret(value, key=key, purpose=purpose)


def generate_opaque_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def derive_csrf_token(session_id: UUID, digest_key: bytes) -> str:
    """Derive a deterministic 64-hex CSRF token from session_id and server secret key."""
    return hmac.digest(digest_key, b"ogk-csrf\0" + session_id.bytes, "sha256").hex()


def get_client_ip(request: Request) -> str:
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def check_origin(request: Request, allowed_origins: set[str] | None) -> None:
    """Enforce same-origin check when Origin header is present on unsafe cookie-auth requests."""
    origin = request.headers.get("origin")
    if not origin:
        return
    normalized = origin.strip().rstrip("/")
    if allowed_origins is not None:
        if normalized not in allowed_origins:
            raise HTTPException(status_code=403, detail="Origin không được phép")
        return
    request_origin = f"{request.url.scheme}://{request.url.netloc}".rstrip("/")
    if normalized != request_origin:
        raise HTTPException(status_code=403, detail="Origin không khớp")


def set_session_cookie(response: Response, token: str, *, config: AuthConfig) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=int(config.session_ttl.total_seconds()),
        httponly=True,
        secure=config.cookie_secure,
        samesite="lax",
        path="/",
    )


def clear_session_cookie(response: Response, *, config: AuthConfig) -> None:
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        httponly=True,
        secure=config.cookie_secure,
        samesite="lax",
        path="/",
    )


def build_principal_from_session(session: Session, ws: WebSessionRow) -> Principal:
    role = Role(ws.role)
    if role == Role.CHILD_VIEW:
        if ws.scoped_child_id is None:
            raise HTTPException(status_code=403, detail="Phiên child-view thiếu phạm vi")
        child_ids = [ws.scoped_child_id]
    elif role == Role.ADMIN:
        child_ids = list(
            session.scalars(
                select(WebSessionScopeRow.child_id).where(WebSessionScopeRow.session_id == ws.session_id)
            )
        )
    else:
        child_ids = []
    return Principal(
        actor_id=ws.parent_id,
        parent_id=ws.parent_id,
        role=role,
        child_ids=child_ids,
    )


def create_web_session(
    session: Session,
    *,
    config: AuthConfig,
    parent_id: UUID,
    role: Role,
    scoped_child_id: UUID | None = None,
    now: datetime | None = None,
) -> tuple[WebSessionRow, str, str]:
    """Create a persisted WebSessionRow and return (row, raw_session_token, csrf_token)."""
    now = now or utc_now()
    raw_token = generate_opaque_token(32)
    ws = WebSessionRow(
        session_digest=hash_secret(raw_token, config.digest_key, "web-session"),
        csrf_digest="",
        parent_id=parent_id,
        role=role.value,
        scoped_child_id=scoped_child_id,
        expires_at=now + config.session_ttl,
    )
    session.add(ws)
    session.flush()
    csrf_token = derive_csrf_token(ws.session_id, config.digest_key)
    ws.csrf_digest = hash_secret(csrf_token, config.digest_key, "web-csrf")
    session.flush()
    return ws, raw_token, csrf_token


def issue_device_tokens(
    session: Session,
    *,
    config: AuthConfig,
    device_id: UUID,
    family_id: UUID | None = None,
    previous_refresh_id: UUID | None = None,
    now: datetime | None = None,
) -> tuple[str, str, int]:
    """Issue a paired access (900s) and refresh (30d) token. Return (access, refresh, expires_in_sec)."""
    from uuid import uuid4

    now = now or utc_now()
    fam = family_id or uuid4()
    raw_access = generate_opaque_token(32)
    raw_refresh = generate_opaque_token(32)

    access_row = DeviceTokenRow(
        device_id=device_id,
        token_digest=hash_secret(raw_access, config.digest_key, "device-access"),
        token_kind="access",
        family_id=fam,
        issued_at=now,
        expires_at=now + config.access_token_ttl,
    )
    refresh_row = DeviceTokenRow(
        device_id=device_id,
        token_digest=hash_secret(raw_refresh, config.digest_key, "device-refresh"),
        token_kind="refresh",
        family_id=fam,
        previous_token_id=previous_refresh_id,
        issued_at=now,
        expires_at=now + config.refresh_token_ttl,
    )
    session.add_all([access_row, refresh_row])
    session.flush()
    return raw_access, raw_refresh, int(config.access_token_ttl.total_seconds())


def revoke_token_family(session: Session, family_id: UUID, *, now: datetime | None = None) -> None:
    now = now or utc_now()
    session.execute(
        update(DeviceTokenRow)
        .where(DeviceTokenRow.family_id == family_id, DeviceTokenRow.revoked_at.is_(None))
        .values(revoked_at=now)
    )


def revoke_all_device_tokens(session: Session, device_id: UUID, *, now: datetime | None = None) -> None:
    now = now or utc_now()
    session.execute(
        update(DeviceTokenRow)
        .where(DeviceTokenRow.device_id == device_id, DeviceTokenRow.revoked_at.is_(None))
        .values(revoked_at=now)
    )


def build_device_principal(device_id: UUID, child: ChildRow) -> Principal:
    return Principal(
        actor_id=device_id,
        parent_id=child.parent_id,
        role=Role.CHILD_VIEW,
        child_ids=[child.child_id],
    )


def compute_request_digest(payload: object) -> str:
    import json

    serialized = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return sha256(serialized.encode("utf-8")).hexdigest()
