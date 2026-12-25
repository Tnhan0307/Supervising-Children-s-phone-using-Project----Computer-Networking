"""N1 persistence. Callers authenticate Principal and own the transaction boundary."""

import base64
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime, time, timedelta
from hashlib import sha256
import hmac
import json
import os
from pathlib import Path
from sqlite3 import SQLITE_BUSY, SQLITE_LOCKED
from time import monotonic, sleep
from uuid import UUID, uuid4
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException
from sqlalchemy import (
    CheckConstraint, DateTime, ForeignKey, ForeignKeyConstraint, Index, String,
    UniqueConstraint, Uuid, and_, create_engine, event, false, func, or_, select, update,
)
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker, validates
from sqlalchemy.pool import StaticPool
from sqlalchemy.types import TypeDecorator

from shared.models import ActivityEvent, EventItem, EventType, Principal, ReportRange, ReportSource, Role

BUSY_TIMEOUT_MS = 5000


class StorageError(ValueError):
    """Safe configuration/decryption message, containing no field values or keys."""


class StorageCipher:
    """AES-256-GCM keyring. Keys come from configuration, never from the database.

    OGK_STORAGE_KEYS is JSON {key_id: base64_key}. OGK_STORAGE_ACTIVE_KEY selects
    the write key. Keep previous keys to read data written before rotation.
    AAD binds each encrypted value to its table and column.
    """

    def __init__(self, keys: Mapping[str, bytes], active_key: str | None):
        if any(not key or ":" in key or len(value) != 32 for key, value in keys.items()):
            raise StorageError("Khóa lưu trữ cần ID hợp lệ và đúng 32 byte.")
        if active_key is not None and active_key not in keys:
            raise StorageError("Không tìm thấy khóa lưu trữ đang hoạt động.")
        self._keys = dict(keys)
        self.active_key = active_key

    @classmethod
    def from_environment(cls):
        try:
            raw = json.loads(os.environ.get("OGK_STORAGE_KEYS", "{}"))
            keys = {name: base64.b64decode(value, validate=True) for name, value in raw.items()}
            return cls(keys, os.environ.get("OGK_STORAGE_ACTIVE_KEY"))
        except (ValueError, TypeError, AttributeError):
            raise StorageError("Cấu hình khóa lưu trữ không hợp lệ.") from None

    def encrypt(self, value: str, context: str) -> str:
        if self.active_key is None:
            raise StorageError("Cần OGK_STORAGE_KEYS và OGK_STORAGE_ACTIVE_KEY để ghi dữ liệu riêng tư.")
        nonce = os.urandom(12)
        encrypted = AESGCM(self._keys[self.active_key]).encrypt(nonce, value.encode(), context.encode())
        return f"ogk1:{self.active_key}:" + base64.b64encode(nonce + encrypted).decode("ascii")

    def decrypt(self, value: str, context: str) -> str:
        try:
            version, key_id, payload = value.split(":", 2)
            if version != "ogk1":
                raise ValueError
            data = base64.b64decode(payload, validate=True)
            return AESGCM(self._keys[key_id]).decrypt(data[:12], data[12:], context.encode()).decode()
        except (KeyError, ValueError, InvalidTag, UnicodeError):
            raise StorageError("Không giải mã được dữ liệu lưu trữ. Kiểm tra keyring và dữ liệu.") from None


class EncryptedText(TypeDecorator):
    impl = String
    cache_ok = True

    def __init__(self, context: str):
        self.context = context
        super().__init__()

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        return dialect.ogk_storage_cipher.encrypt(value, self.context)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        return dialect.ogk_storage_cipher.decrypt(value, self.context)


class EncryptedJSON(EncryptedText):
    cache_ok = True

    def process_bind_param(self, value, dialect):
        serialized = None if value is None else json.dumps(value, ensure_ascii=False, sort_keys=True)
        return super().process_bind_param(serialized, dialect)

    def process_result_value(self, value, dialect):
        serialized = super().process_result_value(value, dialect)
        return None if serialized is None else json.loads(serialized)


class UTCDateTime(TypeDecorator):
    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("Timestamp DB phải có timezone.")
        return value.astimezone(UTC).replace(tzinfo=None)

    def process_result_value(self, value, dialect):
        return None if value is None else value.replace(tzinfo=UTC)


def utc_now():
    return datetime.now(UTC).replace(microsecond=0)


def digest_secret(value: str, *, key: bytes, purpose: str) -> str:
    """Digest có khóa cho mã ngắn/token/idempotency, key được tầng cấu hình cấp."""
    if len(key) < 32 or not purpose:
        raise StorageError("Digest cần khóa ngoài tối thiểu 32 byte và purpose.")
    return hmac.digest(key, purpose.encode() + b"\0" + value.encode(), "sha256").hex()


class Base(DeclarativeBase):
    pass


class ParentRow(Base):
    __tablename__ = "parents"
    parent_id: Mapped[UUID] = mapped_column(Uuid(), primary_key=True, default=uuid4)
    username: Mapped[str] = mapped_column(unique=True)
    password_hash: Mapped[str]
    failed_attempts: Mapped[int] = mapped_column(default=0, server_default="0")
    locked_until: Mapped[datetime | None] = mapped_column(UTCDateTime())
    created_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), default=utc_now)
    __table_args__ = (CheckConstraint("failed_attempts >= 0"),)


class ChildRow(Base):
    __tablename__ = "children"
    child_id: Mapped[UUID] = mapped_column(Uuid(), primary_key=True, default=uuid4)
    parent_id: Mapped[UUID] = mapped_column(ForeignKey("parents.parent_id"), index=True)
    display_name: Mapped[str] = mapped_column(EncryptedText("children.display_name"))
    purge_generation: Mapped[int] = mapped_column(default=0, server_default="0")
    policy_version: Mapped[int] = mapped_column(default=0, server_default="0")
    __table_args__ = (CheckConstraint("purge_generation >= 0 AND policy_version >= 0"),)


class DeviceRow(Base):
    __tablename__ = "devices"
    device_id: Mapped[UUID] = mapped_column(Uuid(), primary_key=True, default=uuid4)
    child_id: Mapped[UUID] = mapped_column(ForeignKey("children.child_id"), index=True)
    display_name: Mapped[str] = mapped_column(EncryptedText("devices.display_name"))
    fingerprint_digest: Mapped[str | None]
    enrolled_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    consent_parent_id: Mapped[UUID | None] = mapped_column(ForeignKey("parents.parent_id"))
    consent_notice_version: Mapped[str | None]
    consent_recorded_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    last_seen_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    reported_policy_version: Mapped[int] = mapped_column(default=0, server_default="0")
    reported_used_sec: Mapped[int] = mapped_column(default=0, server_default="0")
    agent_state: Mapped[str | None]
    tray_visible: Mapped[bool] = mapped_column(default=False, server_default="0")
    __table_args__ = (
        UniqueConstraint("device_id", "child_id"),
        CheckConstraint("reported_policy_version >= 0 AND reported_used_sec >= 0"),
        CheckConstraint("consent_recorded_at IS NULL OR (consent_parent_id IS NOT NULL AND consent_notice_version IS NOT NULL)"),
    )


class WebSessionRow(Base):
    __tablename__ = "web_sessions"
    session_id: Mapped[UUID] = mapped_column(Uuid(), primary_key=True, default=uuid4)
    session_digest: Mapped[str] = mapped_column(unique=True)
    csrf_digest: Mapped[str]
    parent_id: Mapped[UUID] = mapped_column(ForeignKey("parents.parent_id"), index=True)
    role: Mapped[str]
    scoped_child_id: Mapped[UUID | None] = mapped_column(ForeignKey("children.child_id"))
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), index=True)
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    __table_args__ = (
        CheckConstraint("role IN ('parent','child-view','admin')"),
        CheckConstraint("role != 'child-view' OR scoped_child_id IS NOT NULL"),
    )


class WebSessionScopeRow(Base):
    """Tầng auth dùng các grant này để dựng Principal.child_ids của admin."""
    __tablename__ = "web_session_scopes"
    session_id: Mapped[UUID] = mapped_column(ForeignKey("web_sessions.session_id", ondelete="CASCADE"), primary_key=True)
    child_id: Mapped[UUID] = mapped_column(ForeignKey("children.child_id"), primary_key=True)


class PairingCodeRow(Base):
    __tablename__ = "pairing_codes"
    code_id: Mapped[UUID] = mapped_column(Uuid(), primary_key=True, default=uuid4)
    purpose: Mapped[str]
    code_digest: Mapped[str]
    child_id: Mapped[UUID] = mapped_column(ForeignKey("children.child_id"), index=True)
    created_by: Mapped[UUID] = mapped_column(ForeignKey("parents.parent_id"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utc_now)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), index=True)
    consumed_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    __table_args__ = (
        UniqueConstraint("purpose", "code_digest"),
        CheckConstraint("purpose IN ('enroll','child-view')"), CheckConstraint("expires_at > created_at"),
    )


class DeviceTokenRow(Base):
    __tablename__ = "device_tokens"
    token_id: Mapped[UUID] = mapped_column(Uuid(), primary_key=True, default=uuid4)
    device_id: Mapped[UUID] = mapped_column(ForeignKey("devices.device_id"), index=True)
    token_digest: Mapped[str] = mapped_column(unique=True)
    token_kind: Mapped[str]
    family_id: Mapped[UUID] = mapped_column(Uuid(), index=True)
    previous_token_id: Mapped[UUID | None] = mapped_column(ForeignKey("device_tokens.token_id"), unique=True)
    issued_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utc_now)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), index=True)
    consumed_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    __table_args__ = (CheckConstraint("token_kind IN ('access','refresh')"), CheckConstraint("expires_at > issued_at"))


class PolicyRevisionRow(Base):
    __tablename__ = "policy_revisions"
    policy_id: Mapped[UUID] = mapped_column(Uuid(), primary_key=True, default=uuid4)
    child_id: Mapped[UUID] = mapped_column(ForeignKey("children.child_id"))
    version: Mapped[int]
    timezone: Mapped[str]
    template: Mapped[dict] = mapped_column(EncryptedJSON("policy_revisions.template"))
    created_by: Mapped[UUID] = mapped_column(ForeignKey("parents.parent_id"))
    effective_at: Mapped[datetime] = mapped_column(UTCDateTime())
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    __table_args__ = (
        UniqueConstraint("child_id", "version"), UniqueConstraint("policy_id", "child_id"),
        UniqueConstraint("policy_id", "child_id", "version"),
        CheckConstraint("version >= 1 AND expires_at > effective_at"),
    )

    @validates("timezone")
    def validate_timezone(self, _key, value):
        ZoneInfo(value)
        return value


class DeviceKeyRow(Base):
    __tablename__ = "device_keys"
    device_id: Mapped[UUID] = mapped_column(ForeignKey("devices.device_id"), primary_key=True)
    key_version: Mapped[str] = mapped_column(primary_key=True)
    key_material: Mapped[str] = mapped_column("key_ciphertext", EncryptedText("device_keys.key_material"))
    valid_from: Mapped[datetime] = mapped_column(UTCDateTime())
    valid_until: Mapped[datetime | None] = mapped_column(UTCDateTime())
    revoked_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    __table_args__ = (CheckConstraint("valid_until IS NULL OR valid_until > valid_from"),)


class DevicePolicyRow(Base):
    __tablename__ = "device_policies"
    row_id: Mapped[UUID] = mapped_column(Uuid(), primary_key=True, default=uuid4)
    device_id: Mapped[UUID]
    child_id: Mapped[UUID]
    policy_id: Mapped[UUID]
    child_version: Mapped[int]
    key_version: Mapped[str]
    signed_payload: Mapped[dict] = mapped_column(EncryptedJSON("device_policies.signed_payload"))
    signature: Mapped[str]
    __table_args__ = (
        ForeignKeyConstraint(["device_id", "child_id"], ["devices.device_id", "devices.child_id"]),
        ForeignKeyConstraint(["policy_id", "child_id", "child_version"], ["policy_revisions.policy_id", "policy_revisions.child_id", "policy_revisions.version"]),
        ForeignKeyConstraint(["device_id", "key_version"], ["device_keys.device_id", "device_keys.key_version"]),
        UniqueConstraint("device_id", "child_version"), CheckConstraint("child_version >= 1"),
    )


class CommandRow(Base):
    __tablename__ = "commands"
    command_id: Mapped[UUID] = mapped_column(Uuid(), primary_key=True, default=uuid4)
    device_id: Mapped[UUID] = mapped_column(ForeignKey("devices.device_id"))
    kind: Mapped[str]
    additional_sec: Mapped[int | None]
    issued_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utc_now)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    purge_generation: Mapped[int]
    status: Mapped[str] = mapped_column(default="pending", server_default="pending")
    delivered_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    ack_status: Mapped[str | None]
    applied_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    error_code: Mapped[str | None]
    __table_args__ = (
        UniqueConstraint("command_id", "device_id"), Index("ix_commands_pending", "device_id", "status", "issued_at"),
        CheckConstraint("kind IN ('lock','unlock','add_time','purge_data')"),
        CheckConstraint("status IN ('pending','delivered','applied','rejected','failed')"),
        CheckConstraint("ack_status IS NULL OR ack_status IN ('applied','already_applied','rejected','failed')"),
        CheckConstraint("status != 'applied' OR (applied_at IS NOT NULL AND ack_status IS NOT NULL AND ack_status IN ('applied','already_applied'))"),
        CheckConstraint("(kind = 'add_time' AND additional_sec IS NOT NULL AND additional_sec BETWEEN 1 AND 7200) OR (kind != 'add_time' AND additional_sec IS NULL)"),
        CheckConstraint("purge_generation >= 0 AND expires_at > issued_at"),
    )


class EventEnvelopeRow(Base):
    __tablename__ = "event_envelopes"
    envelope_id: Mapped[UUID] = mapped_column(Uuid(), primary_key=True, default=uuid4)
    device_id: Mapped[UUID]
    child_id: Mapped[UUID]
    event_id: Mapped[UUID] = mapped_column(Uuid())
    batch_id: Mapped[UUID] = mapped_column(Uuid())
    payload_digest: Mapped[str]
    purge_generation: Mapped[int]
    received_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utc_now, index=True)
    __table_args__ = (
        ForeignKeyConstraint(["device_id", "child_id"], ["devices.device_id", "devices.child_id"]),
        UniqueConstraint("device_id", "event_id"), UniqueConstraint("envelope_id", "device_id", "child_id"),
        CheckConstraint("purge_generation >= 0 AND length(payload_digest) = 64"),
    )


class ActivityEventRow(Base):
    __tablename__ = "activity_events"
    row_id: Mapped[UUID] = mapped_column(Uuid(), primary_key=True, default=uuid4)
    envelope_id: Mapped[UUID] = mapped_column(Uuid(), unique=True)
    ts: Mapped[datetime] = mapped_column(UTCDateTime())
    device_id: Mapped[UUID]
    child_id: Mapped[UUID]
    type: Mapped[str]
    subject: Mapped[str | None] = mapped_column(EncryptedText("activity_events.subject"))
    duration_sec: Mapped[int]
    policy_id: Mapped[UUID]
    __table_args__ = (
        ForeignKeyConstraint(["envelope_id", "device_id", "child_id"], ["event_envelopes.envelope_id", "event_envelopes.device_id", "event_envelopes.child_id"], ondelete="CASCADE"),
        ForeignKeyConstraint(["policy_id", "child_id"], ["policy_revisions.policy_id", "policy_revisions.child_id"]),
        Index("ix_activity_child_time", "child_id", "ts"),
        CheckConstraint("type IN ('app_start','app_stop','domain_query','blocked_app','blocked_domain','quota_warning','locked','unlock_request','override_granted')"),
        CheckConstraint("duration_sec >= 0 AND (type = 'app_stop' OR duration_sec = 0)"),
    )


class ChildRequestRow(Base):
    __tablename__ = "child_requests"
    row_id: Mapped[UUID] = mapped_column(Uuid(), primary_key=True, default=uuid4)
    request_id: Mapped[UUID] = mapped_column(Uuid())
    child_id: Mapped[UUID]
    device_id: Mapped[UUID]
    kind: Mapped[str]
    requested_sec: Mapped[int | None]
    domain: Mapped[str | None] = mapped_column(EncryptedText("child_requests.domain"))
    reason: Mapped[str | None] = mapped_column(EncryptedText("child_requests.reason"))
    response_reason: Mapped[str | None] = mapped_column(EncryptedText("child_requests.response_reason"))
    payload_digest: Mapped[str]
    status: Mapped[str] = mapped_column(default="pending", server_default="pending")
    purge_generation: Mapped[int]
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utc_now)
    decided_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    command_id: Mapped[UUID | None] = mapped_column(Uuid(), unique=True)
    __table_args__ = (
        ForeignKeyConstraint(["device_id", "child_id"], ["devices.device_id", "devices.child_id"]),
        ForeignKeyConstraint(["command_id", "device_id"], ["commands.command_id", "commands.device_id"]),
        UniqueConstraint("child_id", "request_id"), Index("ix_child_requests_list", "child_id", "created_at", "request_id"),
        CheckConstraint("status IN ('pending','approved','denied') AND purge_generation >= 0 AND length(payload_digest) = 64"),
        CheckConstraint("(kind = 'more_time' AND requested_sec IS NOT NULL AND requested_sec BETWEEN 1 AND 7200 AND domain IS NULL) OR (kind = 'wrong_block' AND domain IS NOT NULL AND requested_sec IS NULL)"),
        CheckConstraint("status = 'pending' OR (decided_at IS NOT NULL AND response_reason IS NOT NULL)"),
        CheckConstraint("status != 'approved' OR kind != 'more_time' OR command_id IS NOT NULL"),
    )


class AuditRow(Base):
    __tablename__ = "audits"
    audit_id: Mapped[UUID] = mapped_column(Uuid(), primary_key=True, default=uuid4)
    actor_id: Mapped[UUID] = mapped_column(ForeignKey("parents.parent_id"))
    child_id: Mapped[UUID] = mapped_column(ForeignKey("children.child_id"))
    ts: Mapped[datetime] = mapped_column(UTCDateTime(), default=utc_now)
    source_ip: Mapped[str] = mapped_column(EncryptedText("audits.source_ip"))
    policy_before: Mapped[dict | None] = mapped_column(EncryptedJSON("audits.policy_before"))
    policy_after: Mapped[dict | None] = mapped_column(EncryptedJSON("audits.policy_after"))
    __table_args__ = (Index("ix_audits_child_time", "child_id", "ts", "audit_id"),)


class IdempotencyRow(Base):
    """scope_key dùng được trước auth, ví dụ public:enroll:<digest ngữ cảnh>."""
    __tablename__ = "idempotency"
    row_id: Mapped[UUID] = mapped_column(Uuid(), primary_key=True, default=uuid4)
    scope_key: Mapped[str]
    operation: Mapped[str]
    idempotency_key: Mapped[UUID] = mapped_column(Uuid())
    request_digest: Mapped[str]
    response_body: Mapped[dict | None] = mapped_column(EncryptedJSON("idempotency.response_body"))
    response_status: Mapped[int | None]
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utc_now)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime(), index=True)
    __table_args__ = (
        UniqueConstraint("scope_key", "operation", "idempotency_key"),
        CheckConstraint("length(request_digest) = 64 AND expires_at > created_at"),
    )


class DeletionJobRow(Base):
    __tablename__ = "deletion_jobs"
    deletion_id: Mapped[UUID] = mapped_column(Uuid(), primary_key=True, default=uuid4)
    child_id: Mapped[UUID] = mapped_column(ForeignKey("children.child_id"))
    purge_generation: Mapped[int]
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utc_now)
    status: Mapped[str] = mapped_column(default="pending_agent", server_default="pending_agent")
    __table_args__ = (
        UniqueConstraint("child_id", "purge_generation"), UniqueConstraint("deletion_id", "child_id"),
        CheckConstraint("purge_generation >= 1 AND status IN ('pending_agent','completed')"),
    )


class DeletionDeviceRow(Base):
    __tablename__ = "deletion_devices"
    deletion_id: Mapped[UUID] = mapped_column(Uuid(), primary_key=True)
    device_id: Mapped[UUID] = mapped_column(Uuid(), primary_key=True)
    child_id: Mapped[UUID]
    acked_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    command_id: Mapped[UUID | None] = mapped_column(Uuid(), unique=True)
    __table_args__ = (
        ForeignKeyConstraint(["deletion_id", "child_id"], ["deletion_jobs.deletion_id", "deletion_jobs.child_id"]),
        ForeignKeyConstraint(["device_id", "child_id"], ["devices.device_id", "devices.child_id"]),
        ForeignKeyConstraint(["command_id", "device_id"], ["commands.command_id", "commands.device_id"]),
    )


def enable_foreign_keys(dbapi_connection, _connection_record):
    dbapi_connection.isolation_level = None
    dbapi_connection.execute("PRAGMA foreign_keys = ON").close()
    dbapi_connection.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}").close()


def create_database(database_url: str = "sqlite:///:memory:", *, cipher: StorageCipher | None = None):
    """Trả engine/session_factory, schema được nâng cấp qua run_migrations()."""
    url = make_url(database_url)
    if url.drivername not in {"sqlite", "sqlite+pysqlite"} or "uri" in url.query:
        raise ValueError("Cần URL SQLite đồng bộ dạng file hoặc :memory:.")
    memory = not url.database or url.database == ":memory:"
    if not memory:
        Path(url.database).parent.mkdir(parents=True, exist_ok=True)
    options = {"poolclass": StaticPool} if memory else {}
    cipher = cipher if cipher is not None else StorageCipher.from_environment()
    engine = create_engine(url, connect_args={"check_same_thread": False}, hide_parameters=True, **options)
    engine.dialect.ogk_storage_cipher = cipher
    event.listen(engine, "connect", enable_foreign_keys)

    @event.listens_for(engine, "connect")
    def configure_journal(dbapi_connection, _record):
        if memory:
            return
        deadline = monotonic() + BUSY_TIMEOUT_MS / 1000
        while True:
            try:
                cursor = dbapi_connection.execute("PRAGMA journal_mode = WAL")
                journal_mode = cursor.fetchone()[0]
                cursor.close()
                if journal_mode != "wal":
                    raise RuntimeError("Không bật được SQLite WAL.")
                return
            except Exception as error:
                code = getattr(error, "sqlite_errorcode", 0) & 0xFF
                if code not in (SQLITE_BUSY, SQLITE_LOCKED) or monotonic() >= deadline:
                    raise
                sleep(0.05)

    @event.listens_for(engine, "begin")
    def begin_transaction(connection):
        immediate = connection.get_execution_options().get("sqlite_transaction_mode") == "IMMEDIATE"
        connection.exec_driver_sql("BEGIN IMMEDIATE" if immediate else "BEGIN")

    return engine, sessionmaker(bind=engine, expire_on_commit=False)


@contextmanager
def transaction(session_factory) -> Iterator[Session]:
    with session_factory.begin() as session:
        yield session


def _child_scope(principal: Principal):
    if principal.role == Role.PARENT:
        return ChildRow.parent_id == principal.parent_id
    if principal.role == Role.CHILD_VIEW:
        return and_(ChildRow.parent_id == principal.parent_id, ChildRow.child_id.in_(principal.child_ids))
    if principal.role == Role.ADMIN:
        return ChildRow.child_id.in_(principal.child_ids)
    return false()


def owned_child(session: Session, principal: Principal, child_id: UUID) -> ChildRow:
    child = session.scalar(select(ChildRow).where(ChildRow.child_id == child_id, _child_scope(principal)))
    if child is None:
        raise HTTPException(404, "Không tìm thấy hồ sơ trong phạm vi truy cập.")
    return child


def owned_device(session: Session, principal: Principal, device_id: UUID) -> DeviceRow:
    device = session.scalar(
        select(DeviceRow).join(ChildRow, DeviceRow.child_id == ChildRow.child_id)
        .where(DeviceRow.device_id == device_id, _child_scope(principal))
    )
    if device is None:
        raise HTTPException(404, "Không tìm thấy thiết bị trong phạm vi truy cập.")
    return device


def next_policy_version(session: Session, child_id: UUID) -> int:
    version = session.scalar(
        update(ChildRow).where(ChildRow.child_id == child_id)
        .values(policy_version=ChildRow.policy_version + 1).returning(ChildRow.policy_version)
    )
    if version is None:
        raise HTTPException(404, "Không tìm thấy hồ sơ.")
    return version


def require_generation(session: Session, device_id: UUID, generation: int) -> DeviceRow:
    device = session.get(DeviceRow, device_id)
    if device is None or device.revoked_at is not None:
        raise HTTPException(410, "Thiết bị đã bị thu hồi.")
    current = session.scalar(select(ChildRow.purge_generation).where(ChildRow.child_id == device.child_id))
    if generation != current:
        raise HTTPException(409, "STALE_GENERATION")
    return device


def store_event(session: Session, device_id: UUID, batch_id: UUID, generation: int, item: EventItem) -> str:
    """Ghi một event trong transaction caller, trả accepted/duplicate hoặc HTTP 409.

    SQLite snapshot và trigger generation cùng bảo vệ lượt ghi cạnh tranh với purge.
    Caller retry cả transaction khi gặp SQLITE_BUSY để đọc generation mới.
    """
    device = require_generation(session, device_id, generation)
    payload = item.event
    if payload.device_id != device_id or payload.child_id != device.child_id:
        raise HTTPException(404, "Event ngoài phạm vi thiết bị.")
    serialized = json.dumps(payload.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    digest = sha256(serialized.encode()).hexdigest()
    existing = session.scalar(select(EventEnvelopeRow).where(
        EventEnvelopeRow.device_id == device_id, EventEnvelopeRow.event_id == item.event_id,
    ))
    if existing is not None:
        if existing.payload_digest != digest or existing.purge_generation != generation:
            raise HTTPException(409, "Event ID đã được dùng với payload khác.")
        return "duplicate"
    envelope = EventEnvelopeRow(
        device_id=device_id, child_id=device.child_id, event_id=item.event_id,
        batch_id=batch_id, payload_digest=digest, purge_generation=generation,
    )
    session.add(envelope)
    session.flush()
    session.add(ActivityEventRow(envelope_id=envelope.envelope_id, **payload.model_dump()))
    session.flush()
    return "accepted"


class ScopedSession:
    """Adapter read_activity N1, Session có vòng đời request do caller quản lý."""

    def __init__(self, session: Session):
        self.session = session

    def read_activity(self, principal: Principal, child_id: UUID, start_day: str, end_day: str) -> ReportSource:
        child = owned_child(self.session, principal, child_id)
        period = ReportRange(start_day=start_day, end_day=end_day)
        timezone = self.session.scalar(
            select(PolicyRevisionRow.timezone).where(PolicyRevisionRow.child_id == child_id)
            .order_by(PolicyRevisionRow.version.desc()).limit(1)
        )
        if timezone is None:
            raise HTTPException(409, "Hồ sơ chưa có timezone từ policy.")
        try:
            zone = ZoneInfo(timezone)
        except (ZoneInfoNotFoundError, ValueError):
            raise HTTPException(409, "Timezone policy không hợp lệ.") from None
        start = datetime.combine(period.start_day, time.min, zone).astimezone(UTC)
        end = datetime.combine(period.end_day + timedelta(days=1), time.min, zone).astimezone(UTC)
        overlap = and_(
            ActivityEventRow.type == EventType.APP_STOP.value,
            ActivityEventRow.ts > start,
            func.unixepoch(ActivityEventRow.ts) - ActivityEventRow.duration_sec < int(end.timestamp()),
        )
        rows = self.session.execute(
            select(ActivityEventRow, EventEnvelopeRow.event_id)
            .join(EventEnvelopeRow, ActivityEventRow.envelope_id == EventEnvelopeRow.envelope_id)
            .where(ActivityEventRow.child_id == child_id, EventEnvelopeRow.purge_generation == child.purge_generation,
                   or_(and_(ActivityEventRow.ts >= start, ActivityEventRow.ts < end), overlap))
            .order_by(ActivityEventRow.ts, EventEnvelopeRow.event_id)
        )
        events = [EventItem(event_id=event_id, event=ActivityEvent(
            ts=row.ts, device_id=row.device_id, child_id=row.child_id, type=row.type,
            subject=row.subject, duration_sec=row.duration_sec, policy_id=row.policy_id,
        )) for row, event_id in rows]
        return ReportSource(child_id=child_id, timezone=timezone, events=events)


