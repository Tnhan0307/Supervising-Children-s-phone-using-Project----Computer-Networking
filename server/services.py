"""Shared domain service helpers for N1 control and UI contract endpoints."""

import base64
from datetime import datetime, timedelta
from hashlib import sha256
import json
import secrets
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import and_, delete, select, update
from sqlalchemy.orm import Session

from server.auth import AuthConfig, hash_secret
from server.database import (
    ActivityEventRow,
    ChildRequestRow,
    ChildRow,
    CommandRow,
    DeviceKeyRow,
    DevicePolicyRow,
    DeviceRow,
    EventEnvelopeRow,
    IdempotencyRow,
    PairingCodeRow,
    PolicyRevisionRow,
    WebSessionRow,
    utc_now,
)
from shared import models as m
from shared.signing import sign_policy

PAIRING_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
PAIRING_CODE_TTL = timedelta(seconds=600)
POLICY_VALIDITY = timedelta(days=7)
COMMAND_DEFAULT_TTL = timedelta(hours=1)
CONSENT_NOTICE_VERSION = "1.0"
DEFAULT_RETENTION_DAYS = 90


def generate_pairing_code(length: int = 8) -> str:
    return "".join(secrets.choice(PAIRING_CODE_ALPHABET) for _ in range(length))


def encode_cursor(data: dict) -> str:
    raw = json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def decode_cursor(cursor: str | None, expected_scope: str) -> dict | None:
    if not cursor:
        return None
    try:
        padding = "=" * (-len(cursor) % 4)
        payload = json.loads(base64.urlsafe_b64decode((cursor + padding).encode("ascii")).decode("utf-8"))
        if not isinstance(payload, dict) or payload.get("s") != expected_scope:
            raise ValueError("scope mismatch")
        return payload
    except (ValueError, TypeError, UnicodeError):
        raise HTTPException(status_code=422, detail="Cursor phân trang không hợp lệ") from None


def ensure_device_key(
    session: Session,
    device_id: UUID,
    *,
    now: datetime | None = None,
) -> DeviceKeyRow:
    """Return the active signing key row for a device, creating key_version 'v1' if absent."""
    now = now or utc_now()
    existing = session.scalar(
        select(DeviceKeyRow)
        .where(DeviceKeyRow.device_id == device_id, DeviceKeyRow.revoked_at.is_(None))
        .order_by(DeviceKeyRow.valid_from.desc())
        .limit(1)
    )
    if existing is not None:
        return existing
    key_row = DeviceKeyRow(
        device_id=device_id,
        key_version="v1",
        key_material=secrets.token_bytes(32).hex(),
        valid_from=now,
    )
    session.add(key_row)
    session.flush()
    return key_row


def sign_policy_for_device(
    session: Session,
    *,
    revision: PolicyRevisionRow,
    device_id: UUID,
    now: datetime | None = None,
) -> m.SignedPolicy:
    """Sign a PolicyRevisionRow for a specific device and persist DevicePolicyRow if missing."""
    now = now or utc_now()
    existing = session.scalar(
        select(DevicePolicyRow).where(
            DevicePolicyRow.device_id == device_id,
            DevicePolicyRow.child_version == revision.version,
        )
    )
    if existing is not None:
        return m.SignedPolicy(
            payload=m.Policy.model_validate(existing.signed_payload),
            signature=existing.signature,
        )

    key_row = ensure_device_key(session, device_id, now=now)
    key_bytes = bytes.fromhex(key_row.key_material)
    policy_input = m.PolicyInput.model_validate(revision.template)
    policy = m.Policy(
        **policy_input.model_dump(mode="python"),
        policy_id=revision.policy_id,
        child_id=revision.child_id,
        device_id=device_id,
        version=revision.version,
        effective_at=revision.effective_at,
        expires_at=revision.expires_at,
        key_version=key_row.key_version,
    )
    signed = sign_policy(policy, key_bytes)
    session.add(
        DevicePolicyRow(
            device_id=device_id,
            child_id=revision.child_id,
            policy_id=revision.policy_id,
            child_version=revision.version,
            key_version=key_row.key_version,
            signed_payload=signed.payload.model_dump(mode="json"),
            signature=signed.signature,
        )
    )
    session.flush()
    return signed


def sign_policy_without_device(
    *,
    revision: PolicyRevisionRow,
    config: AuthConfig,
) -> m.SignedPolicy:
    """Fallback signed preview when a parent saves policy before enrolling any device."""
    policy_input = m.PolicyInput.model_validate(revision.template)
    policy = m.Policy(
        **policy_input.model_dump(mode="python"),
        policy_id=revision.policy_id,
        child_id=revision.child_id,
        device_id=revision.child_id,
        version=revision.version,
        effective_at=revision.effective_at,
        expires_at=revision.expires_at,
        key_version="unpaired-v1",
    )
    return sign_policy(policy, config.digest_key)


def get_latest_policy_revision(session: Session, child_id: UUID) -> PolicyRevisionRow | None:
    return session.scalar(
        select(PolicyRevisionRow)
        .where(PolicyRevisionRow.child_id == child_id)
        .order_by(PolicyRevisionRow.version.desc())
        .limit(1)
    )


def command_row_to_dto(row: CommandRow) -> m.Command:
    return m.Command(
        command_id=row.command_id,
        device_id=row.device_id,
        kind=m.CommandKind(row.kind),
        additional_sec=row.additional_sec,
        issued_at=row.issued_at,
        expires_at=row.expires_at,
        purge_generation=row.purge_generation,
    )


def child_request_row_to_dto(row: ChildRequestRow) -> m.ChildRequest:
    return m.ChildRequest(
        request_id=row.request_id,
        child_id=row.child_id,
        device_id=row.device_id,
        kind=row.kind,
        reason=row.reason,
        requested_sec=row.requested_sec,
        domain=row.domain,
        status=row.status,
        response_reason=row.response_reason,
    )


def create_child_request_row(
    session: Session,
    *,
    child: ChildRow,
    device_id: UUID,
    body: m.ChildRequestInput,
) -> m.ChildRequest:
    """Create or idempotently return a ChildRequestRow scoped to (child_id, request_id)."""
    payload_canonical = json.dumps(
        {
            "kind": body.kind,
            "requested_sec": body.requested_sec,
            "domain": body.domain,
            "reason": body.reason,
            "device_id": str(device_id),
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = sha256(payload_canonical.encode("utf-8")).hexdigest()
    existing = session.scalar(
        select(ChildRequestRow).where(
            ChildRequestRow.child_id == child.child_id,
            ChildRequestRow.request_id == body.request_id,
        )
    )
    if existing is not None:
        if existing.payload_digest != digest:
            raise HTTPException(
                status_code=409,
                detail="request_id đã được dùng với nội dung khác.",
            )
        return child_request_row_to_dto(existing)

    row = ChildRequestRow(
        request_id=body.request_id,
        child_id=child.child_id,
        device_id=device_id,
        kind=body.kind,
        requested_sec=body.requested_sec,
        domain=body.domain,
        reason=body.reason,
        payload_digest=digest,
        status="pending",
        purge_generation=child.purge_generation,
    )
    session.add(row)
    session.flush()
    return child_request_row_to_dto(row)


def parse_if_match_version(header_value: str) -> int:
    cleaned = header_value.strip().strip('"')
    try:
        version = int(cleaned)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="If-Match phải là phiên bản số nguyên") from exc
    if version < 0:
        raise HTTPException(status_code=422, detail="If-Match không hợp lệ")
    return version


def create_pairing_code_row(
    session: Session,
    *,
    config: AuthConfig,
    purpose: str,
    child_id: UUID,
    created_by: UUID,
    now: datetime | None = None,
) -> m.EnrollmentCode:
    now = now or utc_now()
    expires_at = now + PAIRING_CODE_TTL
    for _ in range(8):
        raw_code = generate_pairing_code(8)
        digest = hash_secret(raw_code, config.digest_key, f"code:{purpose}")
        exists = session.scalar(
            select(PairingCodeRow.code_id).where(
                PairingCodeRow.purpose == purpose,
                PairingCodeRow.code_digest == digest,
            )
        )
        if exists is None:
            session.add(
                PairingCodeRow(
                    purpose=purpose,
                    code_digest=digest,
                    child_id=child_id,
                    created_by=created_by,
                    created_at=now,
                    expires_at=expires_at,
                )
            )
            session.flush()
            return m.EnrollmentCode(code=raw_code, expires_at=expires_at)
    raise HTTPException(status_code=503, detail="Không tạo được mã ghép duy nhất")


def purge_expired_data(session_factory, *, retention_days: int = DEFAULT_RETENTION_DAYS) -> dict[str, int]:
    """Delete activity envelopes older than retention_days and expired ephemeral auth/idempotency rows."""
    now = utc_now()
    cutoff = now - timedelta(days=retention_days)
    with session_factory.begin() as session:
        old_envelopes = select(EventEnvelopeRow.envelope_id).where(EventEnvelopeRow.received_at < cutoff)
        deleted_events = session.execute(
            delete(ActivityEventRow).where(ActivityEventRow.envelope_id.in_(old_envelopes))
        ).rowcount or 0
        deleted_envelopes = session.execute(
            delete(EventEnvelopeRow).where(EventEnvelopeRow.received_at < cutoff)
        ).rowcount or 0
        deleted_idem = session.execute(
            delete(IdempotencyRow).where(IdempotencyRow.expires_at <= now)
        ).rowcount or 0
        deleted_sessions = session.execute(
            delete(WebSessionRow).where(WebSessionRow.expires_at <= now)
        ).rowcount or 0
        deleted_codes = session.execute(
            delete(PairingCodeRow).where(
                and_(PairingCodeRow.expires_at <= now, PairingCodeRow.consumed_at.is_(None))
            )
        ).rowcount or 0
    return {
        "events": deleted_events,
        "envelopes": deleted_envelopes,
        "idempotency": deleted_idem,
        "sessions": deleted_sessions,
        "codes": deleted_codes,
    }


def list_pending_commands(session: Session, device_id: UUID, *, now: datetime | None = None) -> list[CommandRow]:
    now = now or utc_now()
    return list(
        session.scalars(
            select(CommandRow)
            .where(
                CommandRow.device_id == device_id,
                CommandRow.status.in_(["pending", "delivered"]),
                CommandRow.expires_at > now,
            )
            .order_by(CommandRow.issued_at.asc(), CommandRow.command_id.asc())
        )
    )


def mark_commands_delivered(session: Session, command_ids: list[UUID], *, now: datetime | None = None) -> None:
    if not command_ids:
        return
    now = now or utc_now()
    session.execute(
        update(CommandRow)
        .where(CommandRow.command_id.in_(command_ids), CommandRow.status == "pending")
        .values(status="delivered", delivered_at=now)
    )
