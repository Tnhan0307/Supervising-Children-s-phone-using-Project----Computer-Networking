"""Reusable IdempotencyRow helper for mutating API endpoints."""

from collections.abc import Callable
from datetime import timedelta
from typing import Any
from uuid import UUID

from fastapi import HTTPException
from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from server.auth import compute_request_digest
from server.database import IdempotencyRow, utc_now

DEFAULT_IDEMPOTENCY_TTL = timedelta(hours=24)


def run_idempotent(
    session_factory,
    *,
    scope_key: str,
    operation: str,
    idempotency_key: UUID,
    request_payload: object,
    action: Callable[[Session], tuple[int, dict[str, Any]]],
    ttl: timedelta = DEFAULT_IDEMPOTENCY_TTL,
) -> tuple[int, dict[str, Any], bool]:
    """Execute action once per (scope_key, operation, idempotency_key).

    Returns (status_code, response_body_dict, replayed).
    If the same key is reused with a different request_payload digest, raises HTTP 409.
    If action raises an exception (e.g. HTTPException), the transaction rolls back
    so no partial state or idempotency record is committed.
    """
    digest = compute_request_digest(request_payload)
    now = utc_now()

    try:
        with session_factory.begin() as session:
            existing = session.scalar(
                select(IdempotencyRow).where(
                    IdempotencyRow.scope_key == scope_key,
                    IdempotencyRow.operation == operation,
                    IdempotencyRow.idempotency_key == idempotency_key,
                )
            )
            if existing is not None:
                if existing.expires_at <= now:
                    session.execute(
                        delete(IdempotencyRow).where(IdempotencyRow.row_id == existing.row_id)
                    )
                    session.flush()
                else:
                    if existing.request_digest != digest:
                        raise HTTPException(
                            status_code=409,
                            detail="Idempotency-Key đã được dùng với nội dung khác.",
                        )
                    return int(existing.response_status or 200), dict(existing.response_body or {}), True

            status_code, body = action(session)
            session.add(
                IdempotencyRow(
                    scope_key=scope_key,
                    operation=operation,
                    idempotency_key=idempotency_key,
                    request_digest=digest,
                    response_body=body,
                    response_status=status_code,
                    created_at=now,
                    expires_at=now + ttl,
                )
            )
            session.flush()
            return status_code, body, False
    except IntegrityError:
        # Handle concurrent retry racing on the same unique key.
        with session_factory() as session:
            existing = session.scalar(
                select(IdempotencyRow).where(
                    IdempotencyRow.scope_key == scope_key,
                    IdempotencyRow.operation == operation,
                    IdempotencyRow.idempotency_key == idempotency_key,
                )
            )
            if existing is not None and existing.expires_at > utc_now():
                if existing.request_digest != digest:
                    raise HTTPException(
                        status_code=409,
                        detail="Idempotency-Key đã được dùng với nội dung khác.",
                    ) from None
                return int(existing.response_status or 200), dict(existing.response_body or {}), True
        raise
