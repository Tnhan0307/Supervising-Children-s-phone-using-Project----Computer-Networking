from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import sqlite3
from uuid import UUID, uuid4
from zoneinfo import ZoneInfo

from agent.app_monitor import normalize_exe_basename
from agent.config import AgentConfig
from agent.crypto import LocalSecretBox, PolicyVerificationError, PolicyVerifier
from shared.models import (
    ActivityEvent,
    BatchReceipt,
    Command,
    CommandKind,
    DeletionAck,
    EventBatch,
    EventItem,
    Policy,
    SignedPolicy,
)


MAX_OUTBOX_EVENTS = 5000

class StaleGenerationError(ValueError):
    """Lỗi khi thao tác với dữ liệu thuộc purge_generation cũ hoặc lệch thế hệ."""

def _to_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        raise ValueError("Timestamp phải có timezone UTC")
    return dt.astimezone(timezone.utc).replace(microsecond=0)

def _now_utc_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")

def _parse_utc(raw: str | None) -> datetime | None:
    if raw is None:
        return None
    return _to_utc(datetime.fromisoformat(raw))

def _row_to_command(row: sqlite3.Row) -> dict:
    return {
        "device_id": UUID(row["device_id"]),
        "command_id": UUID(row["command_id"]),
        "kind": CommandKind(row["kind"]),
        "desired_state": row["desired_state"],
        "additional_sec": row["additional_sec"],
        "status": row["status"],
        "applied_at": _parse_utc(row["applied_at"]),
        "error_code": row["error_code"],
        "acked": bool(row["acked"]),
        "purge_generation": int(row["purge_generation"]),
    }

class LocalStateStore:
    """Kho SQLite WAL quản lý cache policy, outbox, command/allowance ledger và purge barrier."""

    def __init__(self, db_path: Path | str, busy_timeout_ms: int = 5000) -> None:
        if isinstance(busy_timeout_ms, bool) or not isinstance(busy_timeout_ms, int) or busy_timeout_ms <= 0:
            raise ValueError("busy_timeout_ms phải là số nguyên dương")
        self.db_path = Path(db_path)
        self.busy_timeout_ms = busy_timeout_ms

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self.db_path,
            timeout=self.busy_timeout_ms / 1000.0,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA synchronous = FULL")
        conn.execute(f"PRAGMA busy_timeout = {self.busy_timeout_ms}")
        return conn

    @contextmanager
    def _tx(self):
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def _read_generation(self, conn: sqlite3.Connection) -> int:
        row = conn.execute("SELECT purge_generation FROM meta_state WHERE id = 1").fetchone()
        if row is None:
            raise ValueError("Cơ sở dữ liệu chưa được khởi tạo schema")
        return int(row["purge_generation"])

    def init_schema(self) -> None:
        schema_sql = """
        CREATE TABLE IF NOT EXISTS meta_state (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            purge_generation INTEGER NOT NULL DEFAULT 0 CHECK (purge_generation >= 0),
            pending_deletion_id TEXT,
            pending_deletion_gen INTEGER,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS policy_cache (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            policy_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            child_id TEXT NOT NULL,
            version INTEGER NOT NULL CHECK (version >= 1),
            key_version TEXT NOT NULL,
            signed_policy_json TEXT NOT NULL,
            purge_generation INTEGER NOT NULL CHECK (purge_generation >= 0),
            saved_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS event_outbox (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT NOT NULL UNIQUE,
            purge_generation INTEGER NOT NULL CHECK (purge_generation >= 0),
            payload_json TEXT NOT NULL,
            payload_sha256 TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS rejected_events (
            event_id TEXT PRIMARY KEY,
            purge_generation INTEGER NOT NULL CHECK (purge_generation >= 0),
            error_code TEXT NOT NULL,
            rejected_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS command_ledger (
            device_id TEXT NOT NULL,
            command_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            desired_state TEXT,
            additional_sec INTEGER,
            status TEXT NOT NULL,
            applied_at TEXT,
            error_code TEXT,
            acked INTEGER NOT NULL DEFAULT 0 CHECK (acked IN (0, 1)),
            purge_generation INTEGER NOT NULL CHECK (purge_generation >= 0),
            recorded_at TEXT NOT NULL,
            PRIMARY KEY (device_id, command_id)
        );
        CREATE TABLE IF NOT EXISTS allowance_ledger (
            device_id TEXT NOT NULL,
            command_id TEXT NOT NULL,
            local_day TEXT,
            additional_sec INTEGER NOT NULL CHECK (additional_sec >= 1 AND additional_sec <= 7200),
            purge_generation INTEGER NOT NULL CHECK (purge_generation >= 0),
            granted_at TEXT NOT NULL,
            PRIMARY KEY (device_id, command_id)
        );
        CREATE TABLE IF NOT EXISTS runtime_checkpoint (
            id INTEGER PRIMARY KEY CHECK (id = 1),
            local_day TEXT,
            used_today_sec INTEGER NOT NULL DEFAULT 0 CHECK (used_today_sec >= 0),
            server_anchor_utc TEXT,
            anchor_monotonic_sec REAL,
            active_app_name TEXT,
            active_app_started_utc TEXT,
            purge_generation INTEGER NOT NULL DEFAULT 0 CHECK (purge_generation >= 0),
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS encrypted_secrets (
            name TEXT PRIMARY KEY,
            secret_blob BLOB NOT NULL,
            updated_at TEXT NOT NULL
        );
        """
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = self._connect()
        try:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = FULL")
            conn.executescript(schema_sql)
            now_iso = _now_utc_iso()
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT OR IGNORE INTO meta_state (id, purge_generation, updated_at) VALUES (1, 0, ?)",
                (now_iso,),
            )
            conn.execute(
                "INSERT OR IGNORE INTO runtime_checkpoint (id, used_today_sec, purge_generation, updated_at) "
                "VALUES (1, 0, 0, ?)",
                (now_iso,),
            )
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def get_purge_generation(self) -> int:
        with self._tx() as conn:
            return self._read_generation(conn)

    def get_pending_deletion_ack(self) -> DeletionAck | None:
        with self._tx() as conn:
            row = conn.execute(
                "SELECT pending_deletion_id, pending_deletion_gen FROM meta_state WHERE id = 1"
            ).fetchone()
            if row is None or not row["pending_deletion_id"] or not row["pending_deletion_gen"]:
                return None
            return DeletionAck(
                purge_generation=int(row["pending_deletion_gen"]),
                deletion_id=UUID(row["pending_deletion_id"]),
            )

    def clear_pending_deletion_ack(self, purge_generation: int) -> None:
        with self._tx() as conn:
            conn.execute(
                "UPDATE meta_state SET pending_deletion_id = NULL, pending_deletion_gen = NULL, updated_at = ? "
                "WHERE id = 1 AND pending_deletion_gen = ?",
                (_now_utc_iso(), purge_generation),
            )

    def execute_purge_generation(self, new_generation: int, deletion_id: UUID | None = None) -> int:
        if isinstance(new_generation, bool) or new_generation < 0:
            raise ValueError("new_generation phải là số nguyên >= 0")
        with self._tx() as conn:
            current_gen = self._read_generation(conn)
            if new_generation < current_gen:
                raise StaleGenerationError("Không được lùi purge_generation")
            now_iso = _now_utc_iso()
            if new_generation == current_gen:
                if deletion_id is not None and new_generation > 0:
                    conn.execute(
                        "UPDATE meta_state SET pending_deletion_id = COALESCE(pending_deletion_id, ?), "
                        "pending_deletion_gen = COALESCE(pending_deletion_gen, ?), updated_at = ? WHERE id = 1",
                        (str(deletion_id), new_generation, now_iso),
                    )
                return current_gen

            for table in ("policy_cache", "event_outbox", "rejected_events", "allowance_ledger"):
                conn.execute(f"DELETE FROM {table}")
            conn.execute("DELETE FROM command_ledger WHERE purge_generation < ?", (new_generation,))
            conn.execute(
                "UPDATE runtime_checkpoint SET local_day = NULL, used_today_sec = 0, "
                "active_app_name = NULL, active_app_started_utc = NULL, purge_generation = ?, updated_at = ? "
                "WHERE id = 1",
                (new_generation, now_iso),
            )
            conn.execute(
                "UPDATE meta_state SET purge_generation = ?, pending_deletion_id = ?, pending_deletion_gen = ?, "
                "updated_at = ? WHERE id = 1",
                (
                    new_generation,
                    str(deletion_id) if deletion_id is not None else None,
                    new_generation if deletion_id is not None else None,
                    now_iso,
                ),
            )
            return new_generation

    def save_policy(self, signed_policy: SignedPolicy, purge_generation: int | None = None) -> None:
        payload = signed_policy.payload
        raw_json = json.dumps(signed_policy.model_dump(mode="json"), separators=(",", ":"))
        with self._tx() as conn:
            current_gen = self._read_generation(conn)
            target_gen = current_gen if purge_generation is None else purge_generation
            if isinstance(target_gen, bool) or target_gen != current_gen:
                raise StaleGenerationError("purge_generation của policy không khớp trạng thái hiện tại")
            conn.execute(
                "INSERT OR REPLACE INTO policy_cache "
                "(id, policy_id, device_id, child_id, version, key_version, signed_policy_json, purge_generation, saved_at) "
                "VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    str(payload.policy_id),
                    str(payload.device_id),
                    str(payload.child_id),
                    payload.version,
                    payload.key_version,
                    raw_json,
                    target_gen,
                    _now_utc_iso(),
                ),
            )

    def load_active_policy(self) -> SignedPolicy | None:
        with self._tx() as conn:
            current_gen = self._read_generation(conn)
            row = conn.execute(
                "SELECT signed_policy_json, purge_generation FROM policy_cache WHERE id = 1"
            ).fetchone()
            if row is None or int(row["purge_generation"]) != current_gen:
                return None
            return SignedPolicy.model_validate_json(row["signed_policy_json"])

    def store_verified_policy(self, signed_policy: SignedPolicy, verifier: PolicyVerifier, expected_device_id: UUID,
                              expected_child_id: UUID, now_utc: datetime | None = None, purge_generation: int | None = None) -> Policy:
        payload = signed_policy.payload
        raw_json = json.dumps(signed_policy.model_dump(mode="json"), separators=(",", ":"))
        with self._tx() as conn:
            current_gen = self._read_generation(conn)
            target_gen = current_gen if purge_generation is None else purge_generation
            if isinstance(target_gen, bool) or target_gen != current_gen:
                raise StaleGenerationError("purge_generation của policy không khớp trạng thái hiện tại")
            current_policy: Policy | None = None
            row = conn.execute(
                "SELECT signed_policy_json, purge_generation FROM policy_cache WHERE id = 1"
            ).fetchone()
            if row is not None and int(row["purge_generation"]) == current_gen:
                try:
                    active = SignedPolicy.model_validate_json(row["signed_policy_json"])
                    current_policy = verifier.verify(
                        active, expected_device_id, expected_child_id, check_time=False,
                    )
                except (PolicyVerificationError, ValueError):
                    current_policy = None
            verified = verifier.verify(
                signed_policy,
                expected_device_id,
                expected_child_id,
                current_policy=current_policy,
                now_utc=now_utc,
            )
            conn.execute(
                "INSERT OR REPLACE INTO policy_cache "
                "(id, policy_id, device_id, child_id, version, key_version, signed_policy_json, purge_generation, saved_at) "
                "VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    str(payload.policy_id),
                    str(payload.device_id),
                    str(payload.child_id),
                    payload.version,
                    payload.key_version,
                    raw_json,
                    target_gen,
                    _now_utc_iso(),
                ),
            )
            return verified

    def enqueue_events(self, items: list[EventItem], purge_generation: int | None = None) -> int:
        if not items:
            return 0
        with self._tx() as conn:
            current_gen = self._read_generation(conn)
            target_gen = current_gen if purge_generation is None else purge_generation
            if isinstance(target_gen, bool) or target_gen != current_gen:
                raise StaleGenerationError("Chặn enqueue event thuộc generation khác hiện tại")

            now_iso = _now_utc_iso()
            inserted = 0
            for item in items:
                event_id = str(item.event_id)
                raw_json = json.dumps(item.event.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
                digest = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()
                existing = conn.execute(
                    "SELECT payload_sha256, purge_generation FROM event_outbox WHERE event_id = ?",
                    (event_id,),
                ).fetchone()
                if existing is not None:
                    if existing["payload_sha256"] != digest or int(existing["purge_generation"]) != target_gen:
                        raise ValueError(f"event_id bị tái sử dụng cho payload khác: {event_id}")
                    continue
                conn.execute(
                    "INSERT INTO event_outbox (event_id, purge_generation, payload_json, payload_sha256, attempts, created_at) "
                    "VALUES (?, ?, ?, ?, 0, ?)",
                    (event_id, target_gen, raw_json, digest, now_iso),
                )
                inserted += 1
            count_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM event_outbox WHERE purge_generation = ?",
                (current_gen,),
            ).fetchone()
            excess = int(count_row["cnt"]) - MAX_OUTBOX_EVENTS
            if excess > 0:
                conn.execute(
                    "DELETE FROM event_outbox WHERE seq IN ("
                    "SELECT seq FROM event_outbox WHERE purge_generation = ? ORDER BY seq ASC LIMIT ?)",
                    (current_gen, excess),
                )
            return inserted

    def dequeue_pending_batch(self, limit: int = 200, batch_id: UUID | None = None) -> EventBatch | None:
        """Lấy tối đa 200 EventItem đang chờ từ outbox mà chưa xóa trước khi có receipt."""
        if isinstance(limit, bool) or not 1 <= limit <= 200:
            raise ValueError("Kích thước batch outbox phải trong khoảng 1..200")
        with self._tx() as conn:
            current_gen = self._read_generation(conn)
            rows = conn.execute(
                "SELECT event_id, payload_json FROM event_outbox WHERE purge_generation = ? ORDER BY seq ASC LIMIT ?",
                (current_gen, limit),
            ).fetchall()
            if not rows:
                return None
            items = [
                EventItem(event_id=UUID(r["event_id"]), event=ActivityEvent.model_validate_json(r["payload_json"]))
                for r in rows
            ]
            return EventBatch(
                batch_id=batch_id or uuid4(),
                purge_generation=current_gen,
                items=items,
            )

    def apply_batch_receipt(self, batch: EventBatch, receipt: BatchReceipt) -> dict[str, int]:
        if receipt.batch_id != batch.batch_id:
            raise ValueError("batch_id trong BatchReceipt không khớp batch đã gửi")
        receipt_map = {str(r.event_id): r for r in receipt.items}
        counts = {"accepted": 0, "duplicate": 0, "rejected": 0, "retry": 0}
        now_iso = _now_utc_iso()

        with self._tx() as conn:
            current_gen = self._read_generation(conn)
            if batch.purge_generation != current_gen:
                return counts
            for item in batch.items:
                eid = str(item.event_id)
                rec = receipt_map.get(eid)
                if rec is None or rec.status == "retry":
                    conn.execute(
                        "UPDATE event_outbox SET attempts = attempts + 1 WHERE event_id = ? AND purge_generation = ?",
                        (eid, current_gen),
                    )
                    counts["retry"] += 1
                    continue
                if rec.status in ("accepted", "duplicate"):
                    conn.execute(
                        "DELETE FROM event_outbox WHERE event_id = ? AND purge_generation = ?",
                        (eid, current_gen),
                    )
                    counts[rec.status] += 1
                    continue
                code = (rec.error_code or "REJECTED").strip()[:80] or "REJECTED"
                conn.execute(
                    "DELETE FROM event_outbox WHERE event_id = ? AND purge_generation = ?",
                    (eid, current_gen),
                )
                conn.execute(
                    "INSERT OR REPLACE INTO rejected_events (event_id, purge_generation, error_code, rejected_at) "
                    "VALUES (?, ?, ?, ?)",
                    (eid, current_gen, code, now_iso),
                )
                counts["rejected"] += 1
            return counts

    def count_outbox(self) -> int:
        with self._tx() as conn:
            current_gen = self._read_generation(conn)
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM event_outbox WHERE purge_generation = ?",
                (current_gen,),
            ).fetchone()
            return int(row["cnt"])

    def list_rejected_errors(self) -> list[tuple[UUID, str]]:
        with self._tx() as conn:
            current_gen = self._read_generation(conn)
            rows = conn.execute(
                "SELECT event_id, error_code FROM rejected_events WHERE purge_generation = ? ORDER BY rejected_at ASC",
                (current_gen,),
            ).fetchall()
            return [(UUID(r["event_id"]), str(r["error_code"])) for r in rows]

    def record_command_intent(self, command: Command, desired_state: str | None = None,
                              local_day: str | None = None, granted_at: datetime | None = None) -> tuple[dict, bool]:
        """Ghi trước intent lệnh và allowance (nếu add_time) để chống thực thi/cộng giờ lặp."""
        did = str(command.device_id)
        cid = str(command.command_id)
        with self._tx() as conn:
            current_gen = self._read_generation(conn)
            if command.purge_generation < current_gen:
                raise StaleGenerationError("Lệnh thuộc purge_generation cũ hơn thiết bị")
            existing = conn.execute(
                "SELECT * FROM command_ledger WHERE device_id = ? AND command_id = ?",
                (did, cid),
            ).fetchone()
            now_iso = _now_utc_iso()
            granted_iso = _to_utc(granted_at).isoformat().replace("+00:00", "Z") if granted_at is not None else now_iso
            if existing is not None:
                if existing["status"] == "failed":
                    conn.execute(
                        "UPDATE command_ledger SET desired_state = ?, status = 'pending', applied_at = NULL, "
                        "error_code = NULL, acked = 0, purge_generation = ?, recorded_at = ? "
                        "WHERE device_id = ? AND command_id = ?",
                        (desired_state, command.purge_generation, now_iso, did, cid),
                    )
                    if command.kind == CommandKind.ADD_TIME and command.additional_sec is not None:
                        conn.execute(
                            "INSERT OR IGNORE INTO allowance_ledger "
                            "(device_id, command_id, local_day, additional_sec, purge_generation, granted_at) "
                            "VALUES (?, ?, ?, ?, ?, ?)",
                            (did, cid, local_day, command.additional_sec, command.purge_generation, granted_iso),
                        )
                    row = conn.execute(
                        "SELECT * FROM command_ledger WHERE device_id = ? AND command_id = ?",
                        (did, cid),
                    ).fetchone()
                    return _row_to_command(row), True
                return _row_to_command(existing), False
            conn.execute(
                "INSERT INTO command_ledger "
                "(device_id, command_id, kind, desired_state, additional_sec, status, applied_at, error_code, acked, purge_generation, recorded_at) "
                "VALUES (?, ?, ?, ?, ?, 'pending', NULL, NULL, 0, ?, ?)",
                (did, cid, command.kind.value, desired_state, command.additional_sec, command.purge_generation, now_iso),
            )
            if command.kind == CommandKind.ADD_TIME and command.additional_sec is not None:
                conn.execute(
                    "INSERT OR IGNORE INTO allowance_ledger "
                    "(device_id, command_id, local_day, additional_sec, purge_generation, granted_at) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (did, cid, local_day, command.additional_sec, command.purge_generation, granted_iso),
                )
            row = conn.execute(
                "SELECT * FROM command_ledger WHERE device_id = ? AND command_id = ?",
                (did, cid),
            ).fetchone()
            return _row_to_command(row), True

    def record_command_rejected(self, command: Command, error_code: str, desired_state: str | None = None,
                                acked: bool = False) -> dict:
        did = str(command.device_id)
        cid = str(command.command_id)
        clean_error = error_code[:80] if error_code else None
        with self._tx() as conn:
            current_gen = self._read_generation(conn)
            if command.purge_generation < current_gen:
                raise StaleGenerationError("Lệnh thuộc purge_generation cũ hơn thiết bị")
            existing = conn.execute(
                "SELECT * FROM command_ledger WHERE device_id = ? AND command_id = ?",
                (did, cid),
            ).fetchone()
            if existing is not None and existing["status"] in {"applied", "rejected"}:
                return _row_to_command(existing)
            now_iso = _now_utc_iso()
            conn.execute("DELETE FROM allowance_ledger WHERE device_id = ? AND command_id = ?", (did, cid))
            if existing is not None:
                conn.execute(
                    "UPDATE command_ledger SET desired_state = ?, status = 'rejected', applied_at = NULL, "
                    "error_code = ?, acked = ?, purge_generation = ?, recorded_at = ? "
                    "WHERE device_id = ? AND command_id = ?",
                    (desired_state, clean_error, 1 if acked else 0, command.purge_generation, now_iso, did, cid),
                )
            else:
                conn.execute(
                    "INSERT INTO command_ledger ("
                    "device_id, command_id, kind, desired_state, additional_sec, status, "
                    "applied_at, error_code, acked, purge_generation, recorded_at"
                    ") VALUES (?, ?, ?, ?, ?, 'rejected', NULL, ?, ?, ?, ?)",
                    (
                        did, cid, command.kind.value, desired_state, command.additional_sec,
                        clean_error, 1 if acked else 0, command.purge_generation, now_iso,
                    ),
                )
            row = conn.execute(
                "SELECT * FROM command_ledger WHERE device_id = ? AND command_id = ?",
                (did, cid),
            ).fetchone()
            return _row_to_command(row)

    def mark_command_result(self, device_id: UUID, command_id: UUID, status: str,
                            applied_at: datetime | None = None, error_code: str | None = None, acked: bool = False) -> dict:
        if status not in {"applied", "rejected", "failed"}:
            raise ValueError(f"Trạng thái kết quả lệnh không hợp lệ: {status}")
        did = str(device_id)
        cid = str(command_id)
        clean_error = error_code[:80] if error_code else None
        with self._tx() as conn:
            row = conn.execute(
                "SELECT * FROM command_ledger WHERE device_id = ? AND command_id = ?",
                (did, cid),
            ).fetchone()
            if row is None:
                raise ValueError("Không tìm thấy lệnh trong command_ledger")

            if row["status"] == "applied" and status == "applied":
                final_applied_iso = row["applied_at"]
            elif status == "applied":
                target_dt = _to_utc(applied_at) if applied_at else datetime.now(timezone.utc).replace(microsecond=0)
                final_applied_iso = target_dt.isoformat().replace("+00:00", "Z")
            else:
                final_applied_iso = None
                conn.execute("DELETE FROM allowance_ledger WHERE device_id = ? AND command_id = ?", (did, cid))

            conn.execute(
                "UPDATE command_ledger SET status = ?, applied_at = ?, error_code = ?, acked = ? "
                "WHERE device_id = ? AND command_id = ?",
                (status, final_applied_iso, clean_error, 1 if acked else 0, did, cid),
            )
            updated = conn.execute(
                "SELECT * FROM command_ledger WHERE device_id = ? AND command_id = ?",
                (did, cid),
            ).fetchone()
            return _row_to_command(updated)

    def get_command_record(self, device_id: UUID, command_id: UUID) -> dict | None:
        with self._tx() as conn:
            row = conn.execute(
                "SELECT * FROM command_ledger WHERE device_id = ? AND command_id = ?",
                (str(device_id), str(command_id)),
            ).fetchone()
            return _row_to_command(row) if row is not None else None

    def get_latest_lock_state(self, device_id: UUID) -> bool:
        with self._tx() as conn:
            current_gen = self._read_generation(conn)
            row = conn.execute(
                "SELECT kind FROM command_ledger WHERE device_id = ? AND purge_generation = ? "
                "AND status = 'applied' AND kind IN ('lock', 'unlock') ORDER BY applied_at DESC, rowid DESC LIMIT 1",
                (str(device_id), current_gen),
            ).fetchone()
            return bool(row is not None and row["kind"] == "lock")

    def list_unacked_commands(self, device_id: UUID | None = None) -> list[dict]:
        with self._tx() as conn:
            current_gen = self._read_generation(conn)
            if device_id is None:
                rows = conn.execute(
                    "SELECT * FROM command_ledger WHERE acked = 0 "
                    "AND (purge_generation = ? OR (kind = 'purge_data' AND purge_generation > ?)) ORDER BY rowid ASC",
                    (current_gen, current_gen),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM command_ledger WHERE acked = 0 "
                    "AND (purge_generation = ? OR (kind = 'purge_data' AND purge_generation > ?)) AND device_id = ? ORDER BY rowid ASC",
                    (current_gen, current_gen, str(device_id)),
                ).fetchall()
            return [_row_to_command(r) for r in rows]

    def sum_allowance_sec(self, device_id: UUID, local_day: str | None = None) -> int:
        did = str(device_id)
        with self._tx() as conn:
            current_gen = self._read_generation(conn)
            if local_day is None:
                row = conn.execute(
                    "SELECT COALESCE(SUM(additional_sec), 0) AS total FROM allowance_ledger "
                    "WHERE device_id = ? AND purge_generation = ?",
                    (did, current_gen),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT COALESCE(SUM(additional_sec), 0) AS total FROM allowance_ledger "
                    "WHERE device_id = ? AND purge_generation = ? AND local_day = ?",
                    (did, current_gen, local_day),
                ).fetchone()
            return int(row["total"])

    def bind_pending_allowance_days(self, device_id: UUID, timezone_name: str) -> int:
        tz = ZoneInfo(timezone_name)
        did = str(device_id)
        with self._tx() as conn:
            current_gen = self._read_generation(conn)
            rows = conn.execute(
                "SELECT command_id, granted_at FROM allowance_ledger "
                "WHERE device_id = ? AND purge_generation = ? AND local_day IS NULL",
                (did, current_gen),
            ).fetchall()
            for r in rows:
                day = _parse_utc(r["granted_at"]).astimezone(tz).date().isoformat()
                conn.execute(
                    "UPDATE allowance_ledger SET local_day = ? WHERE device_id = ? AND command_id = ?",
                    (day, did, r["command_id"]),
                )
            return len(rows)

    def save_runtime_checkpoint(self, checkpoint: dict) -> None:
        used_today_sec = checkpoint.get("used_today_sec", 0)
        if (
            isinstance(used_today_sec, bool)
            or not isinstance(used_today_sec, (int, float))
            or not math.isfinite(used_today_sec)
            or used_today_sec < 0
        ):
            raise ValueError("used_today_sec không hợp lệ")
        used_today_sec = int(used_today_sec)

        app_name = checkpoint.get("active_app_name")
        if app_name is not None:
            if not isinstance(app_name, str) or any(ch in app_name for ch in "/\\:\n\r\x00"):
                raise ValueError("active_app_name chỉ được chứa basename .exe")
            app_name = normalize_exe_basename(app_name)

        server_anchor = checkpoint.get("server_anchor_utc")
        app_started = checkpoint.get("active_app_started_utc")
        anchor_iso = _to_utc(server_anchor).isoformat().replace("+00:00", "Z") if server_anchor is not None else None
        app_iso = _to_utc(app_started).isoformat().replace("+00:00", "Z") if app_started is not None else None
        purge_gen = checkpoint.get("purge_generation", 0)

        with self._tx() as conn:
            current_gen = self._read_generation(conn)
            if isinstance(purge_gen, bool) or purge_gen != current_gen:
                raise StaleGenerationError("Checkpoint không khớp purge_generation hiện tại")
            conn.execute(
                "UPDATE runtime_checkpoint SET local_day = ?, used_today_sec = ?, server_anchor_utc = ?, "
                "anchor_monotonic_sec = ?, active_app_name = ?, active_app_started_utc = ?, "
                "purge_generation = ?, updated_at = ? WHERE id = 1",
                (
                    checkpoint.get("local_day"),
                    used_today_sec,
                    anchor_iso,
                    checkpoint.get("anchor_monotonic_sec"),
                    app_name,
                    app_iso,
                    purge_gen,
                    _now_utc_iso(),
                ),
            )

    def load_runtime_checkpoint(self) -> dict:
        with self._tx() as conn:
            row = conn.execute("SELECT * FROM runtime_checkpoint WHERE id = 1").fetchone()
            if row is None:
                return {
                    "local_day": None,
                    "used_today_sec": 0,
                    "server_anchor_utc": None,
                    "anchor_monotonic_sec": None,
                    "active_app_name": None,
                    "active_app_started_utc": None,
                    "purge_generation": 0,
                }
            return {
                "local_day": row["local_day"],
                "used_today_sec": int(row["used_today_sec"]),
                "server_anchor_utc": _parse_utc(row["server_anchor_utc"]),
                "anchor_monotonic_sec": row["anchor_monotonic_sec"],
                "active_app_name": row["active_app_name"],
                "active_app_started_utc": _parse_utc(row["active_app_started_utc"]),
                "purge_generation": int(row["purge_generation"]),
            }

    def save_encrypted_secret(self, name: str, secret: str, secret_box: LocalSecretBox) -> None:
        key_name = name.strip()
        if not key_name:
            raise ValueError("Tên secret không được rỗng")
        blob = secret_box.seal_text(secret)
        with self._tx() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO encrypted_secrets (name, secret_blob, updated_at) VALUES (?, ?, ?)",
                (key_name, blob, _now_utc_iso()),
            )

    def load_encrypted_secret(self, name: str, secret_box: LocalSecretBox) -> str | None:
        key_name = name.strip()
        if not key_name:
            raise ValueError("Tên secret không được rỗng")
        with self._tx() as conn:
            row = conn.execute(
                "SELECT secret_blob FROM encrypted_secrets WHERE name = ?",
                (key_name,),
            ).fetchone()
        if row is None:
            return None
        return secret_box.open_text(bytes(row["secret_blob"]))


def persist_batch(batch: EventBatch, store: LocalStateStore | None = None) -> None:
    active_store = store
    if active_store is None:
        cfg = AgentConfig.from_env()
        active_store = LocalStateStore(cfg.db_path)
        active_store.init_schema()
    active_store.enqueue_events(batch.items, purge_generation=batch.purge_generation)
