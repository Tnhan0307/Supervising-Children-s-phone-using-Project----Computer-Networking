from datetime import datetime, timedelta, timezone
import json
import math
from pathlib import Path
import threading
import time
from uuid import UUID, uuid4
from zoneinfo import ZoneInfo

from agent.app_monitor import AppRuleEvaluator, ForegroundUsageTracker, _resolve_snapshot_name, normalize_exe_basename
from agent.config import ProcessInspector, SessionMonitor, WorkstationLocker
from agent.crypto import PolicyVerificationError, PolicyVerifier
from agent.offline import LocalStateStore, StaleGenerationError
from shared.models import (
    ActivityEvent,
    Command,
    CommandAck,
    CommandKind,
    EventItem,
    EventType,
    HeartbeatInput,
    Policy,
    Schedule,
    SignedPolicy,
    TrayStatus,
)
from shared.protocols import Clock, DeviceTransport

IDLE_THRESHOLD_SEC = 300
CLOCK_TAMPER_THRESHOLD_SEC = 120
GRACE_PERIOD_SEC = 60
WARNING_THRESHOLDS_SEC = (600, 300, 60)
UI_STARTUP_TIMEOUT_SEC = 10.0
UI_PRESENCE_TIMEOUT_SEC = 6.0

def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        raise ValueError("Timestamp phải có timezone")
    return dt.astimezone(timezone.utc)

class SystemMonotonicClock:
    def monotonic_sec(self) -> float:
        return time.monotonic()

class TimeAnchorTracker:
    """Neo thời gian UTC chuẩn vào server_time + đồng hồ monotonic để chống chỉnh giờ."""

    def __init__(self, clock: Clock, server_anchor_utc: datetime | None = None,
                 anchor_monotonic_sec: float | None = None, wall_clock_fn=None) -> None:
        self.clock = clock
        self._wall_clock_fn = wall_clock_fn or (lambda: datetime.now(timezone.utc))
        self.server_anchor_utc: datetime | None = None
        self.anchor_monotonic_sec: float | None = None
        self._last_estimated_utc: datetime | None = None
        self._lock = threading.RLock()
        if server_anchor_utc is not None:
            self.restore_checkpoint(server_anchor_utc, anchor_monotonic_sec)

    def restore_checkpoint(self, server_anchor_utc: datetime, anchor_monotonic_sec: float | None = None) -> None:
        with self._lock:
            anchor_utc = _ensure_utc(server_anchor_utc)
            now_mono = float(self.clock.monotonic_sec())
            if anchor_monotonic_sec is not None and now_mono >= anchor_monotonic_sec:
                self.server_anchor_utc = anchor_utc
                self.anchor_monotonic_sec = float(anchor_monotonic_sec)
            else:
                wall_now = _ensure_utc(self._wall_clock_fn())
                self.server_anchor_utc = max(anchor_utc, wall_now)
                self.anchor_monotonic_sec = now_mono
            self._last_estimated_utc = self.server_anchor_utc

    def sync_server_time(self, server_time_utc: datetime) -> None:
        with self._lock:
            srv = _ensure_utc(server_time_utc)
            self.server_anchor_utc = srv
            self.anchor_monotonic_sec = float(self.clock.monotonic_sec())
            self._last_estimated_utc = srv

    def estimated_utc(self) -> datetime:
        with self._lock:
            if self.server_anchor_utc is not None and self.anchor_monotonic_sec is not None:
                elapsed = max(0.0, float(self.clock.monotonic_sec()) - self.anchor_monotonic_sec)
                est = self.server_anchor_utc + timedelta(seconds=elapsed)
            else:
                est = _ensure_utc(self._wall_clock_fn())
            if self._last_estimated_utc is not None and est < self._last_estimated_utc:
                est = self._last_estimated_utc
            self._last_estimated_utc = est
            return est

    def detect_clock_tampering(self, threshold_sec: float = CLOCK_TAMPER_THRESHOLD_SEC) -> float | None:
        with self._lock:
            if self.server_anchor_utc is None:
                return None
            wall = _ensure_utc(self._wall_clock_fn())
            drift = abs((wall - self.estimated_utc()).total_seconds())
            return drift if drift > threshold_sec else None

    def current_local_day(self, timezone_name: str) -> str:
        return self.estimated_utc().astimezone(ZoneInfo(timezone_name)).date().isoformat()

    def checkpoint_fields(self) -> dict:
        with self._lock:
            if self.server_anchor_utc is None:
                return {"server_anchor_utc": None, "anchor_monotonic_sec": None}
            return {
                "server_anchor_utc": self.estimated_utc().replace(microsecond=0),
                "anchor_monotonic_sec": float(self.clock.monotonic_sec()),
            }

class ScheduleEvaluator:
    """Đánh giá lịch tuần 7x48 và ngày thường/cuối tuần theo múi giờ."""

    def is_weekend(self, dt: datetime, timezone_name: str | None = None) -> bool:
        local_dt = _ensure_utc(dt).astimezone(ZoneInfo(timezone_name)) if timezone_name else dt
        return local_dt.weekday() >= 5

    def is_allowed(self, schedule: Schedule, utc_dt: datetime) -> bool:
        local_dt = _ensure_utc(utc_dt).astimezone(ZoneInfo(schedule.timezone))
        slot = local_dt.hour * 2 + (local_dt.minute // 30)
        return bool(schedule.allowed[local_dt.weekday()][slot])


class QuotaTracker:
    """Theo dõi hạn mức ngày, idle/lock, cảnh báo 10/5/1 phút, ân hạn 60s và fail-open offline."""
    def __init__(self, used_today_sec: float = 0.0, local_day: str | None = None, last_monotonic_sec: float | None = None) -> None:
        if isinstance(used_today_sec, bool) or used_today_sec < 0:
            raise ValueError("used_today_sec phải >= 0")
        self.used_today_sec = float(used_today_sec)
        self.local_day = local_day
        self._last_monotonic_sec = last_monotonic_sec
        self._fired_warnings: set[int] = set()
        self._pending_warnings: list[int] = []
        self._grace_deadline_mono: float | None = None
        self._last_remaining_sec = 0
        self._expired_offline = False
        self._last_schedule_allowed = True
        self._schedule = ScheduleEvaluator()

    def advance(self, monotonic_sec: float, utc_now: datetime, policy: Policy,
                is_locked: bool = False, idle_sec: float = 0.0, extra_allowance_sec: int = 0) -> dict:
        if isinstance(idle_sec, bool) or idle_sec < 0:
            raise ValueError("idle_sec phải >= 0")
        if isinstance(extra_allowance_sec, bool) or extra_allowance_sec < 0:
            raise ValueError("extra_allowance_sec phải >= 0")
        now_utc = _ensure_utc(utc_now)
        if self._last_monotonic_sec is not None and monotonic_sec < self._last_monotonic_sec:
            raise ValueError("monotonic_sec không được đi lùi")

        if now_utc >= policy.expires_at:
            self._expired_offline = True
            self._grace_deadline_mono = None
            self._pending_warnings = []
            self._last_monotonic_sec = monotonic_sec
            return {
                "local_day": self.local_day,
                "used_today_sec": self.used_today_sec,
                "remaining_sec": self._last_remaining_sec,
                "schedule_allowed": True,
                "warnings": [],
                "in_grace": False,
                "grace_remaining_sec": 0.0,
                "grace_deadline": None,
                "should_lock": False,
                "lock_reason": None,
                "expired_offline": True,
            }

        self._expired_offline = False
        local_dt = now_utc.astimezone(ZoneInfo(policy.schedule.timezone))
        day_str = local_dt.date().isoformat()
        if self.local_day is None:
            self.local_day = day_str
        elif day_str > self.local_day:
            self.local_day = day_str
            self.used_today_sec = 0.0
            self._fired_warnings.clear()
            self._grace_deadline_mono = None

        restoring = self._last_monotonic_sec is None and self.used_today_sec > 0
        delta = 0.0 if self._last_monotonic_sec is None else monotonic_sec - self._last_monotonic_sec
        self._last_monotonic_sec = monotonic_sec
        schedule_allowed = self._schedule.is_allowed(policy.schedule, now_utc)
        if not is_locked and self._last_schedule_allowed and idle_sec < IDLE_THRESHOLD_SEC:
            self.used_today_sec += delta
        self._last_schedule_allowed = schedule_allowed

        base_quota = policy.quota.weekend_sec if self._schedule.is_weekend(local_dt) else policy.quota.weekday_sec
        total_budget = base_quota + extra_allowance_sec
        remaining = max(0, total_budget - int(self.used_today_sec))
        self._last_remaining_sec = remaining

        for mark in list(self._fired_warnings):
            if remaining > mark:
                self._fired_warnings.remove(mark)

        newly_due: list[int] = []
        for mark in WARNING_THRESHOLDS_SEC:
            if 0 < remaining <= mark <= total_budget and mark not in self._fired_warnings:
                self._fired_warnings.add(mark)
                if not restoring:
                    newly_due.append(mark)
        self._pending_warnings = newly_due

        if remaining > 0:
            self._grace_deadline_mono = None
        elif self._grace_deadline_mono is None:
            self._grace_deadline_mono = monotonic_sec + GRACE_PERIOD_SEC

        if self._grace_deadline_mono is not None:
            grace_left = max(0.0, self._grace_deadline_mono - monotonic_sec)
            quota_lock = monotonic_sec >= self._grace_deadline_mono
            in_grace = not quota_lock
        else:
            grace_left = 0.0
            quota_lock = False
            in_grace = False

        if not schedule_allowed:
            should_lock = True
            lock_reason = "schedule"
            in_grace = False
            grace_left = 0.0
        elif quota_lock:
            should_lock = True
            lock_reason = "quota"
        else:
            should_lock = False
            lock_reason = None

        return {
            "local_day": self.local_day,
            "used_today_sec": self.used_today_sec,
            "remaining_sec": remaining,
            "schedule_allowed": schedule_allowed,
            "warnings": list(newly_due),
            "in_grace": in_grace,
            "grace_remaining_sec": grace_left,
            "grace_deadline": self._grace_deadline_mono,
            "should_lock": should_lock,
            "lock_reason": lock_reason,
            "expired_offline": False,
        }

    def remaining_sec(self) -> int:
        return self._last_remaining_sec

    def compute_remaining(self, utc_now: datetime, policy: Policy, extra_allowance_sec: int = 0) -> int:
        local_dt = _ensure_utc(utc_now).astimezone(ZoneInfo(policy.schedule.timezone))
        day_str = local_dt.date().isoformat()
        used = 0.0 if (self.local_day is not None and day_str > self.local_day) else self.used_today_sec
        base_quota = policy.quota.weekend_sec if self._schedule.is_weekend(local_dt) else policy.quota.weekday_sec
        return max(0, base_quota + extra_allowance_sec - int(used))

    def due_warnings(self) -> list[int]:
        return list(self._pending_warnings)

    def grace_deadline(self) -> float | None:
        return self._grace_deadline_mono

    def is_expired_offline(self, utc_now: datetime | None = None, policy: Policy | None = None) -> bool:
        if utc_now is not None and policy is not None:
            return _ensure_utc(utc_now) >= policy.expires_at
        return self._expired_offline


class AppGroupBudgetTracker:
    """Theo dõi hạn mức ngày độc lập cho từng nhóm ứng dụng."""
    def __init__(self, group_budgets: dict | None = None) -> None:
        self.local_day: str | None = None
        self._last_monotonic_sec: float | None = None
        self._groups: dict[str, dict] = {}
        self._used_sec: dict[str, float] = {}
        if group_budgets:
            self.configure(group_budgets)

    def configure(self, group_budgets: dict | None) -> None:
        if group_budgets is None:
            self._groups.clear()
            self._used_sec.clear()
            self._last_monotonic_sec = None
            return
        if not isinstance(group_budgets, dict):
            raise ValueError("group_budgets phải là dict hoặc None")
        parsed: dict[str, dict] = {}
        for name, cfg in group_budgets.items():
            if not isinstance(name, str) or not name.strip():
                raise ValueError("Tên nhóm ứng dụng không hợp lệ")
            if not isinstance(cfg, dict):
                raise ValueError(f"Cấu hình nhóm '{name}' phải là dict")
            group_key = name.strip()
            limit = cfg.get("limit_sec")
            if limit is None:
                limit_val: int | None = None
            elif isinstance(limit, bool) or not isinstance(limit, (int, float)) or not math.isfinite(limit) or limit < 0:
                raise ValueError(f"limit_sec của nhóm '{group_key}' phải >= 0 hoặc None")
            else:
                limit_val = int(limit)
            raw_reason = cfg.get("reason")
            if raw_reason is None:
                reason = f"Đã hết hạn mức nhóm ứng dụng '{group_key}' hôm nay"
            elif isinstance(raw_reason, str):
                reason = raw_reason.strip() or f"Đã hết hạn mức nhóm ứng dụng '{group_key}' hôm nay"
            else:
                raise ValueError(f"reason của nhóm '{group_key}' phải là str hoặc None")
            if len(reason) > 240:
                raise ValueError(f"reason của nhóm '{group_key}' vượt quá 240 ký tự")
            raw_set_by = cfg.get("set_by")
            if raw_set_by is None or isinstance(raw_set_by, UUID):
                set_by: UUID | None = raw_set_by
            elif isinstance(raw_set_by, str):
                set_by = UUID(raw_set_by)
            else:
                raise ValueError(f"set_by của nhóm '{group_key}' phải là UUID hoặc None")
            apps: set[str] = set()
            for raw_app in cfg.get("apps") or ():
                apps.add(normalize_exe_basename(raw_app))
            hashes: set[str] = set()
            for raw_hash in cfg.get("sha256") or ():
                digest = str(raw_hash).strip().lower()
                if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
                    raise ValueError(f"sha256 không hợp lệ trong nhóm '{group_key}'")
                hashes.add(digest)
            parsed[group_key] = {
                "limit_sec": limit_val,
                "apps": apps,
                "sha256": hashes,
                "reason": reason,
                "set_by": set_by,
            }
        old_groups = self._groups
        old_used = self._used_sec
        self._groups = parsed
        self._used_sec = {name: old_used.get(name, 0.0) for name in parsed}
        if not parsed or not old_groups:
            self._last_monotonic_sec = None

    def has_groups(self) -> bool:
        return bool(self._groups)

    def uses_sha256(self) -> bool:
        return any(group["sha256"] for group in self._groups.values())

    def reset(self) -> None:
        self.local_day = None
        self._last_monotonic_sec = None
        self._groups.clear()
        self._used_sec.clear()

    def resolve_group(self, process_name: str | Path | None = None, executable_sha256: str | None = None) -> str | None:
        if not self._groups:
            return None
        if executable_sha256:
            digest = executable_sha256.strip().lower()
            for name, group in self._groups.items():
                if digest in group["sha256"]:
                    return name
        if process_name:
            try:
                norm_name = normalize_exe_basename(process_name)
            except ValueError:
                return None
            for name, group in self._groups.items():
                if norm_name in group["apps"]:
                    return name
        return None

    def advance_group(self, monotonic_sec: float, utc_now: datetime, tz_name: str,
                      group_name: str | None, is_locked: bool = False, idle_sec: float = 0.0) -> None:
        if isinstance(idle_sec, bool) or idle_sec < 0:
            raise ValueError("idle_sec phải >= 0")
        if self._last_monotonic_sec is not None and monotonic_sec < self._last_monotonic_sec:
            raise ValueError("monotonic_sec không được đi lùi")
        day_str = _ensure_utc(utc_now).astimezone(ZoneInfo(tz_name)).date().isoformat()
        if self.local_day is None:
            self.local_day = day_str
        elif day_str > self.local_day:
            self.local_day = day_str
            for name in self._groups:
                self._used_sec[name] = 0.0
        delta = 0.0 if self._last_monotonic_sec is None else monotonic_sec - self._last_monotonic_sec
        self._last_monotonic_sec = monotonic_sec
        if not is_locked and idle_sec < IDLE_THRESHOLD_SEC and group_name is not None and group_name in self._groups:
            self._used_sec[group_name] = self._used_sec.get(group_name, 0.0) + delta

    def remaining_group_sec(self, group_name: str) -> int | None:
        if group_name not in self._groups:
            raise KeyError(group_name)
        limit = self._groups[group_name]["limit_sec"]
        if limit is None:
            return None
        return max(0, limit - int(self._used_sec.get(group_name, 0.0)))

    def evaluate_group_limit(self, process_name: str | Path | None = None,
                             executable_sha256: str | None = None) -> dict | None:
        group_name = self.resolve_group(process_name=process_name, executable_sha256=executable_sha256)
        if group_name is None:
            return None
        group = self._groups[group_name]
        used = self._used_sec.get(group_name, 0.0)
        limit = group["limit_sec"]
        if limit is None:
            remaining: int | None = None
            exceeded = False
        else:
            remaining = max(0, limit - int(used))
            exceeded = used >= limit
        return {
            "group": group_name,
            "used_sec": used,
            "limit_sec": limit,
            "remaining_sec": remaining,
            "exceeded": exceeded,
            "reason": group["reason"],
            "set_by": group["set_by"],
        }


class AgentRuntime:
    """Bộ điều phối: policy, command ledger, vòng lặp tick, watchdog UI và fail-open."""
    def __init__(self, clock: Clock, transport: DeviceTransport, store: LocalStateStore | None = None,
                 verifier: PolicyVerifier | None = None, process_inspector: ProcessInspector | None = None,
                 session_monitor: SessionMonitor | None = None, workstation_locker: WorkstationLocker | None = None,
                 on_policy_updated=None, on_stop_enforcement=None,
                 device_id: UUID | None = None, child_id: UUID | None = None, wall_clock_fn=None,
                 app_group_budgets: dict | None = None) -> None:
        self.clock = clock
        self.transport = transport
        self.store = store
        self.verifier = verifier
        self.process_inspector = process_inspector
        self.session_monitor = session_monitor
        self.workstation_locker = workstation_locker
        self._on_policy_updated = on_policy_updated
        self._on_stop_enforcement = on_stop_enforcement
        self.device_id = device_id
        self.child_id = child_id

        self.policy: Policy | None = None
        self.agent_state = "starting"
        self.tray_visible = False
        self._started_mono = float(clock.monotonic_sec())
        self._last_ui_seen_mono: float | None = None
        self._enforcement_active = False
        self._manual_locked = False
        self._last_reason: str | None = None
        self._last_set_by: UUID | None = None
        self._last_clock_drift_sec: float | None = None
        self._last_clock_log_mono: float | None = None
        self._in_memory_purge_gen = 0
        self._in_memory_commands: dict[tuple[UUID, UUID], dict] = {}
        self._in_memory_allowance: dict[tuple[UUID, UUID], tuple[int, str | None, datetime]] = {}

        self.time_tracker = TimeAnchorTracker(clock, wall_clock_fn=wall_clock_fn)
        self.quota_tracker = QuotaTracker()
        self.group_budget_tracker = AppGroupBudgetTracker(app_group_budgets)
        self.app_evaluator = AppRuleEvaluator()
        self.usage_tracker = ForegroundUsageTracker()
        if self.store is not None and self.store.db_path.exists():
            self._restore_from_store()

    def _restore_from_store(self) -> None:
        if self.store is None:
            return
        try:
            active = self.store.load_active_policy()
        except ValueError:
            active = None
        if active is not None:
            if self.verifier is not None:
                try:
                    verified = self.verifier.verify(
                        active,
                        self.device_id or active.payload.device_id,
                        self.child_id or active.payload.child_id,
                        check_time=False,
                    )
                except (PolicyVerificationError, ValueError):
                    verified = None
            else:
                verified = active.payload
            if verified is not None:
                self.policy = verified
                if self.device_id is None:
                    self.device_id = verified.device_id
                if self.child_id is None:
                    self.child_id = verified.child_id
        cp = self.store.load_runtime_checkpoint()
        rebooted = cp["anchor_monotonic_sec"] is not None and float(self.clock.monotonic_sec()) < cp["anchor_monotonic_sec"]
        if cp["server_anchor_utc"] is not None:
            self.time_tracker.restore_checkpoint(cp["server_anchor_utc"], cp["anchor_monotonic_sec"])
        self.quota_tracker = QuotaTracker(used_today_sec=cp["used_today_sec"], local_day=cp["local_day"])

        if rebooted and cp["active_app_name"]:
            try:
                old_tracker = ForegroundUsageTracker(cp["active_app_name"], cp["active_app_started_utc"])
                if self.policy is not None and cp["server_anchor_utc"] is not None:
                    self._enqueue_events(old_tracker.flush_active_segment(cp["server_anchor_utc"], self.policy))
            except ValueError:
                pass
            self.usage_tracker = ForegroundUsageTracker()
            self._save_checkpoint()
        else:
            try:
                self.usage_tracker = ForegroundUsageTracker(cp["active_app_name"], cp["active_app_started_utc"])
            except ValueError:
                self.usage_tracker = ForegroundUsageTracker()

        if self.device_id is not None:
            self._manual_locked = self.store.get_latest_lock_state(self.device_id)

    def _current_purge_generation(self) -> int:
        return self.store.get_purge_generation() if self.store is not None else self._in_memory_purge_gen

    def _resolve_local_day(self, utc_now: datetime | None = None) -> str | None:
        if self.policy is not None:
            now_utc = _ensure_utc(utc_now or self.time_tracker.estimated_utc())
            day_str = now_utc.astimezone(ZoneInfo(self.policy.schedule.timezone)).date().isoformat()
            if self.quota_tracker.local_day is not None and day_str < self.quota_tracker.local_day:
                return self.quota_tracker.local_day
            return day_str
        return self.quota_tracker.local_day

    def _current_allowance_sec(self, utc_now: datetime | None = None) -> int:
        did = self.device_id or (self.policy.device_id if self.policy else None)
        if did is None:
            return 0
        target_day = self._resolve_local_day(utc_now)
        if self.store is not None:
            return self.store.sum_allowance_sec(did, target_day)
        return sum(
            sec for (d, _), (sec, day, _granted) in self._in_memory_allowance.items()
            if d == did and (target_day is None or day == target_day)
        )

    def _bind_pending_allowance_days(self, policy: Policy) -> None:
        tz = ZoneInfo(policy.schedule.timezone)
        did = self.device_id or policy.device_id
        if self.store is not None and did is not None:
            self.store.bind_pending_allowance_days(did, policy.schedule.timezone)
        for key, (sec, day, granted_utc) in list(self._in_memory_allowance.items()):
            if day is None:
                self._in_memory_allowance[key] = (sec, granted_utc.astimezone(tz).date().isoformat(), granted_utc)

    def _enqueue_events(self, events: list[ActivityEvent]) -> None:
        if self.store is None or not events:
            return
        items = [EventItem(event_id=uuid4(), event=ev) for ev in events]
        self.store.enqueue_events(items)

    def _make_system_event(self, ts: datetime, event_type: EventType) -> list[ActivityEvent]:
        if self.policy is None:
            return []
        return [
            ActivityEvent(
                ts=ts.astimezone(timezone.utc).replace(microsecond=0),
                device_id=self.policy.device_id,
                child_id=self.policy.child_id,
                type=event_type,
                subject=None,
                duration_sec=0,
                policy_id=self.policy.policy_id,
            )
        ]

    def record_dns_event(self, action: str, report_domain: str | None,
                         reason: str | None = None, policy: Policy | None = None) -> ActivityEvent | None:
        if action not in {"allow", "block", "safesearch"} or not report_domain:
            return None
        active_policy = policy or self.policy
        if active_policy is None:
            return None
        event_type = EventType.BLOCKED_DOMAIN if action == "block" else EventType.DOMAIN_QUERY
        try:
            ev = ActivityEvent(
                ts=self.time_tracker.estimated_utc().replace(microsecond=0),
                device_id=active_policy.device_id,
                child_id=active_policy.child_id,
                type=event_type,
                subject=report_domain,
                duration_sec=0,
                policy_id=active_policy.policy_id,
            )
        except ValueError:
            return None
        self._enqueue_events([ev])
        if action == "block" and reason and self.agent_state != "locked" and not self._manual_locked:
            self._last_reason = reason
            self._last_set_by = None
        return ev

    def _save_checkpoint(self) -> None:
        if self.store is None:
            return
        t_fields = self.time_tracker.checkpoint_fields()
        u_fields = self.usage_tracker.checkpoint_fields()
        self.store.save_runtime_checkpoint(
            {
                "local_day": self.quota_tracker.local_day,
                "used_today_sec": int(self.quota_tracker.used_today_sec),
                "server_anchor_utc": t_fields["server_anchor_utc"],
                "anchor_monotonic_sec": t_fields["anchor_monotonic_sec"],
                "active_app_name": u_fields["active_app_name"],
                "active_app_started_utc": u_fields["active_app_started_utc"],
                "purge_generation": self._current_purge_generation(),
            }
        )

    def _notify_policy(self, policy: Policy) -> None:
        if self._enforcement_active and self._on_policy_updated is not None:
            self._on_policy_updated(policy)

    def _lock_os_if_needed(self) -> None:
        if self.workstation_locker is None:
            return
        if self.session_monitor is not None and self.session_monitor.is_session_locked():
            return
        self.workstation_locker.lock_workstation()

    def _execute_desired_state(self, kind: CommandKind, command_id: UUID, purge_generation: int, now_utc: datetime) -> None:
        if kind == CommandKind.LOCK:
            if self._enforcement_active:
                self._lock_os_if_needed()
            self._manual_locked = True
            self._last_reason = "Phụ huynh khóa thiết bị từ xa"
            self._last_set_by = None
            if self._enforcement_active:
                self.agent_state = "locked"
                if self.policy is not None:
                    self._enqueue_events(self.usage_tracker.flush_active_segment(now_utc, self.policy))
                    self._enqueue_events(self._make_system_event(now_utc, EventType.LOCKED))
            return

        if kind == CommandKind.UNLOCK:
            self._manual_locked = False
            self._last_reason = None
            self._last_set_by = None
            if self._enforcement_active:
                self.agent_state = "ready"
            self._enqueue_events(self._make_system_event(now_utc, EventType.OVERRIDE_GRANTED))
            return

        if kind == CommandKind.ADD_TIME:
            if self._enforcement_active and not self._manual_locked:
                self.agent_state = "ready"
                self._last_reason = None
                self._last_set_by = None
            self._enqueue_events(self._make_system_event(now_utc, EventType.OVERRIDE_GRANTED))
            return

        if kind == CommandKind.PURGE:
            old_gen = self._current_purge_generation()
            if self.store is not None:
                self.store.execute_purge_generation(purge_generation, deletion_id=command_id)
            elif purge_generation > old_gen:
                self._in_memory_purge_gen = max(self._in_memory_purge_gen, purge_generation)
                self._in_memory_allowance.clear()
                self._in_memory_commands = {
                    k: v for k, v in self._in_memory_commands.items()
                    if v.get("purge_generation", 0) >= self._in_memory_purge_gen
                }
            if purge_generation > old_gen:
                self.policy = None
                self._manual_locked = False
                if self.agent_state == "locked":
                    self.agent_state = "ready"
                self._last_reason = None
                self._last_set_by = None
                self.quota_tracker = QuotaTracker()
                self.group_budget_tracker.reset()
                self.usage_tracker = ForegroundUsageTracker()

    def set_app_group_budgets(self, group_budgets: dict | None) -> None:
        self.group_budget_tracker.configure(group_budgets)

    def apply_policy(self, policy: Policy) -> None:
        self.policy = policy
        raw_groups = getattr(policy, "app_group_budgets", None)
        if raw_groups is not None:
            self.group_budget_tracker.configure(raw_groups)
        if self.device_id is None:
            self.device_id = policy.device_id
        if self.child_id is None:
            self.child_id = policy.child_id
        self._bind_pending_allowance_days(policy)
        now_utc = self.time_tracker.estimated_utc()
        if self.tray_visible and self.agent_state in ("ready", "locked") and not self.quota_tracker.is_expired_offline(now_utc, policy):
            was_active = self._enforcement_active
            self._enforcement_active = True
            if not was_active:
                self._last_reason = "Phụ huynh khóa thiết bị từ xa" if self._manual_locked else None
                self._last_set_by = None
        self._notify_policy(policy)

    def apply_signed_policy(self, signed_policy: SignedPolicy, now_utc: datetime | None = None,
                            purge_generation: int | None = None) -> Policy:
        if self.verifier is None:
            raise ValueError("Chưa cấu hình PolicyVerifier cho AgentRuntime")
        dev_id = self.device_id or signed_policy.payload.device_id
        cid = self.child_id or signed_policy.payload.child_id
        check_now = now_utc or self.time_tracker.estimated_utc()
        if self.store is not None:
            verified = self.store.store_verified_policy(
                signed_policy, self.verifier, dev_id, cid, now_utc=check_now, purge_generation=purge_generation,
            )
        else:
            if purge_generation is not None and purge_generation != self._in_memory_purge_gen:
                raise StaleGenerationError("Policy thuộc generation cũ đã bị hủy bởi purge")
            current = self.policy
            verified = self.verifier.verify(signed_policy, dev_id, cid, current_policy=current, now_utc=check_now)
        self.apply_policy(verified)
        return verified

    def record_ui_presence(self, visible: bool) -> None:
        if self.agent_state == "stopping":
            return
        self.tray_visible = bool(visible)
        if not self.tray_visible:
            self.stop_when_ui_unavailable()
            return
        self._last_ui_seen_mono = float(self.clock.monotonic_sec())
        if self.agent_state == "starting":
            now_utc = self.time_tracker.estimated_utc()
            expired = self.policy is not None and self.quota_tracker.is_expired_offline(now_utc, self.policy)
            self._enforcement_active = not expired
            self.agent_state = "locked" if (self._manual_locked and not expired) else "ready"
            if self.policy is not None and not expired:
                self._notify_policy(self.policy)
            if self._manual_locked and not expired:
                self._lock_os_if_needed()

    def stop_when_ui_unavailable(self) -> None:
        self.tray_visible = False
        self._enforcement_active = False
        self.agent_state = "stopping"
        self._last_reason = "Tray UI không khả dụng — đã tạm dừng cưỡng chế an toàn"
        self._last_set_by = None
        try:
            if self.policy is not None:
                now_utc = self.time_tracker.estimated_utc().replace(microsecond=0)
                self._enqueue_events(self.usage_tracker.flush_active_segment(now_utc, self.policy))
            self._save_checkpoint()
        finally:
            if self._on_stop_enforcement is not None:
                self._on_stop_enforcement()

    def apply_command_once(self, command: Command) -> CommandAck:
        now_utc = self.time_tracker.estimated_utc().replace(microsecond=0)
        key = (command.device_id, command.command_id)
        existing = self.store.get_command_record(*key) if self.store is not None else self._in_memory_commands.get(key)
        if existing is not None:
            if existing["status"] == "applied":
                return CommandAck(command_id=command.command_id, status="already_applied", applied_at=existing["applied_at"])
            if existing["status"] == "rejected":
                return CommandAck(command_id=command.command_id, status="rejected", error_code=existing["error_code"])

        if self.device_id is not None and command.device_id != self.device_id:
            return CommandAck(command_id=command.command_id, status="rejected", error_code="WRONG_DEVICE")
        current_gen = self._current_purge_generation()
        invalid_gen = (
            command.purge_generation < current_gen
            if command.kind == CommandKind.PURGE
            else command.purge_generation != current_gen
        )
        if invalid_gen:
            return CommandAck(command_id=command.command_id, status="rejected", error_code="STALE_GENERATION")

        local_day = self._resolve_local_day(now_utc)
        desired_state = {
            CommandKind.LOCK: "locked",
            CommandKind.UNLOCK: "unlocked",
            CommandKind.ADD_TIME: f"add_{command.additional_sec}",
            CommandKind.PURGE: "purged",
        }[command.kind]

        if now_utc >= command.expires_at:
            if self.store is not None:
                self.store.record_command_rejected(command, error_code="COMMAND_EXPIRED", desired_state=desired_state, acked=False)
            else:
                self._in_memory_commands[key] = {
                    "status": "rejected",
                    "applied_at": None,
                    "error_code": "COMMAND_EXPIRED",
                    "purge_generation": command.purge_generation,
                }
            return CommandAck(command_id=command.command_id, status="rejected", error_code="COMMAND_EXPIRED")

        if self.store is not None:
            rec, created = self.store.record_command_intent(
                command, desired_state=desired_state, local_day=local_day, granted_at=now_utc,
            )
            if not created and rec["status"] == "applied":
                return CommandAck(command_id=command.command_id, status="already_applied", applied_at=rec["applied_at"])
        else:
            self._in_memory_commands[key] = {
                "status": "pending",
                "applied_at": None,
                "error_code": None,
                "purge_generation": command.purge_generation,
            }
            if command.kind == CommandKind.ADD_TIME and command.additional_sec is not None:
                self._in_memory_allowance.setdefault(key, (command.additional_sec, local_day, now_utc))

        try:
            self._execute_desired_state(command.kind, command.command_id, command.purge_generation, now_utc)
        except Exception:
            if self.store is not None:
                self.store.mark_command_result(command.device_id, command.command_id, "failed", error_code="EXECUTION_FAILED")
            else:
                self._in_memory_commands[key] = {
                    "status": "failed",
                    "applied_at": None,
                    "error_code": "EXECUTION_FAILED",
                    "purge_generation": command.purge_generation,
                }
            return CommandAck(command_id=command.command_id, status="failed", error_code="EXECUTION_FAILED")

        if self.store is not None:
            done = self.store.mark_command_result(command.device_id, command.command_id, "applied", applied_at=now_utc)
            applied_at = done["applied_at"]
            if command.kind != CommandKind.PURGE:
                self._save_checkpoint()
        else:
            applied_at = now_utc
            self._in_memory_commands[key] = {
                "status": "applied",
                "applied_at": applied_at,
                "error_code": None,
                "purge_generation": command.purge_generation,
            }
        return CommandAck(command_id=command.command_id, status="applied", applied_at=applied_at)

    def reconcile_pending_commands(self) -> list[CommandAck]:
        """Phục hồi các lệnh đang pending hoặc đã áp nhưng chưa gửi ACK sau khi crash/reboot."""
        if self.store is None:
            return []
        now_utc = self.time_tracker.estimated_utc().replace(microsecond=0)
        acks: list[CommandAck] = []
        had_non_purge_pending = False
        records = self.store.list_unacked_commands(self.device_id)
        records.sort(
            key=lambda r: (0, -r["purge_generation"]) if (r["status"] == "pending" and r["kind"] == CommandKind.PURGE) else (1, 0)
        )
        for rec in records:
            if rec["purge_generation"] < self._current_purge_generation():
                continue
            if rec["status"] == "applied":
                acks.append(CommandAck(command_id=rec["command_id"], status="applied", applied_at=rec["applied_at"]))
                continue
            if rec["status"] in ("rejected", "failed"):
                acks.append(CommandAck(command_id=rec["command_id"], status=rec["status"], error_code=rec["error_code"]))
                continue
            if self.store.get_command_record(rec["device_id"], rec["command_id"]) is None:
                continue
            if rec["kind"] != CommandKind.PURGE:
                had_non_purge_pending = True
            try:
                self._execute_desired_state(rec["kind"], rec["command_id"], rec["purge_generation"], now_utc)
                done = self.store.mark_command_result(rec["device_id"], rec["command_id"], "applied", applied_at=now_utc)
                acks.append(CommandAck(command_id=done["command_id"], status="applied", applied_at=done["applied_at"]))
            except Exception:
                if self.store.get_command_record(rec["device_id"], rec["command_id"]) is not None:
                    self.store.mark_command_result(rec["device_id"], rec["command_id"], "failed", error_code="EXECUTION_FAILED")
                acks.append(CommandAck(command_id=rec["command_id"], status="failed", error_code="EXECUTION_FAILED"))
        if had_non_purge_pending:
            self._save_checkpoint()
        return acks

    def _record_clock_tamper_log(self, drift_sec: float, now_mono: float) -> None:
        if self.store is None:
            return
        if self._last_clock_log_mono is not None and (now_mono - self._last_clock_log_mono) < 300.0:
            return
        parent = self.store.db_path.parent
        log_path = parent / "audit_local.log"
        entry = {
            "ts": self.time_tracker.estimated_utc().replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "action": "clock_tamper",
            "detail": f"Phát hiện lệch đồng hồ hệ thống {drift_sec:.0f}s",
        }
        try:
            if not parent.exists():
                return
            self._last_clock_log_mono = now_mono
            with log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def _scan_and_enforce_apps(self, now_mono: float, now_utc: datetime, is_locked: bool,
                               idle_sec: float, events: list[ActivityEvent]) -> None:
        if self.process_inspector is None or is_locked or idle_sec >= IDLE_THRESHOLD_SEC:
            if self.group_budget_tracker.has_groups():
                self.group_budget_tracker.advance_group(
                    now_mono, now_utc, self.policy.schedule.timezone, None, is_locked=is_locked, idle_sec=idle_sec,
                )
            if is_locked or idle_sec >= IDLE_THRESHOLD_SEC:
                events.extend(self.usage_tracker.on_idle_or_lock(now_utc, self.policy))
            return

        fg = self.process_inspector.get_foreground_process()
        if self.group_budget_tracker.has_groups():
            fg_group = None
            if fg is not None:
                fg_hash = self.app_evaluator.resolve_sha256(fg) if self.group_budget_tracker.uses_sha256() else None
                fg_group = self.group_budget_tracker.resolve_group(
                    process_name=_resolve_snapshot_name(fg), executable_sha256=fg_hash,
                )
            self.group_budget_tracker.advance_group(
                now_mono, now_utc, self.policy.schedule.timezone, fg_group, is_locked=False, idle_sec=idle_sec,
            )

        try:
            running = self.process_inspector.list_running_processes()
        except NotImplementedError:
            running = [fg] if fg is not None else []
        seen_pids: set[int] = set()
        candidates = []
        for snap in ([fg] if fg is not None else []) + list(running):
            if snap.pid not in seen_pids:
                seen_pids.add(snap.pid)
                candidates.append(snap)

        fg_blocked = False
        for snap in candidates:
            blocked_rule = self.app_evaluator.evaluate(snap, self.policy.app_rules)
            if blocked_rule is not None:
                self._terminate_and_record_block(snap, now_utc, events, blocked_rule.reason, blocked_rule.set_by, blocked_rule.process_name)
                if fg is not None and snap.pid == fg.pid:
                    fg_blocked = True
                continue
            if not self.group_budget_tracker.has_groups():
                continue
            snap_hash = self.app_evaluator.resolve_sha256(snap) if self.group_budget_tracker.uses_sha256() else None
            group_res = self.group_budget_tracker.evaluate_group_limit(
                process_name=_resolve_snapshot_name(snap), executable_sha256=snap_hash,
            )
            if group_res is not None and group_res["exceeded"]:
                self._terminate_and_record_block(snap, now_utc, events, group_res["reason"], group_res["set_by"])
                if fg is not None and snap.pid == fg.pid:
                    fg_blocked = True

        if fg_blocked:
            events.extend(self.usage_tracker.flush_active_segment(now_utc, self.policy))
        else:
            events.extend(self.usage_tracker.on_sample(fg, now_utc, self.policy))

    def _terminate_and_record_block(self, snap, now_utc: datetime, events: list[ActivityEvent],
                                    reason: str | None, set_by: UUID | None, fallback_subject: str | None = None) -> None:
        try:
            self.process_inspector.terminate_process(snap.pid)
        except OSError:
            pass
        try:
            events.append(self.usage_tracker.build_blocked_app_event(
                snap, now_utc, self.policy, fallback_subject=fallback_subject,
            ))
        except ValueError:
            pass
        self._last_reason = reason
        self._last_set_by = set_by

    def tick(self) -> dict:
        """Thực hiện 1 nhịp giám sát: watchdog UI, quota, lịch, quét app và lưu checkpoint."""
        now_mono = float(self.clock.monotonic_sec())
        if self.agent_state == "stopping":
            return {"agent_state": self.agent_state, "enforced": False}
        if self.agent_state == "starting":
            if now_mono - self._started_mono >= UI_STARTUP_TIMEOUT_SEC:
                self.stop_when_ui_unavailable()
            return {"agent_state": self.agent_state, "enforced": False}
        if not self.tray_visible or self._last_ui_seen_mono is None or (now_mono - self._last_ui_seen_mono) > UI_PRESENCE_TIMEOUT_SEC:
            self.stop_when_ui_unavailable()
            return {"agent_state": self.agent_state, "enforced": False}

        self._last_clock_drift_sec = self.time_tracker.detect_clock_tampering()
        if self._last_clock_drift_sec is not None:
            self._record_clock_tamper_log(self._last_clock_drift_sec, now_mono)
        if self.policy is None:
            return {"agent_state": self.agent_state, "enforced": False}

        now_utc = self.time_tracker.estimated_utc().replace(microsecond=0)
        is_locked = self.session_monitor.is_session_locked() if self.session_monitor is not None else False
        idle_sec = self.session_monitor.get_idle_seconds() if self.session_monitor is not None else 0.0
        extra_sec = self._current_allowance_sec(now_utc)
        q_state = self.quota_tracker.advance(
            now_mono, now_utc, self.policy, is_locked=(is_locked or self._manual_locked),
            idle_sec=idle_sec, extra_allowance_sec=extra_sec,
        )

        if q_state["expired_offline"]:
            if self.group_budget_tracker.has_groups():
                self.group_budget_tracker.advance_group(
                    now_mono, now_utc, self.policy.schedule.timezone, None, is_locked=True, idle_sec=idle_sec,
                )
            was_active = self._enforcement_active
            self._enforcement_active = False
            self.agent_state = "ready"
            self._last_reason = "Chính sách offline đã hết hạn 7 ngày — mở truy cập an toàn"
            self._last_set_by = None
            try:
                self._enqueue_events(self.usage_tracker.flush_active_segment(now_utc, self.policy))
                self._save_checkpoint()
            finally:
                if was_active and self._on_stop_enforcement is not None:
                    self._on_stop_enforcement()
            return {"agent_state": self.agent_state, "enforced": False, "expired_offline": True}

        events: list[ActivityEvent] = []
        for _ in q_state["warnings"]:
            events.extend(self._make_system_event(now_utc, EventType.QUOTA_WARNING))

        was_locked = self.agent_state == "locked"
        effective_lock = self._manual_locked or q_state["should_lock"]
        if effective_lock:
            if self.group_budget_tracker.has_groups():
                self.group_budget_tracker.advance_group(
                    now_mono, now_utc, self.policy.schedule.timezone, None, is_locked=True, idle_sec=idle_sec,
                )
            events.extend(self.usage_tracker.flush_active_segment(now_utc, self.policy))
            self.agent_state = "locked"
            if not self._manual_locked:
                self._last_reason = (
                    "Ngoài khung giờ được phép theo lịch"
                    if q_state["lock_reason"] == "schedule"
                    else "Đã hết hạn mức thời gian sử dụng hôm nay"
                )
                self._last_set_by = None
            if not was_locked:
                events.extend(self._make_system_event(now_utc, EventType.LOCKED))
            self._enqueue_events(events)
            self._save_checkpoint()
            self._lock_os_if_needed()
            return {"agent_state": self.agent_state, "enforced": self._enforcement_active, "quota": q_state, "events_count": len(events)}

        self.agent_state = "ready"
        if was_locked:
            self._last_reason = None
            self._last_set_by = None
        if q_state["in_grace"]:
            self._last_reason = "Hết giờ sử dụng — còn 60 giây ân hạn để lưu bài"
            self._last_set_by = None
        self._scan_and_enforce_apps(now_mono, now_utc, is_locked, idle_sec, events)
        self._enqueue_events(events)
        self._save_checkpoint()
        return {"agent_state": self.agent_state, "enforced": self._enforcement_active, "quota": q_state, "events_count": len(events)}

    def get_tray_status(self) -> TrayStatus:
        policy = self.policy
        if policy is not None:
            now_utc = self.time_tracker.estimated_utc()
            remaining = self.quota_tracker.compute_remaining(
                now_utc,
                policy,
                extra_allowance_sec=self._current_allowance_sec(now_utc),
            )
        else:
            remaining = self.quota_tracker.remaining_sec()
        return TrayStatus(
            remaining_sec=remaining,
            agent_state=self.agent_state,
            policy_id=policy.policy_id if policy is not None else None,
            reason=self._last_reason,
            set_by=self._last_set_by,
        )

    def build_heartbeat_input(self) -> HeartbeatInput:
        return HeartbeatInput(
            policy_version=self.policy.version if self.policy is not None else 0,
            used_today_sec=int(self.quota_tracker.used_today_sec),
            purge_generation=self._current_purge_generation(),
            agent_state=self.agent_state,
            tray_visible=self.tray_visible,
        )
