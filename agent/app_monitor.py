from datetime import datetime, timezone
import hashlib
from pathlib import Path
import re

from agent.config import ProcessSnapshot
from shared.models import ActivityEvent, AppRule, EventType, Policy


def _to_utc_sec(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        raise ValueError("Timestamp phải có timezone UTC")
    return dt.astimezone(timezone.utc).replace(microsecond=0)

def normalize_exe_basename(raw: str | Path) -> str:
    text = str(raw).strip()
    if not text or any(ch in text for ch in "\n\r\x00"):
        raise ValueError("Tên tiến trình không hợp lệ")
    name = re.split(r"[/\\]", text)[-1].strip().lower()
    if not name.endswith(".exe") or len(name) <= 4 or len(name) > 253 or ":" in name:
        raise ValueError(f"Chỉ chấp nhận basename .exe hợp lệ: {raw}")
    return name

def compute_executable_sha256(path: Path | str, cache: dict[tuple[str, int, int], str] | None = None) -> str:
    file_path = Path(path)
    st = file_path.stat()
    key = (str(file_path), st.st_size, st.st_mtime_ns)
    if cache is not None and key in cache:
        return cache[key]

    digest = hashlib.sha256()
    with file_path.open("rb") as f:
        while chunk := f.read(65536):
            digest.update(chunk)
    result = digest.hexdigest()
    if cache is not None:
        cache[key] = result
    return result

class AppRuleEvaluator:
    """Đối chiếu tiến trình với AppRule theo cả SHA-256 lẫn tên .exe."""

    def __init__(self) -> None:
        self._hash_cache: dict[tuple[str, int, int], str] = {}

    def resolve_sha256(self, snapshot: ProcessSnapshot) -> str | None:
        if snapshot.executable_sha256:
            return snapshot.executable_sha256.strip().lower()
        if snapshot.executable_path is None:
            return None
        try:
            return compute_executable_sha256(snapshot.executable_path, self._hash_cache)
        except OSError:
            return None

    def _resolve_sha256(self, snapshot: ProcessSnapshot) -> str | None:
        return self.resolve_sha256(snapshot)

    def _resolve_name(self, snapshot: ProcessSnapshot) -> str | None:
        for candidate in (snapshot.process_name, snapshot.executable_path):
            if candidate is None:
                continue
            try:
                return normalize_exe_basename(candidate)
            except ValueError:
                continue
        return None

    def evaluate(self, snapshot: ProcessSnapshot, app_rules: list[AppRule]) -> AppRule | None:
        if not app_rules:
            return None
        exe_hash = self._resolve_sha256(snapshot)
        proc_name = self._resolve_name(snapshot)
        if exe_hash is None and proc_name is None:
            return None

        if exe_hash is not None:
            if any(r.action == "allow" and r.executable_sha256.lower() == exe_hash for r in app_rules):
                return None
            for rule in app_rules:
                if rule.action == "block" and rule.executable_sha256.lower() == exe_hash:
                    return rule

        if proc_name is not None:
            for rule in app_rules:
                if rule.action == "block" and rule.process_name.lower() == proc_name:
                    return rule
        return None

class ForegroundUsageTracker:
    """Theo dõi các đoạn sử dụng ứng dụng foreground không chồng lắp và tạo ActivityEvent."""

    def __init__(self, active_app_name: str | None = None, active_started_utc: datetime | None = None) -> None:
        self.active_app_name = normalize_exe_basename(active_app_name) if active_app_name else None
        self.active_started_utc = _to_utc_sec(active_started_utc) if (self.active_app_name and active_started_utc) else None

    def _make_event(self, ts: datetime, event_type: EventType, subject: str, duration_sec: int, policy: Policy) -> ActivityEvent:
        return ActivityEvent(
            ts=ts,
            device_id=policy.device_id,
            child_id=policy.child_id,
            type=event_type,
            subject=subject,
            duration_sec=duration_sec,
            policy_id=policy.policy_id,
        )

    def _extract_name(self, snapshot: ProcessSnapshot) -> str | None:
        for candidate in (snapshot.process_name, snapshot.executable_path):
            if candidate is None:
                continue
            try:
                return normalize_exe_basename(candidate)
            except ValueError:
                continue
        return None

    def flush_active_segment(self, now_utc: datetime, policy: Policy) -> list[ActivityEvent]:
        ts = _to_utc_sec(now_utc)
        if self.active_app_name is None or self.active_started_utc is None:
            self.active_app_name = None
            self.active_started_utc = None
            return []
        prev_app, started = self.active_app_name, self.active_started_utc
        self.active_app_name = None
        self.active_started_utc = None
        duration = int((ts - started).total_seconds())
        if duration <= 0:
            return []
        return [self._make_event(ts, EventType.APP_STOP, prev_app, duration, policy)]

    def on_idle_or_lock(self, now_utc: datetime, policy: Policy) -> list[ActivityEvent]:
        return self.flush_active_segment(now_utc, policy)

    def on_sample(self, snapshot: ProcessSnapshot | None, now_utc: datetime, policy: Policy) -> list[ActivityEvent]:
        ts = _to_utc_sec(now_utc)
        if snapshot is None:
            return self.flush_active_segment(ts, policy)
        app_name = self._extract_name(snapshot)
        if app_name is None:
            return self.flush_active_segment(ts, policy)
        if app_name == self.active_app_name:
            if self.active_started_utc is None:
                self.active_started_utc = ts
            return []
        events = self.flush_active_segment(ts, policy)
        self.active_app_name = app_name
        self.active_started_utc = ts
        events.append(self._make_event(ts, EventType.APP_START, app_name, 0, policy))
        return events

    def build_blocked_app_event(self, snapshot: ProcessSnapshot, now_utc: datetime, policy: Policy) -> ActivityEvent:
        app_name = self._extract_name(snapshot)
        if app_name is None:
            raise ValueError("Tiến trình bị chặn không có tên .exe hợp lệ")
        return self._make_event(_to_utc_sec(now_utc), EventType.BLOCKED_APP, app_name, 0, policy)

    def checkpoint_fields(self) -> dict:
        return {
            "active_app_name": self.active_app_name,
            "active_app_started_utc": self.active_started_utc,
        }
