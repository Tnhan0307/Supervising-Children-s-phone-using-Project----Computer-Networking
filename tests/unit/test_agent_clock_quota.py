from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
from types import SimpleNamespace
from uuid import uuid4

import pytest

from agent.config import ProcessSnapshot
from agent.offline import LocalStateStore
from agent.runtime import (
    AgentRuntime,
    QuotaTracker,
    ScheduleEvaluator,
    SystemMonotonicClock,
    TimeAnchorTracker,
)
from shared.models import Command, EventType, Policy
from tests.fakes import FakeClock, FakeTransport
from tests.fixtures.examples import EXAMPLES

def _make_policy(
    weekday_sec: int = 3600,
    weekend_sec: int = 7200,
    tz_name: str = "UTC",
    effective_at: datetime | None = None,
    expires_at: datetime | None = None,
    allowed: list[list[bool]] | None = None,
) -> Policy:
    raw = deepcopy(EXAMPLES["Policy"])
    raw["quota"]["weekday_sec"] = weekday_sec
    raw["quota"]["weekend_sec"] = weekend_sec
    raw["schedule"]["timezone"] = tz_name
    if allowed is not None:
        raw["schedule"]["allowed"] = allowed
    start = effective_at or datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)
    end = expires_at or (start + timedelta(days=7))
    raw["effective_at"] = start.isoformat().replace("+00:00", "Z")
    raw["expires_at"] = end.isoformat().replace("+00:00", "Z")
    return Policy.model_validate(raw)

def test_system_monotonic_clock_is_monotonic():
    clock = SystemMonotonicClock()
    t1 = clock.monotonic_sec()
    t2 = clock.monotonic_sec()
    assert isinstance(t1, float)
    assert t2 >= t1

def test_quota_3_minutes_and_weekday_vs_weekend():
    policy = _make_policy(weekday_sec=180, weekend_sec=300)
    clock = FakeClock()
    tracker = TimeAnchorTracker(clock)
    tracker.sync_server_time(datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc))

    quota = QuotaTracker()
    r0 = quota.advance(clock.monotonic_sec(), tracker.estimated_utc(), policy)
    assert r0["remaining_sec"] == 180
    assert r0["warnings"] == []
    assert r0["should_lock"] is False

    clock.advance(120)
    r120 = quota.advance(clock.monotonic_sec(), tracker.estimated_utc(), policy)
    assert r120["remaining_sec"] == 60
    assert r120["warnings"] == [60]

    clock.advance(60)
    r180 = quota.advance(clock.monotonic_sec(), tracker.estimated_utc(), policy)
    assert r180["remaining_sec"] == 0
    assert r180["in_grace"] is True
    assert r180["should_lock"] is False
    assert quota.grace_deadline() == pytest.approx(240.0)

    clock.advance(59)
    assert quota.advance(clock.monotonic_sec(), tracker.estimated_utc(), policy)["should_lock"] is False

    clock.advance(1)
    r240 = quota.advance(clock.monotonic_sec(), tracker.estimated_utc(), policy)
    assert r240["should_lock"] is True
    assert r240["lock_reason"] == "quota"

    clock.advance(86400)
    rsat = quota.advance(clock.monotonic_sec(), tracker.estimated_utc(), policy, is_locked=True)
    assert rsat["local_day"] == "2026-12-05"
    assert rsat["remaining_sec"] == 300
    assert rsat["should_lock"] is False

def test_schedule_7x48_boundaries_and_dst_23h_25h_days():
    allowed = [[True] * 48 for _ in range(7)]
    allowed[0][0] = True
    allowed[0][1] = False
    allowed[6][47] = False
    policy = _make_policy(
        tz_name="America/New_York",
        effective_at=datetime(2026, 3, 1, 0, 0, 0, tzinfo=timezone.utc),
        expires_at=datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc),
        allowed=allowed,
    )
    evaluator = ScheduleEvaluator()

    # 2026-03-02 00:29:59 EST = 05:29:59 UTC (Thứ Hai slot 0).
    assert evaluator.is_allowed(policy.schedule, datetime(2026, 3, 2, 5, 29, 59, tzinfo=timezone.utc)) is True
    # Sang 00:30:00 EST (slot 1) phải bị chặn theo lịch.
    assert evaluator.is_allowed(policy.schedule, datetime(2026, 3, 2, 5, 30, 0, tzinfo=timezone.utc)) is False
    # Chủ nhật 23:30 EST = Thứ Hai 04:30 UTC trước giờ chuyển -> slot 47 bị chặn.
    assert evaluator.is_allowed(policy.schedule, datetime(2026, 3, 9, 3, 30, 0, tzinfo=timezone.utc)) is False

    assert evaluator.is_allowed(policy.schedule, datetime(2026, 3, 8, 6, 59, 0, tzinfo=timezone.utc)) is True
    assert evaluator.is_allowed(policy.schedule, datetime(2026, 3, 8, 7, 0, 0, tzinfo=timezone.utc)) is True

    assert evaluator.is_allowed(policy.schedule, datetime(2026, 11, 1, 5, 30, 0, tzinfo=timezone.utc)) is True
    assert evaluator.is_allowed(policy.schedule, datetime(2026, 11, 1, 6, 30, 0, tzinfo=timezone.utc)) is True

    quota = QuotaTracker()
    res = quota.advance(0.0, datetime(2026, 3, 2, 5, 30, 2, tzinfo=timezone.utc), policy)
    assert res["schedule_allowed"] is False
    assert res["should_lock"] is True
    assert res["lock_reason"] == "schedule"

def test_idle_299s_counts_while_300s_and_locked_pause():
    policy = _make_policy(weekday_sec=1000)
    clock = FakeClock()
    t0 = datetime(2026, 12, 4, 8, 0, 0, tzinfo=timezone.utc)
    quota = QuotaTracker()

    quota.advance(0.0, t0, policy)
    clock.advance(50)
    r1 = quota.advance(clock.monotonic_sec(), t0 + timedelta(seconds=50), policy, is_locked=False, idle_sec=299)
    assert r1["used_today_sec"] == pytest.approx(50.0)

    clock.advance(40)
    r2 = quota.advance(clock.monotonic_sec(), t0 + timedelta(seconds=90), policy, is_locked=False, idle_sec=300)
    assert r2["used_today_sec"] == pytest.approx(50.0)

    clock.advance(30)
    r3 = quota.advance(clock.monotonic_sec(), t0 + timedelta(seconds=120), policy, is_locked=True, idle_sec=0)
    assert r3["used_today_sec"] == pytest.approx(50.0)

def test_warnings_10_5_1_once_grace_60s_and_add_time_recovery():
    policy = _make_policy(weekday_sec=3600)
    clock = FakeClock()
    t0 = datetime(2026, 12, 4, 8, 0, 0, tzinfo=timezone.utc)
    quota = QuotaTracker()
    quota.advance(0.0, t0, policy)

    clock.advance(3000)
    assert quota.advance(clock.monotonic_sec(), t0 + timedelta(seconds=3000), policy)["warnings"] == [600]
    clock.advance(10)
    assert quota.advance(clock.monotonic_sec(), t0 + timedelta(seconds=3010), policy)["warnings"] == []

    clock.advance(290)
    assert quota.due_warnings() == []
    assert quota.advance(clock.monotonic_sec(), t0 + timedelta(seconds=3300), policy)["warnings"] == [300]

    clock.advance(270)
    assert quota.advance(clock.monotonic_sec(), t0 + timedelta(seconds=3570), policy)["warnings"] == [60]
    clock.advance(5)
    assert quota.advance(clock.monotonic_sec(), t0 + timedelta(seconds=3575), policy)["warnings"] == []

    clock.advance(25)
    at_zero = quota.advance(clock.monotonic_sec(), t0 + timedelta(seconds=3600), policy)
    assert at_zero["in_grace"] is True
    assert at_zero["should_lock"] is False

    clock.advance(20)
    after_add = quota.advance(clock.monotonic_sec(), t0 + timedelta(seconds=3620), policy, extra_allowance_sec=900)
    assert after_add["remaining_sec"] == 880
    assert after_add["in_grace"] is False
    assert after_add["should_lock"] is False

    clock.advance(300)
    after_add_warn = quota.advance(clock.monotonic_sec(), t0 + timedelta(seconds=3920), policy, extra_allowance_sec=900)
    assert after_add_warn["warnings"] == [600]

def test_wall_clock_rollback_3h_detected_and_does_not_reset_quota():
    policy = _make_policy(weekday_sec=1800, tz_name="Asia/Ho_Chi_Minh")
    clock = FakeClock()
    # 2026-12-03 17:05:00Z = 00:05 ngày 04/12 (Thứ Sáu) ở Việt Nam (+07:00).
    fake_wall = [datetime(2026, 12, 3, 17, 5, 0, tzinfo=timezone.utc)]
    tracker = TimeAnchorTracker(clock, wall_clock_fn=lambda: fake_wall[0])
    tracker.sync_server_time(fake_wall[0])

    quota = QuotaTracker()
    quota.advance(clock.monotonic_sec(), tracker.estimated_utc(), policy)
    clock.advance(600)
    fake_wall[0] += timedelta(seconds=600)
    before = quota.advance(clock.monotonic_sec(), tracker.estimated_utc(), policy)
    assert before["local_day"] == "2026-12-04"
    assert before["remaining_sec"] == 1200

    fake_wall[0] -= timedelta(hours=3)
    drift = tracker.detect_clock_tampering()
    assert drift is not None and drift >= 10800
    assert tracker.current_local_day("Asia/Ho_Chi_Minh") == "2026-12-04"

    clock.advance(60)
    after = quota.advance(clock.monotonic_sec(), tracker.estimated_utc(), policy)
    assert after["local_day"] == "2026-12-04"
    assert after["remaining_sec"] == 1140

def test_reboot_restore_from_sqlite_checkpoint(tmp_path):
    store = LocalStateStore(tmp_path / "state.db")
    store.init_schema()
    policy = _make_policy(weekday_sec=1800)

    clock1 = FakeClock()
    clock1.advance(500)
    anchor1 = datetime(2026, 12, 4, 12, 0, 0, tzinfo=timezone.utc)
    tracker1 = TimeAnchorTracker(clock1)
    tracker1.sync_server_time(anchor1)

    quota1 = QuotaTracker()
    quota1.advance(clock1.monotonic_sec(), tracker1.estimated_utc(), policy)
    clock1.advance(420)
    state1 = quota1.advance(clock1.monotonic_sec(), tracker1.estimated_utc(), policy)
    fields1 = tracker1.checkpoint_fields()
    store.save_runtime_checkpoint(
        {
            "local_day": state1["local_day"],
            "used_today_sec": int(state1["used_today_sec"]),
            "server_anchor_utc": fields1["server_anchor_utc"],
            "anchor_monotonic_sec": fields1["anchor_monotonic_sec"],
            "purge_generation": 0,
        }
    )

    loaded = store.load_runtime_checkpoint()
    clock2 = FakeClock()
    wall_behind = datetime(2026, 12, 4, 8, 0, 0, tzinfo=timezone.utc)
    tracker2 = TimeAnchorTracker(
        clock2,
        server_anchor_utc=loaded["server_anchor_utc"],
        anchor_monotonic_sec=loaded["anchor_monotonic_sec"],
        wall_clock_fn=lambda: wall_behind,
    )
    assert tracker2.estimated_utc() >= anchor1 + timedelta(seconds=420)

    quota2 = QuotaTracker(used_today_sec=loaded["used_today_sec"], local_day=loaded["local_day"])
    state2 = quota2.advance(clock2.monotonic_sec(), tracker2.estimated_utc(), policy)
    assert state2["used_today_sec"] == pytest.approx(420.0)
    assert state2["remaining_sec"] == 1380

def test_offline_expiry_7_days_triggers_fail_open():
    start = datetime(2026, 12, 1, 0, 0, 0, tzinfo=timezone.utc)
    policy = _make_policy(weekday_sec=60, effective_at=start, expires_at=start + timedelta(days=7))
    clock = FakeClock()
    tracker = TimeAnchorTracker(clock)
    tracker.sync_server_time(start)
    quota = QuotaTracker()

    quota.advance(clock.monotonic_sec(), tracker.estimated_utc(), policy)
    clock.advance(60)
    at_zero = quota.advance(clock.monotonic_sec(), tracker.estimated_utc(), policy)
    assert at_zero["in_grace"] is True
    clock.advance(60)
    locked = quota.advance(clock.monotonic_sec(), tracker.estimated_utc(), policy)
    assert locked["should_lock"] is True

    # Quá hạn offline 7 ngày (D04) -> fail-open, mở khóa an toàn.
    clock.advance(7 * 86400)
    expired = quota.advance(clock.monotonic_sec(), tracker.estimated_utc(), policy)
    assert quota.is_expired_offline() is True
    assert expired["expired_offline"] is True
    assert expired["should_lock"] is False
    assert expired["in_grace"] is False

def test_disallowed_schedule_overrides_grace_when_quota_zero():
    allowed = [[True] * 48 for _ in range(7)]
    allowed[4][16] = True
    allowed[4][17] = False
    policy = _make_policy(weekday_sec=60, allowed=allowed)
    clock = FakeClock()
    t0 = datetime(2026, 12, 4, 8, 29, 0, tzinfo=timezone.utc)
    quota = QuotaTracker()
    quota.advance(0.0, t0, policy)

    clock.advance(60)
    res = quota.advance(clock.monotonic_sec(), t0 + timedelta(seconds=60), policy)
    assert res["remaining_sec"] == 0
    assert res["schedule_allowed"] is False
    assert res["should_lock"] is True
    assert res["lock_reason"] == "schedule"
    assert res["in_grace"] is False
    assert res["grace_remaining_sec"] == 0.0

def test_restore_from_checkpoint_does_not_refire_past_warnings():
    policy = _make_policy(weekday_sec=3600)
    t0 = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)
    clock = FakeClock()
    quota = QuotaTracker(used_today_sec=3100, local_day="2026-12-04")

    r0 = quota.advance(clock.monotonic_sec(), t0, policy)
    assert r0["remaining_sec"] == 500
    assert r0["warnings"] == []

    clock.advance(200)
    r200 = quota.advance(clock.monotonic_sec(), t0 + timedelta(seconds=200), policy)
    assert r200["remaining_sec"] == 300
    assert r200["warnings"] == [300]

    clock.advance(240)
    r440 = quota.advance(clock.monotonic_sec(), t0 + timedelta(seconds=440), policy)
    assert r440["remaining_sec"] == 60
    assert r440["warnings"] == [60]

def test_app_group_budget_enforces_games_keeps_study_and_resets_midnight(tmp_path):
    game = ProcessSnapshot(pid=10, process_name="roblox.exe", executable_path=None)
    study = ProcessSnapshot(pid=20, process_name="code.exe", executable_path=None)
    state = {"fg": game, "idle": 0.0}
    killed: list[int] = []
    inspector = SimpleNamespace(
        get_foreground_process=lambda: state["fg"],
        list_running_processes=lambda: [game, study],
        terminate_process=lambda pid: killed.append(pid),
    )
    monitor = SimpleNamespace(is_session_locked=lambda: False, get_idle_seconds=lambda: state["idle"])
    clock, store, parent_id = FakeClock(), LocalStateStore(tmp_path / "agent_state.db"), uuid4()
    store.init_schema()
    policy = _make_policy(weekday_sec=3600)
    policy.app_rules = []
    runtime = AgentRuntime(
        clock=clock, transport=FakeTransport(), store=store,
        process_inspector=inspector, session_monitor=monitor,
        app_group_budgets={
            "games": {"limit_sec": 30, "apps": ["C:\\Games\\Roblox.exe"], "reason": "Hết giờ chơi game", "set_by": parent_id},
            "study": {"limit_sec": None, "apps": ["code.exe"]},
        },
    )
    runtime.time_tracker.sync_server_time(datetime(2026, 12, 4, 23, 58, 0, tzinfo=timezone.utc))
    runtime.apply_policy(policy)

    for step_sec, idle_sec in ((0, 0.0), (30, 300.0)):
        clock.advance(step_sec)
        state["idle"] = idle_sec
        runtime.record_ui_presence(True)
        runtime.tick()
    assert killed == [] and runtime.group_budget_tracker.remaining_group_sec("games") == 30

    clock.advance(30)
    state["idle"] = 0.0
    runtime.record_ui_presence(True)
    runtime.tick()
    status = runtime.get_tray_status()
    assert killed == [10] and status.reason == "Hết giờ chơi game" and status.set_by == parent_id
    assert runtime.group_budget_tracker.remaining_group_sec("study") is None
    batch = store.dequeue_pending_batch(limit=10)
    assert batch is not None and any(i.event.type == EventType.BLOCKED_APP and i.event.subject == "roblox.exe" and i.event.duration_sec == 0 for i in batch.items)

    state["fg"] = study
    clock.advance(90)
    runtime.record_ui_presence(True)
    runtime.tick()
    assert runtime.group_budget_tracker.remaining_group_sec("games") == 30

    runtime.set_app_group_budgets(None)
    runtime.set_app_group_budgets({"games": {"limit_sec": 30, "apps": ["roblox.exe"]}})
    state["fg"] = game
    clock.advance(120)
    runtime.record_ui_presence(True)
    runtime.tick()
    assert runtime.group_budget_tracker.remaining_group_sec("games") == 30


def test_add_time_across_midnight_before_first_tick_and_no_yesterday_leak(tmp_path):
    store = LocalStateStore(tmp_path / "allow.db")
    store.init_schema()
    policy = _make_policy(weekday_sec=1000, weekend_sec=1000, tz_name="Asia/Ho_Chi_Minh")
    t_prev = datetime(2026, 12, 4, 16, 55, 0, tzinfo=timezone.utc)
    t_next = datetime(2026, 12, 4, 17, 5, 0, tzinfo=timezone.utc)
    clock = FakeClock()
    rt = AgentRuntime(clock=clock, transport=FakeTransport(), store=store, device_id=policy.device_id)
    rt.time_tracker.sync_server_time(t_prev)
    rt.apply_policy(policy)
    rt.record_ui_presence(True)
    rt.tick()

    raw_cmd = deepcopy(EXAMPLES["Command"])
    raw_cmd.update({"device_id": str(policy.device_id), "kind": "add_time", "additional_sec": 300,
                    "issued_at": t_prev.isoformat().replace("+00:00", "Z"),
                    "expires_at": (t_prev + timedelta(minutes=30)).isoformat().replace("+00:00", "Z")})
    assert rt.apply_command_once(Command.model_validate({**raw_cmd, "command_id": str(uuid4())})).status == "applied"
    assert rt.get_tray_status().remaining_sec == 1300

    clock.advance(600)
    rt.time_tracker.sync_server_time(t_next)
    rt.record_ui_presence(True)
    assert rt.get_tray_status().remaining_sec == 1000
    assert rt.apply_command_once(Command.model_validate({**raw_cmd, "command_id": str(uuid4()), "additional_sec": 600})).status == "applied"
    assert rt.get_tray_status().remaining_sec == 1600
    res = rt.tick()
    assert res["quota"]["local_day"] == "2026-12-05"
    assert res["quota"]["used_today_sec"] == 600.0
    assert res["quota"]["remaining_sec"] == 1000


def test_group_budget_reason_limit_and_clock_tamper_audit_log(tmp_path):
    clock = FakeClock()
    rt_mem = AgentRuntime(clock=clock, transport=FakeTransport(), wall_clock_fn=lambda: datetime(2026, 12, 5, 1, 0, 0, tzinfo=timezone.utc))
    with pytest.raises(ValueError, match="240"):
        rt_mem.set_app_group_budgets({"games": {"limit_sec": 60, "apps": ["game.exe"], "reason": "x" * 241}})
    rt_mem.time_tracker.sync_server_time(datetime(2026, 12, 5, 1, 0, 0, tzinfo=timezone.utc))
    rt_mem.record_ui_presence(True)
    rt_mem.time_tracker._wall_clock_fn = lambda: datetime(2026, 12, 5, 1, 10, 0, tzinfo=timezone.utc)
    rt_mem.tick()
    assert rt_mem._last_clock_drift_sec == 600.0 and rt_mem._last_clock_log_mono is None

    store = LocalStateStore(tmp_path / "state.db")
    store.init_schema()
    wall = [datetime(2026, 12, 5, 1, 0, 0, tzinfo=timezone.utc)]
    rt = AgentRuntime(clock=clock, transport=FakeTransport(), store=store, wall_clock_fn=lambda: wall[0])
    rt.time_tracker.sync_server_time(wall[0])
    rt.record_ui_presence(True)
    wall[0] = datetime(2026, 12, 5, 0, 50, 0, tzinfo=timezone.utc)
    rt.tick()
    rt.tick()
    log_path = tmp_path / "audit_local.log"
    lines = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 1 and lines[0]["action"] == "clock_tamper"
    assert "600s" in lines[0]["detail"] and "+600s" not in lines[0]["detail"]
    clock.advance(301)
    rt.record_ui_presence(True)
    rt.tick()
    lines = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 2


def test_batch3_runtime_allowance_binding_lock_events_and_states(tmp_path):
    store = LocalStateStore(tmp_path / "b3.db")
    store.init_schema()
    t0 = datetime(2026, 12, 4, 18, 0, 0, tzinfo=timezone.utc)
    clk = FakeClock()
    rt = AgentRuntime(clock=clk, transport=FakeTransport(), store=store, wall_clock_fn=lambda: t0)
    rt.time_tracker.sync_server_time(t0)
    policy = _make_policy(weekday_sec=1000, weekend_sec=1000, tz_name="Asia/Ho_Chi_Minh", effective_at=t0 - timedelta(days=1), expires_at=t0 + timedelta(days=7))
    raw_cmd = deepcopy(EXAMPLES["Command"])
    raw_cmd.update({
        "command_id": str(uuid4()), "device_id": str(policy.device_id), "kind": "add_time", "additional_sec": 900,
        "issued_at": t0.isoformat().replace("+00:00", "Z"), "expires_at": (t0 + timedelta(minutes=10)).isoformat().replace("+00:00", "Z"),
    })
    assert rt.apply_command_once(Command.model_validate(raw_cmd)).status == "applied"
    rt.apply_policy(policy)
    assert store.sum_allowance_sec(policy.device_id, "2026-12-05") == 900
    assert store.sum_allowance_sec(policy.device_id, "2026-12-06") == 0

    class _FlakyLocker:
        def __init__(self) -> None:
            self.fail = True

        def lock_workstation(self) -> None:
            if self.fail:
                raise OSError("transient lock error")

    class _FgInspector:
        def get_foreground_process(self):
            return ProcessSnapshot(11, "game", tmp_path / "game.exe")

        def list_running_processes(self):
            return [ProcessSnapshot(11, "game", tmp_path / "game.exe")]

        def terminate_process(self, _pid: int) -> None:
            pass

    locked_store = LocalStateStore(tmp_path / "b3_lock.db")
    locked_store.init_schema()
    clk2 = FakeClock()
    locker = _FlakyLocker()
    rt2 = AgentRuntime(
        clock=clk2, transport=FakeTransport(), store=locked_store,
        process_inspector=_FgInspector(), workstation_locker=locker, wall_clock_fn=lambda: t0,
    )
    rt2.time_tracker.sync_server_time(t0)
    rt2.set_app_group_budgets({"games": {"limit_sec": 60, "apps": ["game.exe"]}})
    rt2.apply_policy(policy)
    rt2.record_ui_presence(True)
    rt2.tick()
    clk2.advance(5)
    rt2.tick()
    assert rt2.group_budget_tracker._used_sec["games"] == pytest.approx(5.0)

    rt2._manual_locked = True
    clk2.advance(3)
    rt2.record_ui_presence(True)
    used_before = rt2.quota_tracker.used_today_sec
    with pytest.raises(OSError):
        rt2.tick()
    assert rt2.quota_tracker.used_today_sec == used_before
    batch = locked_store.dequeue_pending_batch(limit=20)
    assert batch is not None and any(it.event.type == EventType.LOCKED for it in batch.items)

    rt2.apply_policy(_make_policy(weekday_sec=1000, weekend_sec=1000, tz_name="Asia/Ho_Chi_Minh", effective_at=t0 - timedelta(days=1), expires_at=t0 + timedelta(days=1)))
    rt2._enforcement_active = False
    rt2._last_reason = "Chính sách offline đã hết hạn 7 ngày — mở truy cập an toàn"
    rt2.apply_policy(policy)
    assert rt2.get_tray_status().reason == "Phụ huynh khóa thiết bị từ xa"

    rt2.stop_when_ui_unavailable()
    rt2.record_ui_presence(True)
    assert rt2.tray_visible is False and rt2.agent_state == "stopping"

    with locked_store._tx() as conn:
        conn.execute("UPDATE runtime_checkpoint SET active_app_name = '.exe' WHERE id = 1")
    rt_bad = AgentRuntime(clock=FakeClock(), transport=FakeTransport(), store=LocalStateStore(tmp_path / "b3_lock.db"))
    assert rt_bad.usage_tracker.active_app_name is None
