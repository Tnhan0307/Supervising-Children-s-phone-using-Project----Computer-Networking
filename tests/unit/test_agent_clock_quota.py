from copy import deepcopy
from datetime import datetime, timedelta, timezone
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
from shared.models import EventType, Policy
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
