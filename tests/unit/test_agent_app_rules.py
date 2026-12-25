from copy import deepcopy
from datetime import datetime, timedelta, timezone
import hashlib
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID

import pytest

from agent.app_monitor import (
    AppRuleEvaluator,
    ForegroundUsageTracker,
    compute_executable_sha256,
    normalize_exe_basename,
)
from agent.config import ProcessSnapshot
from agent.offline import LocalStateStore
from agent.runtime import AgentRuntime
from shared.models import ActivityEvent, AppRule, EventType, Policy
from tests.fakes import FakeClock, FakeTransport
from tests.fixtures.examples import EXAMPLES, ID

def _make_policy(rules: list[AppRule] | None = None) -> Policy:
    raw = deepcopy(EXAMPLES["Policy"])
    if rules is not None:
        raw["app_rules"] = [r.model_dump(mode="json") for r in rules]
    return Policy.model_validate(raw)

def test_normalize_exe_basename_cleans_paths_and_rejects_invalid():
    assert normalize_exe_basename(r"C:\Games\Roblox\RobloxPlayerBeta.EXE") == "robloxplayerbeta.exe"
    assert normalize_exe_basename("/tmp/sample/notepad.exe") == "notepad.exe"
    assert normalize_exe_basename(Path("calc.exe")) == "calc.exe"

    for bad in ("", "   ", "notepad", ".exe", "C:notepad.exe", "bad\napp.exe", "C:\\Windows\\", "a" * 250 + ".exe"):
        with pytest.raises(ValueError):
            normalize_exe_basename(bad)

def test_compute_executable_sha256_caches_and_recomputes_on_file_change(tmp_path):
    sample = tmp_path / "app.exe"
    data1 = b"MZ-sample-binary-v1"
    sample.write_bytes(data1)
    cache: dict[tuple[str, int, int], str] = {}

    h1 = compute_executable_sha256(sample, cache=cache)
    assert h1 == hashlib.sha256(data1).hexdigest()
    assert len(cache) == 1

    data2 = b"MZ-sample-binary-v2-modified"
    sample.write_bytes(data2)
    h2 = compute_executable_sha256(sample, cache=cache)
    assert h2 == hashlib.sha256(data2).hexdigest()
    assert h2 != h1
    assert len(cache) == 2

def test_app_rule_evaluator_blocks_renamed_binary_even_if_renamed_to_allowed_name(tmp_path):
    notepad_bytes = b"MZ-notepad-binary-content" * 100
    notepad_hash = hashlib.sha256(notepad_bytes).hexdigest()
    word_hash = hashlib.sha256(b"MZ-real-word-binary").hexdigest()
    admin_id = UUID(ID)

    rules = [
        AppRule(process_name="notepad.exe", executable_sha256=notepad_hash, action="block", reason="Cam mo notepad trong gio hoc", set_by=admin_id),
        AppRule(process_name="word.exe", executable_sha256=word_hash, action="allow", reason="Cho phep soan thao", set_by=admin_id),
    ]
    evaluator = AppRuleEvaluator()

    renamed_game = tmp_path / "game.exe"
    renamed_game.write_bytes(notepad_bytes)
    snap_game = ProcessSnapshot(pid=101, process_name="game.exe", executable_path=renamed_game)
    matched1 = evaluator.evaluate(snap_game, rules)
    assert matched1 is not None
    assert matched1.reason == "Cam mo notepad trong gio hoc"
    assert matched1.set_by == admin_id

    renamed_word = tmp_path / "word.exe"
    renamed_word.write_bytes(notepad_bytes)
    snap_disguised = ProcessSnapshot(pid=102, process_name="word.exe", executable_path=renamed_word)
    matched2 = evaluator.evaluate(snap_disguised, rules)
    assert matched2 is not None
    assert matched2.reason == "Cam mo notepad trong gio hoc"


def test_app_rule_evaluator_allows_exact_hash_and_falls_back_when_file_missing(tmp_path):
    real_word_bytes = b"MZ-real-word-binary"
    word_hash = hashlib.sha256(real_word_bytes).hexdigest()
    notepad_hash = hashlib.sha256(b"MZ-notepad-binary").hexdigest()
    admin_id = UUID(ID)

    rules = [
        AppRule(process_name="word.exe", executable_sha256=word_hash, action="allow", reason="Cho phep", set_by=admin_id),
        AppRule(process_name="notepad.exe", executable_sha256=notepad_hash, action="block", reason="Cam notepad", set_by=admin_id),
    ]
    evaluator = AppRuleEvaluator()

    word_exe = tmp_path / "word.exe"
    word_exe.write_bytes(real_word_bytes)
    assert evaluator.evaluate(ProcessSnapshot(pid=201, process_name="word.exe", executable_path=word_exe), rules) is None

    missing_notepad = ProcessSnapshot(pid=202, process_name="notepad.exe", executable_path=tmp_path / "gone.exe")
    matched = evaluator.evaluate(missing_notepad, rules)
    assert matched is not None
    assert matched.reason == "Cam notepad"


def test_foreground_usage_tracker_non_overlapping_segments_and_idle_lock():
    policy = _make_policy()
    tracker = ForegroundUsageTracker()
    t0 = datetime(2026, 12, 4, 9, 0, 0, tzinfo=timezone.utc)

    ev1 = tracker.on_sample(ProcessSnapshot(1, r"C:\Windows\notepad.exe", None), t0, policy)
    assert len(ev1) == 1
    assert ev1[0].type == EventType.APP_START
    assert ev1[0].subject == "notepad.exe"
    assert ev1[0].duration_sec == 0

    assert tracker.on_sample(ProcessSnapshot(1, "notepad.exe", None), t0 + timedelta(seconds=60), policy) == []

    # Đổi sang chrome.exe lúc t0 + 120s -> chốt app_stop notepad 120s + app_start chrome 0s.
    ev2 = tracker.on_sample(ProcessSnapshot(2, "Chrome.EXE", None), t0 + timedelta(seconds=120), policy)
    assert [(e.type, e.subject, e.duration_sec) for e in ev2] == [
        (EventType.APP_STOP, "notepad.exe", 120),
        (EventType.APP_START, "chrome.exe", 0),
    ]

    ev3 = tracker.on_idle_or_lock(t0 + timedelta(seconds=300), policy)
    assert [(e.type, e.subject, e.duration_sec) for e in ev3] == [(EventType.APP_STOP, "chrome.exe", 180)]

    tracker.on_sample(ProcessSnapshot(3, "calc.exe", None), t0 + timedelta(seconds=310), policy)
    ev4 = tracker.flush_active_segment(t0 + timedelta(seconds=310), policy)
    assert ev4 == []

    for ev in ev1 + ev2 + ev3:
        validated = ActivityEvent.model_validate(ev.model_dump())
        assert validated.subject in {"notepad.exe", "chrome.exe"}

def test_blocked_app_event_and_sqlite_checkpoint_recovery(tmp_path):
    store = LocalStateStore(tmp_path / "state.db")
    store.init_schema()
    policy = _make_policy()
    t0 = datetime(2026, 12, 4, 10, 0, 0, tzinfo=timezone.utc)

    tracker1 = ForegroundUsageTracker()
    tracker1.on_sample(ProcessSnapshot(10, r"D:\Games\Subway.EXE", None), t0, policy)
    blocked = tracker1.build_blocked_app_event(ProcessSnapshot(11, r"C:\Temp\Game.EXE", None), t0 + timedelta(seconds=5), policy)
    assert blocked.type == EventType.BLOCKED_APP
    assert blocked.subject == "game.exe"
    assert blocked.duration_sec == 0

    cp = tracker1.checkpoint_fields()
    store.save_runtime_checkpoint({"used_today_sec": 100, **cp, "purge_generation": 0})
    loaded = store.load_runtime_checkpoint()

    tracker2 = ForegroundUsageTracker(
        active_app_name=loaded["active_app_name"],
        active_started_utc=loaded["active_app_started_utc"],
    )
    flushed = tracker2.flush_active_segment(t0 + timedelta(seconds=90), policy)
    assert len(flushed) == 1
    assert flushed[0].type == EventType.APP_STOP
    assert flushed[0].subject == "subway.exe"
    assert flushed[0].duration_sec == 90


def test_sha256_match_on_non_exe_does_not_crash_tick(tmp_path):
    store = LocalStateStore(tmp_path / "nonexe.db")
    store.init_schema()
    h_rule, h_grp = "a" * 64, "b" * 64
    rule = AppRule(process_name="blocked.exe", executable_sha256=h_rule, action="block", reason="Cấm", set_by=UUID(ID))
    policy = _make_policy([rule])
    snaps = [
        ProcessSnapshot(10, "evil.scr", None, executable_sha256=h_rule),
        ProcessSnapshot(20, "trick.com", None, executable_sha256=h_grp),
    ]
    killed: list[int] = []
    inspector = SimpleNamespace(
        get_foreground_process=lambda: snaps[0],
        list_running_processes=lambda: snaps,
        terminate_process=lambda pid: killed.append(pid),
    )
    rt = AgentRuntime(
        FakeClock(), FakeTransport(), store=store, process_inspector=inspector,
        app_group_budgets={"games": {"limit_sec": 0, "sha256": [h_grp]}},
    )
    rt.time_tracker.sync_server_time(datetime(2026, 12, 6, 10, 0, tzinfo=timezone.utc))
    rt.apply_policy(policy)
    rt.record_ui_presence(True)
    rt.tick()

    assert killed == [10, 20]
    batch = store.dequeue_pending_batch(limit=10)
    assert batch is not None
    assert any(i.event.type == EventType.BLOCKED_APP and i.event.subject == "blocked.exe" for i in batch.items)
