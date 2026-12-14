from datetime import UTC, datetime
from uuid import UUID, uuid4
from types import SimpleNamespace
import pytest
from fastapi import HTTPException
from shared.models import ActivityEvent, EventItem, Principal, ReportSource
from server.reporting import aggregate_report

CHILD, DEVICE = UUID(int=11), UUID(int=21)
PARENT = Principal(
    actor_id=UUID(int=1), parent_id=UUID(int=1), role="parent", child_ids=[CHILD]
)


def item(
    timestamp,
    seconds=60,
    subject="notepad.exe",
    kind="app_stop",
    event_id=None,
    device=DEVICE,
):
    return EventItem(
        event_id=event_id or uuid4(),
        event=ActivityEvent(
            ts=timestamp,
            device_id=device,
            child_id=CHILD,
            type=kind,
            subject=subject,
            duration_sec=seconds,
            policy_id=UUID(int=31),
        ),
    )


def source(items, timezone="Asia/Ho_Chi_Minh"):
    return SimpleNamespace(
        read_activity=lambda *args: ReportSource(
            child_id=CHILD, timezone=timezone, events=items
        )
    )


def test_splits_midnight_and_includes_empty_days():
    row = item("2026-12-10T17:30:00Z", 3600)
    report = aggregate_report(source([row]), PARENT, CHILD, "2026-12-10", "2026-12-12")
    assert [day.active_sec for day in report.days] == [1800, 1800, 0]
    assert report.top_apps[0].duration_sec == 3600


def test_clips_segment_outside_range():
    report = aggregate_report(
        source([item("2026-12-10T17:30:00Z", 3600)]),
        PARENT,
        CHILD,
        "2026-12-11",
        "2026-12-11",
    )
    assert report.days[0].active_sec == 1800


def test_duplicate_replay_does_not_increase_usage_or_domain_count():
    app = item("2026-12-10T10:00:00Z", 600)
    domain = item("2026-12-10T10:00:00Z", 0, "example.com", "domain_query")
    report = aggregate_report(
        source([app, app, domain, domain]), PARENT, CHILD, "2026-12-10", "2026-12-10"
    )
    assert report.days[0].active_sec == 600
    assert report.top_domains[0].query_count == 1
    assert report.top_domains[0].duration_sec == 0


def test_conflicting_payload_with_same_id_fails():
    first = item("2026-12-10T10:00:00Z")
    altered = item("2026-12-10T10:00:00Z", 100, event_id=first.event_id)
    with pytest.raises(HTTPException) as error:
        aggregate_report(
            source([first, altered]), PARENT, CHILD, "2026-12-10", "2026-12-10"
        )
    assert error.value.status_code == 409


def test_overlapping_foreground_segments_per_device_are_not_double_counted():
    rows = [
        item("2026-12-10T10:10:00Z", 600),
        item("2026-12-10T10:15:00Z", 600, "code.exe"),
    ]
    report = aggregate_report(source(rows), PARENT, CHILD, "2026-12-10", "2026-12-10")
    assert report.days[0].active_sec == 900
    assert sum(app.duration_sec for app in report.top_apps) == 900


def test_parallel_devices_are_device_usage_sum():
    rows = [
        item("2026-12-10T10:00:00Z", 600),
        item("2026-12-10T10:00:00Z", 600, device=UUID(int=22)),
    ]
    report = aggregate_report(source(rows), PARENT, CHILD, "2026-12-10", "2026-12-10")
    assert report.days[0].active_sec == 1200


def test_child_and_admin_cannot_query_outside_scope():
    for role, children in [("child-view", []), ("admin", [CHILD])]:
        principal = Principal(
            actor_id=UUID(int=2),
            parent_id=PARENT.parent_id,
            role=role,
            child_ids=children,
        )

        def unexpected(*args):
            pytest.fail("Không được đọc nguồn trước kiểm tra role/scope")

        with pytest.raises(HTTPException):
            aggregate_report(
                SimpleNamespace(read_activity=unexpected),
                principal,
                CHILD,
                "2026-12-10",
                "2026-12-10",
            )


def test_foreign_child_source_is_rejected():
    repository = SimpleNamespace(
        read_activity=lambda *args: ReportSource(
            child_id=UUID(int=999), timezone="UTC", events=[]
        )
    )
    with pytest.raises(HTTPException):
        aggregate_report(repository, PARENT, CHILD, "2026-12-10", "2026-12-10")


def test_top_ten_and_block_counts_are_deterministic():
    domains = [
        item("2026-12-10T10:00:00Z", 0, f"d{i:02}.example.com", "domain_query")
        for i in range(15)
    ]
    blocked = item("2026-12-10T10:00:00Z", 0, "example.com", "blocked_domain")
    report = aggregate_report(
        source(domains + [blocked]), PARENT, CHILD, "2026-12-10", "2026-12-10"
    )
    assert len(report.top_domains) == 10
    assert report.top_domains[0].subject == "d00.example.com"
    assert report.days[0].blocked_count == 1


def test_dst_day_uses_real_elapsed_seconds():
    row = item("2026-11-01T07:00:00Z", 10800)
    report = aggregate_report(
        source([row], "America/New_York"), PARENT, CHILD, "2026-11-01", "2026-11-01"
    )
    assert report.days[0].active_sec == 10800
