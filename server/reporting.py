"""N3. Tổng hợp deterministic từ sự kiện đã được N1 truy vấn đúng scope."""

from collections import Counter
from datetime import UTC, datetime, time, timedelta
from uuid import UUID
from zoneinfo import ZoneInfo

from fastapi import HTTPException

from shared.models import (
    ActivityReport,
    EventType,
    Principal,
    ReportPoint,
    ReportRange,
    Role,
    TopSubject,
)
from shared.protocols import ScopedSession


def aggregate_report(
    session: ScopedSession,
    principal: Principal,
    child_id: UUID,
    start_day: str,
    end_day: str,
) -> ActivityReport:
    """Chia app_stop theo ngày local, chống replay và tránh cộng segment chồng lắp."""
    period = ReportRange(start_day=start_day, end_day=end_day)
    if principal.role == Role.ADMIN:
        raise HTTPException(403, "Admin vận hành không có quyền đọc hoạt động trẻ")
    if principal.role == Role.CHILD_VIEW and child_id not in principal.child_ids:
        raise HTTPException(404, "Child ngoài scope")
    source = session.read_activity(principal, child_id, start_day, end_day)
    if source.child_id != child_id or any(
        item.event.child_id != child_id for item in source.events
    ):
        raise HTTPException(409, "Report source sai scope")
    try:
        timezone = ZoneInfo(source.timezone)
    except (KeyError, ValueError) as exc:
        raise HTTPException(409, "Timezone nguồn báo cáo không hợp lệ") from exc
    days = [
        period.start_day + timedelta(days=index)
        for index in range((period.end_day - period.start_day).days + 1)
    ]
    windows = [
        (
            day,
            datetime.combine(day, time.min, timezone).astimezone(UTC),
            datetime.combine(day + timedelta(days=1), time.min, timezone).astimezone(
                UTC
            ),
        )
        for day in days
    ]
    active, blocked, app_seconds, domain_counts = (
        Counter(),
        Counter(),
        Counter(),
        Counter(),
    )
    unique = {}
    for item in source.events:
        key = (item.event.device_id, item.event_id)
        if key in unique and unique[key] != item.event:
            raise HTTPException(409, "Một event_id có hai payload khác nhau")
        unique[key] = item.event

    # Mỗi device chỉ có một foreground segment tại một thời điểm. Với dữ liệu
    # chồng lắp, segment bắt đầu trước nhận phần giao, segment sau chỉ cộng phần mới.
    segments = sorted(
        [
            (
                event.ts - timedelta(seconds=event.duration_sec),
                event.ts,
                str(event.device_id),
                event.subject,
            )
            for event in unique.values()
            if event.type == EventType.APP_STOP and event.duration_sec
        ],
        key=lambda row: (row[0], row[1], row[2], row[3]),
    )
    last_end = {}
    for begin, end, device, subject in segments:
        begin = max(begin, last_end.get(device, begin))
        last_end[device] = max(end, last_end.get(device, end))
        for day, lower, upper in windows:
            seconds = max(0, int((min(end, upper) - max(begin, lower)).total_seconds()))
            active[day] += seconds
            app_seconds[subject] += seconds

    for event in unique.values():
        day = event.ts.astimezone(timezone).date()
        if period.start_day <= day <= period.end_day:
            if event.type in {EventType.BLOCKED_APP, EventType.BLOCKED_DOMAIN}:
                blocked[day] += 1
            if event.type == EventType.DOMAIN_QUERY:
                domain_counts[event.subject] += 1
    ranked_apps = sorted(app_seconds.items(), key=lambda item: (-item[1], item[0]))
    ranked_domains = sorted(domain_counts.items(), key=lambda item: (-item[1], item[0]))
    return ActivityReport(
        child_id=child_id,
        timezone=source.timezone,
        days=[
            ReportPoint(day=day, active_sec=active[day], blocked_count=blocked[day])
            for day in days
        ],
        top_apps=[
            TopSubject(subject=name, duration_sec=seconds, query_count=0)
            for name, seconds in ranked_apps[:10]
            if seconds
        ],
        top_domains=[
            TopSubject(subject=name, duration_sec=0, query_count=count)
            for name, count in ranked_domains[:10]
        ],
    )
