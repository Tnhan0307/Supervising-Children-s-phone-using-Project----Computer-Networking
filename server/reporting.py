from uuid import UUID

from shared.models import ActivityReport, Principal
from shared.protocols import ScopedSession


def aggregate_report(session: ScopedSession, principal: Principal, child_id: UUID,
                     start_day: str, end_day: str) -> ActivityReport:
    """N3. Session phải lọc ownership trước aggregation, không hậu lọc dữ liệu đã đọc."""
    raise NotImplementedError("N3: tổng hợp báo cáo từ events đã chống trùng")
