"""Reporting N3 đã hiện thực; dependency auth/query scope chờ adapter N1."""
from uuid import UUID
from typing import Annotated
from fastapi import APIRouter, Depends, Query
from shared import models as m
from server.dependencies import require_reader, get_scoped_session
from server.routes import ERROR_RESPONSES
from shared.protocols import ScopedSession

router = APIRouter()

@router.get('/children/{child_id}/reports', response_model=m.ActivityReport,
    tags=['reports'], operation_id='get_children_child_id_reports',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N3',
                'caller': 'dashboard/child-view/agent IPC',
                'auth': 'reader',
                'checks': 'ScopedSession N1 giới hạn child trước aggregation N3; cookie '
                          'hoặc device read-only',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': True}})
async def get_children_child_id_reports(
    child_id: UUID,
    query: Annotated[m.ReportRange, Query()],
    principal: m.Principal = Depends(require_reader),
    session: ScopedSession = Depends(get_scoped_session)
):
    from server.reporting import aggregate_report
    return aggregate_report(session, principal, child_id, query.start_day.isoformat(), query.end_day.isoformat())


@router.get('/children/{child_id}/reports/pdf', include_in_schema=False)
def download_child_report_pdf(
    child_id: UUID,
    query: Annotated[m.ReportRange, Query()],
    principal: m.Principal = Depends(require_reader),
    session: ScopedSession = Depends(get_scoped_session),
):
    from server.report_pdf import report_pdf_response
    from server.reporting import aggregate_report

    report = aggregate_report(session, principal, child_id, query.start_day.isoformat(), query.end_day.isoformat())
    return report_pdf_response(report, "Báo cáo hồ sơ")
