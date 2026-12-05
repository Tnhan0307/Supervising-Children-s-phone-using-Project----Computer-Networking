"""Router hợp đồng. TODO theo owner, endpoint chưa làm trả 501."""
from datetime import date
from uuid import UUID
from typing import Annotated
from fastapi import APIRouter, Depends, Header, Query
from shared import models as m
from server.dependencies import pending, require_parent, require_viewer, require_device, require_reader, get_scoped_session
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
                'implemented': False}})
async def get_children_child_id_reports(
    child_id: UUID,
    query: Annotated[m.ReportRange, Query()],
    principal: m.Principal = Depends(require_reader),
    session: ScopedSession = Depends(get_scoped_session)
):
    from server.reporting import aggregate_report
    return aggregate_report(session, principal, child_id, query.start_day.isoformat(), query.end_day.isoformat())
