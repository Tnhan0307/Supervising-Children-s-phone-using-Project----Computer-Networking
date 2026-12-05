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

@router.post('/auth/login', response_model=m.ParentSession,
    tags=['control'], operation_id='post_auth_login',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'public',
                'checks': 'Tạo cookie session; rate limit IP; chưa có auth',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def post_auth_login(
    body: m.LoginInput,
    idempotency_key: UUID = Header(alias="Idempotency-Key")
):
    pending('N1', 'Tạo cookie session; rate limit IP; chưa có auth')


@router.get('/auth/session', response_model=m.ParentSession,
    tags=['control'], operation_id='get_auth_session',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'viewer',
                'checks': 'Session server-side; role và child scope',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def get_auth_session(
    principal: m.Principal = Depends(require_viewer)
):
    pending('N1', 'Session server-side; role và child scope')


@router.post('/auth/logout', response_model=m.Done,
    tags=['control'], operation_id='post_auth_logout',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard/child-view',
                'auth': 'viewer',
                'checks': 'Hủy session phía server và cookie; CSRF',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def post_auth_logout(
    principal: m.Principal = Depends(require_viewer),
    idempotency_key: UUID = Header(alias="Idempotency-Key")
):
    pending('N1', 'Hủy session phía server và cookie; CSRF')


@router.post('/auth/device/refresh', response_model=m.DeviceCredentials,
    tags=['control'], operation_id='post_auth_device_refresh',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'agent',
                'auth': 'public',
                'checks': 'Refresh rotation, device binding, revoke; retry cùng key',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def post_auth_device_refresh(
    body: m.RefreshInput,
    idempotency_key: UUID = Header(alias="Idempotency-Key")
):
    pending('N1', 'Refresh rotation, device binding, revoke; retry cùng key')


@router.post('/auth/child-session', response_model=m.ParentSession,
    tags=['control'], operation_id='post_auth_child_session',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'tray handoff',
                'auth': 'public',
                'checks': 'Mã child-view do parent tạo; 8 ký tự, TTL 600s; namespace '
                          'khác mã enroll thiết bị',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def post_auth_child_session(
    body: m.ChildSessionInput,
    idempotency_key: UUID = Header(alias="Idempotency-Key")
):
    pending('N1', 'Mã child-view do parent tạo; 8 ký tự, TTL 600s; namespace khác mã enroll thiết bị')


@router.post('/children', response_model=m.Child,
    tags=['control'], operation_id='post_children',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'parent_id lấy từ principal',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def post_children(
    body: m.ChildInput,
    principal: m.Principal = Depends(require_parent),
    idempotency_key: UUID = Header(alias="Idempotency-Key")
):
    pending('N1', 'parent_id lấy từ principal')


@router.get('/children', response_model=m.ChildList,
    tags=['control'], operation_id='get_children',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Chỉ children thuộc parent',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def get_children(
    principal: m.Principal = Depends(require_parent),
    cursor: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100)
):
    pending('N1', 'Chỉ children thuộc parent')


@router.get('/children/{child_id}/devices', response_model=m.DeviceList,
    tags=['control'], operation_id='get_children_child_id_devices',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Query theo parent_id và child_id',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def get_children_child_id_devices(
    child_id: UUID,
    principal: m.Principal = Depends(require_parent),
    cursor: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100)
):
    pending('N1', 'Query theo parent_id và child_id')


@router.post('/children/{child_id}/enrollment-codes', response_model=m.EnrollmentCode,
    tags=['control'], operation_id='post_children_child_id_enrollment_codes',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Mã enroll 8 ký tự, 600 giây, dùng một lần',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def post_children_child_id_enrollment_codes(
    child_id: UUID,
    principal: m.Principal = Depends(require_parent),
    idempotency_key: UUID = Header(alias="Idempotency-Key")
):
    pending('N1', 'Mã enroll 8 ký tự, 600 giây, dùng một lần')


@router.post('/children/{child_id}/view-codes', response_model=m.EnrollmentCode,
    tags=['control'], operation_id='post_children_child_id_view_codes',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Mã child-view 8 ký tự, 600 giây, dùng một lần, giới hạn đúng '
                          'child',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def post_children_child_id_view_codes(
    child_id: UUID,
    principal: m.Principal = Depends(require_parent),
    idempotency_key: UUID = Header(alias="Idempotency-Key")
):
    pending('N1', 'Mã child-view 8 ký tự, 600 giây, dùng một lần, giới hạn đúng child')


@router.post('/enroll', response_model=m.DeviceCredentials,
    tags=['control'], operation_id='post_enroll',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'agent',
                'auth': 'public',
                'checks': 'Rate limit; tiêu thụ mã và lưu consent trong một transaction',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def post_enroll(
    body: m.EnrollmentInput,
    idempotency_key: UUID = Header(alias="Idempotency-Key")
):
    pending('N1', 'Rate limit; tiêu thụ mã và lưu consent trong một transaction')


@router.get('/devices/{device_id}', response_model=m.Device,
    tags=['control'], operation_id='get_devices_device_id',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'agent',
                'auth': 'device',
                'checks': 'Device token chỉ truy cập đúng device_id',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def get_devices_device_id(
    device_id: UUID,
    principal: m.Principal = Depends(require_device)
):
    pending('N1', 'Device token chỉ truy cập đúng device_id')


@router.post('/devices/{device_id}/revoke', response_model=m.Done,
    tags=['control'], operation_id='post_devices_device_id_revoke',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Ownership qua device.child.parent_id, thu hồi toàn bộ token',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def post_devices_device_id_revoke(
    device_id: UUID,
    principal: m.Principal = Depends(require_parent),
    idempotency_key: UUID = Header(alias="Idempotency-Key")
):
    pending('N1', 'Ownership qua device.child.parent_id, thu hồi toàn bộ token')


@router.put('/children/{child_id}/policy', response_model=m.SignedPolicy,
    tags=['control'], operation_id='put_children_child_id_policy',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Query ownership, If-Match version; audit cùng transaction',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def put_children_child_id_policy(
    child_id: UUID,
    body: m.PolicyInput,
    principal: m.Principal = Depends(require_parent),
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
    if_match: str = Header(alias="If-Match")
):
    pending('N1', 'Query ownership, If-Match version; audit cùng transaction')


@router.get('/devices/{device_id}/policy', response_model=m.SignedPolicy,
    tags=['control'], operation_id='get_devices_device_id_policy',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'agent',
                'auth': 'device',
                'checks': 'Bind device_id; signed payload; reject downgrade',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def get_devices_device_id_policy(
    device_id: UUID,
    principal: m.Principal = Depends(require_device)
):
    pending('N1', 'Bind device_id; signed payload; reject downgrade')


@router.post('/devices/{device_id}/heartbeat', response_model=m.HeartbeatOutput,
    tags=['control'], operation_id='post_devices_device_id_heartbeat',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'agent',
                'auth': 'device',
                'checks': 'Không dùng heartbeat để cộng duration báo cáo',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def post_devices_device_id_heartbeat(
    device_id: UUID,
    body: m.HeartbeatInput,
    principal: m.Principal = Depends(require_device),
    idempotency_key: UUID = Header(alias="Idempotency-Key")
):
    pending('N1', 'Không dùng heartbeat để cộng duration báo cáo')


@router.post('/devices/{device_id}/events', response_model=m.BatchReceipt,
    tags=['control'], operation_id='post_devices_device_id_events',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'agent',
                'auth': 'device',
                'checks': 'Event device/child khớp token, generation barrier, unique '
                          'event_id',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def post_devices_device_id_events(
    device_id: UUID,
    body: m.EventBatch,
    principal: m.Principal = Depends(require_device),
    idempotency_key: UUID = Header(alias="Idempotency-Key")
):
    pending('N1', 'Event device/child khớp token, generation barrier, unique event_id')


@router.post('/devices/{device_id}/commands', response_model=m.Command,
    tags=['control'], operation_id='post_devices_device_id_commands',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Ownership; command_id bền vững; TTL',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def post_devices_device_id_commands(
    device_id: UUID,
    body: m.CommandInput,
    principal: m.Principal = Depends(require_parent),
    idempotency_key: UUID = Header(alias="Idempotency-Key")
):
    pending('N1', 'Ownership; command_id bền vững; TTL')


@router.post('/devices/{device_id}/commands/{command_id}/ack', response_model=m.Done,
    tags=['control'], operation_id='post_devices_device_id_commands_command_id_ack',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'agent',
                'auth': 'device',
                'checks': 'ACK body/path cùng command_id; chỉ lệnh của device',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def post_devices_device_id_commands_command_id_ack(
    device_id: UUID,
    command_id: UUID,
    body: m.CommandAck,
    principal: m.Principal = Depends(require_device),
    idempotency_key: UUID = Header(alias="Idempotency-Key")
):
    pending('N1', 'ACK body/path cùng command_id; chỉ lệnh của device')


@router.post('/devices/{device_id}/requests', response_model=m.ChildRequest,
    tags=['control'], operation_id='post_devices_device_id_requests',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'agent via IPC',
                'auth': 'device',
                'checks': 'child_id từ token; request_id unique; retry giữ nguyên body',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def post_devices_device_id_requests(
    device_id: UUID,
    body: m.ChildRequestInput,
    principal: m.Principal = Depends(require_device),
    idempotency_key: UUID = Header(alias="Idempotency-Key")
):
    pending('N1', 'child_id từ token; request_id unique; retry giữ nguyên body')


@router.get('/children/{child_id}/requests', response_model=m.RequestList,
    tags=['control'], operation_id='get_children_child_id_requests',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard/child-view',
                'auth': 'viewer',
                'checks': 'Parent sở hữu child hoặc viewer bị scope đúng child',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def get_children_child_id_requests(
    child_id: UUID,
    principal: m.Principal = Depends(require_viewer),
    cursor: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100)
):
    pending('N1', 'Parent sở hữu child hoặc viewer bị scope đúng child')


@router.post('/children/{child_id}/requests/{request_id}/decision', response_model=m.ChildRequest,
    tags=['control'], operation_id='post_children_child_id_requests_request_id_decision',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Ownership request/child; quyết định và command cùng '
                          'transaction',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def post_children_child_id_requests_request_id_decision(
    child_id: UUID,
    request_id: UUID,
    body: m.RequestDecision,
    principal: m.Principal = Depends(require_parent),
    idempotency_key: UUID = Header(alias="Idempotency-Key")
):
    pending('N1', 'Ownership request/child; quyết định và command cùng transaction')


@router.get('/children/{child_id}/audit', response_model=m.AuditPage,
    tags=['control'], operation_id='get_children_child_id_audit',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard/child-view/agent IPC',
                'auth': 'reader',
                'checks': 'Query scoped; cookie hoặc device map child-view; che '
                          'source_ip cho child-view',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def get_children_child_id_audit(
    child_id: UUID,
    principal: m.Principal = Depends(require_reader),
    cursor: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=100)
):
    pending('N1', 'Query scoped; cookie hoặc device map child-view; che source_ip cho child-view')


@router.delete('/children/{child_id}/data', response_model=m.DeletionJob,
    tags=['control'], operation_id='delete_children_child_id_data',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Purge generation tăng, server purge + pending agent + '
                          'tombstone',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def delete_children_child_id_data(
    child_id: UUID,
    principal: m.Principal = Depends(require_parent),
    idempotency_key: UUID = Header(alias="Idempotency-Key")
):
    pending('N1', 'Purge generation tăng, server purge + pending agent + tombstone')


@router.get('/children/{child_id}/deletions/{deletion_id}', response_model=m.DeletionJob,
    tags=['control'], operation_id='get_children_child_id_deletions_deletion_id',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Ownership; chỉ completed khi mọi device ACK purge',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def get_children_child_id_deletions_deletion_id(
    child_id: UUID,
    deletion_id: UUID,
    principal: m.Principal = Depends(require_parent)
):
    pending('N1', 'Ownership; chỉ completed khi mọi device ACK purge')


@router.post('/devices/{device_id}/deletions/ack', response_model=m.Done,
    tags=['control'], operation_id='post_devices_device_id_deletions_ack',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'agent',
                'auth': 'device',
                'checks': 'ACK generation sau khi xóa cache, outbox, command ledger cũ',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def post_devices_device_id_deletions_ack(
    device_id: UUID,
    body: m.DeletionAck,
    principal: m.Principal = Depends(require_device),
    idempotency_key: UUID = Header(alias="Idempotency-Key")
):
    pending('N1', 'ACK generation sau khi xóa cache, outbox, command ledger cũ')


@router.get('/children/{child_id}/proxy-config', response_model=m.ProxyConfig,
    tags=['control'], operation_id='get_children_child_id_proxy_config',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Tùy chọn, tắt mặc định; signed-device transport chờ D10 '
                          'review',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def get_children_child_id_proxy_config(
    child_id: UUID,
    principal: m.Principal = Depends(require_parent)
):
    pending('N1', 'Tùy chọn, tắt mặc định; signed-device transport chờ D10 review')


@router.put('/children/{child_id}/proxy-config', response_model=m.ProxyConfig,
    tags=['control'], operation_id='put_children_child_id_proxy_config',
    responses=ERROR_RESPONSES,
    openapi_extra={'x-contract': {'owner': 'N1',
                'caller': 'dashboard',
                'auth': 'parent',
                'checks': 'Tùy chọn; ownership + CSRF + audit; chưa phát hành tới agent',
                'timeout_sec': 10,
                'retry': 'Đọc retry 1/2/4s+jitter; ghi retry cùng Idempotency-Key; không '
                         'retry 4xx trừ 429 Retry-After',
                'schema_version': '1.0',
                'implemented': False}})
async def put_children_child_id_proxy_config(
    child_id: UUID,
    body: m.ProxyConfig,
    principal: m.Principal = Depends(require_parent),
    idempotency_key: UUID = Header(alias="Idempotency-Key"),
    if_match: str = Header(alias="If-Match")
):
    pending('N1', 'Tùy chọn; ownership + CSRF + audit; chưa phát hành tới agent')
