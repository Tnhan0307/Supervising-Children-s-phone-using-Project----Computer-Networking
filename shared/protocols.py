"""Public Python interfaces. Owner và hành vi xem docs/API_CONTRACTS.md."""
from typing import Protocol
from uuid import UUID

from shared.models import (
    ActivityReport, BatchReceipt, Category, Command, CommandAck, DNSQuery, DNSResult,
    EventBatch, IPCRequest, IPCResponse, Policy, Principal, ProxyDecision,
    ReportSource, SafeSearchMapping, SignedPolicy,
)


class Clock(Protocol):
    def monotonic_sec(self) -> float: ...


class Enforcer(Protocol):
    def apply_policy(self, policy: Policy) -> None: ...
    def apply_command_once(self, command: Command) -> CommandAck: ...
    def stop_when_ui_unavailable(self) -> None: ...


class DeviceTransport(Protocol):
    async def fetch_policy(self, device_id: UUID) -> SignedPolicy: ...
    async def send_events(self, device_id: UUID, batch: EventBatch) -> BatchReceipt: ...


class EventRepository(Protocol):
    def ingest_batch(self, device_id: UUID, batch: EventBatch) -> BatchReceipt: ...


class ScopedSession(Protocol):
    """N1 hiện thực query được giới hạn bởi principal trước khi tổng hợp."""
    def read_activity(self, principal: Principal, child_id: UUID,
                      start_day: str, end_day: str) -> ReportSource:
        """Authorize trước query; trả segment chồng khoảng ngày và sự kiện trong khoảng.

        N1 lấy timezone từ policy, không lấy timezone từ input của browser.
        Ngoài ownership phải raise HTTPException(404), kể cả child không có event.
        """
        ...


class IPCClient(Protocol):
    async def call(self, request: IPCRequest) -> IPCResponse: ...


class IPCServer(Protocol):
    """N2 lấy peer identity từ OS, không lấy SID do JSON client khai báo."""
    async def serve_authenticated_session(self) -> None: ...


class DNSCore(Protocol):
    def resolve(self, query: DNSQuery, policy: Policy) -> DNSResult: ...
    def registrable_domain(self, qname: str) -> str: ...
    def classify(self, qname: str) -> Category: ...
    def safesearch_mapping(self, qname: str) -> SafeSearchMapping | None: ...


class PathProxy(Protocol):
    """host/path chỉ sống trong RAM của request, không log hay gửi server."""
    def decide(self, host: str, path: str) -> ProxyDecision: ...
    def start(self) -> None: ...
    def stop(self) -> None: ...
