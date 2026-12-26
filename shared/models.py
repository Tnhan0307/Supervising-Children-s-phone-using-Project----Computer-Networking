"""DTO v1. Chỉ validation và hợp đồng, chưa có nghiệp vụ đồ án."""
from datetime import date, datetime, timedelta
from enum import Enum
from typing import Annotated, Literal
from uuid import UUID
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_serializer, field_validator, model_validator

Seconds = Annotated[int, Field(strict=True, ge=0, description="Số giây nguyên, >= 0")]
Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$", description="SHA-256 hex thường, 64 ký tự")]


class DTO(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_default=True)


class Envelope(DTO):
    schema_version: Literal["1.0"] = "1.0"


def require_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() != timedelta(0):
        raise ValueError("Timestamp phải có timezone UTC (Z hoặc +00:00)")
    if value.microsecond:
        raise ValueError("v1 dùng timestamp chính xác tới giây")
    return value


def validate_domain(value: str) -> str:
    """Kiểm tra tên miền đã chuẩn hóa ASCII/IDNA, chưa xác minh registrable domain."""
    if value != value.lower() or len(value) > 253 or "." not in value:
        raise ValueError("Cần tên miền ASCII chữ thường đã chuẩn hóa, không có dấu chấm cuối")
    for label in value.split("."):
        if not 1 <= len(label) <= 63 or label.startswith("-") or label.endswith("-"):
            raise ValueError("Nhãn tên miền không hợp lệ")
        if not all(char.isascii() and (char.isalnum() or char == "-") for char in label):
            raise ValueError("Tên miền không chứa URL, path hoặc query")
    return value


class Role(str, Enum):
    PARENT = "parent"
    CHILD_VIEW = "child-view"
    ADMIN = "admin"


class Principal(DTO):
    """Chỉ tạo sau auth thực. child-view phải bị giới hạn bằng child_ids."""
    actor_id: UUID
    parent_id: UUID
    role: Role
    child_ids: list[UUID] = Field(default_factory=list)


class ErrorDetail(DTO):
    code: str
    message: str
    owner: Literal["N1", "N2", "N3"] | None = None


class ErrorResponse(Envelope):
    error: ErrorDetail


class LoginInput(Envelope):
    username: str = Field(min_length=1, max_length=100)
    password: SecretStr = Field(min_length=10, max_length=1024)


class ParentSession(Envelope):
    principal: Principal
    expires_at: datetime
    csrf_token: str = Field(min_length=32)
    _utc = field_validator("expires_at")(require_utc)


class Done(Envelope):
    completed: bool


class ChildInput(Envelope):
    display_name: str = Field(min_length=1, max_length=80)


class Child(ChildInput):
    child_id: UUID
    parent_id: UUID


class ChildList(Envelope):
    items: list[Child]
    next_cursor: str | None = None


class Device(Envelope):
    device_id: UUID
    child_id: UUID
    display_name: str = Field(min_length=1, max_length=80)
    revoked: bool
    policy_version: int = Field(strict=True, ge=0)
    purge_generation: int = Field(strict=True, ge=0)


class DeviceList(Envelope):
    items: list[Device]
    next_cursor: str | None = None


class EnrollmentCode(Envelope):
    code: str = Field(pattern=r"^[A-Z0-9]{8}$")
    expires_at: datetime
    _utc = field_validator("expires_at")(require_utc)


class EnrollmentInput(Envelope):
    code: str = Field(pattern=r"^[A-Z0-9]{8}$")
    fingerprint_sha256: Sha256
    display_name: str = Field(min_length=1, max_length=80)


class DeviceCredentials(Envelope):
    device_id: UUID
    child_id: UUID
    access_token: SecretStr
    refresh_token: SecretStr
    expires_in_sec: Literal[900] = 900
    purge_generation: int = Field(strict=True, ge=0)
    hmac_key: SecretStr | None = Field(default=None, repr=False)
    policy_key_version: str | None = Field(default=None, min_length=1, max_length=40)
    @field_serializer("access_token", "refresh_token", "hmac_key", when_used="json")
    def serialize_issued_token(self, value: SecretStr | None) -> str | None:
        # Chỉ response cấp token qua TLS được dùng model này. Không log model_dump JSON.
        return value.get_secret_value() if value is not None else None


class ChildSessionInput(Envelope):
    code: str = Field(pattern=r"^[A-Z0-9]{8}$", description="Mã child-view riêng, một lần, TTL 600s")


class RefreshInput(Envelope):
    device_id: UUID
    refresh_token: SecretStr


class Category(str, Enum):
    EDUCATION = "education"
    ENTERTAINMENT = "entertainment"
    SOCIAL = "social"
    GAMES = "games"
    AGE_INAPPROPRIATE = "age_inappropriate"
    UNCLASSIFIED = "unclassified"


class Schedule(DTO):
    timezone: str = Field(description="IANA timezone, ví dụ Asia/Ho_Chi_Minh")
    allowed: list[list[Annotated[bool, Field(strict=True)]]] = Field(
        min_length=7, max_length=7,
        description="Thứ Hai tới Chủ nhật, mỗi ngày 48 ô nửa giờ, true=cho phép",
    )

    @field_validator("allowed")
    @classmethod
    def slots(cls, value):
        if any(len(day) != 48 for day in value):
            raise ValueError("Lịch phải là ma trận 7 x 48")
        return value

    @field_validator("timezone")
    @classmethod
    def timezone_exists(cls, value):
        try:
            ZoneInfo(value)
        except ZoneInfoNotFoundError as exc:
            raise ValueError("Timezone IANA không tồn tại") from exc
        return value


class Quota(DTO):
    weekday_sec: Seconds
    weekend_sec: Seconds


class AppRule(DTO):
    process_name: str = Field(pattern=r"^[^/\\:]+\.exe$")
    executable_sha256: Sha256
    action: Literal["allow", "block"]
    reason: str = Field(min_length=1, max_length=240)
    set_by: UUID


class DomainRule(DTO):
    domain: str
    include_subdomains: bool = True
    action: Literal["allow", "block"]
    reason: str = Field(min_length=1, max_length=240)
    set_by: UUID
    _domain = field_validator("domain")(validate_domain)


class CategoryRule(DTO):
    category: Category
    action: Literal["allow", "block"]


class PolicyInput(Envelope):
    quota: Quota
    schedule: Schedule
    app_rules: list[AppRule]
    domain_rules: list[DomainRule]
    category_rules: list[CategoryRule] = Field(min_length=6, max_length=6)
    safesearch: bool = True

    @field_validator("category_rules")
    @classmethod
    def all_categories(cls, value):
        if {rule.category for rule in value} != set(Category):
            raise ValueError("Cần đủ 6 nhóm, mỗi nhóm một lần")
        return value


class Policy(PolicyInput):
    policy_id: UUID
    child_id: UUID
    device_id: UUID
    version: int = Field(strict=True, ge=1)
    effective_at: datetime
    expires_at: datetime
    key_version: str = Field(min_length=1, max_length=40)
    _utc = field_validator("effective_at", "expires_at")(require_utc)

    @model_validator(mode="after")
    def ordered_dates(self):
        if self.expires_at <= self.effective_at:
            raise ValueError("expires_at phải sau effective_at")
        return self


class SignedPolicy(Envelope):
    payload: Policy
    signature: Sha256


class CommandKind(str, Enum):
    LOCK = "lock"
    UNLOCK = "unlock"
    ADD_TIME = "add_time"
    PURGE = "purge_data"


class CommandInput(Envelope):
    kind: CommandKind
    additional_sec: Annotated[int, Field(strict=True, ge=1, le=7200)] | None = None

    @model_validator(mode="after")
    def addition(self):
        if (self.kind == CommandKind.ADD_TIME) != (self.additional_sec is not None):
            raise ValueError("Chỉ add_time có additional_sec bắt buộc")
        return self


class Command(CommandInput):
    command_id: UUID
    device_id: UUID
    issued_at: datetime
    expires_at: datetime
    purge_generation: int = Field(strict=True, ge=0)
    _utc = field_validator("issued_at", "expires_at")(require_utc)

    @model_validator(mode="after")
    def valid_ttl(self):
        if self.expires_at <= self.issued_at:
            raise ValueError("Command expires_at phải sau issued_at")
        return self


class CommandAck(Envelope):
    command_id: UUID
    status: Literal["applied", "already_applied", "rejected", "failed"]
    applied_at: datetime | None = None
    error_code: str | None = Field(default=None, max_length=80)
    _utc = field_validator("applied_at")(lambda v: require_utc(v) if v else v)

    @model_validator(mode="after")
    def success_timestamp(self):
        if self.status in {"applied", "already_applied"} and self.applied_at is None:
            raise ValueError("ACK thành công cần applied_at")
        return self


class HeartbeatInput(Envelope):
    policy_version: int = Field(strict=True, ge=0)
    used_today_sec: Seconds
    purge_generation: int = Field(strict=True, ge=0)
    agent_state: Literal["starting", "ready", "locked", "stopping", "error"]
    tray_visible: bool


class HeartbeatOutput(Envelope):
    server_time: datetime
    policy_version: int = Field(strict=True, ge=0)
    purge_generation: int = Field(strict=True, ge=0)
    commands: list[Command]
    _utc = field_validator("server_time")(require_utc)


class EventType(str, Enum):
    APP_START = "app_start"
    APP_STOP = "app_stop"
    DOMAIN_QUERY = "domain_query"
    BLOCKED_APP = "blocked_app"
    BLOCKED_DOMAIN = "blocked_domain"
    QUOTA_WARNING = "quota_warning"
    LOCKED = "locked"
    UNLOCK_REQUEST = "unlock_request"
    OVERRIDE_GRANTED = "override_granted"


class ActivityEvent(DTO):
    """Đúng 7 trường của đề. Metadata chống trùng thuộc EventItem."""
    ts: datetime
    device_id: UUID
    child_id: UUID
    type: EventType
    subject: str | None = Field(max_length=253, description="Tên exe hoặc registrable domain; sự kiện hệ thống dùng null")
    duration_sec: Seconds
    policy_id: UUID
    _utc = field_validator("ts")(require_utc)

    @model_validator(mode="after")
    def subject_and_duration(self):
        if self.type in {EventType.DOMAIN_QUERY, EventType.BLOCKED_DOMAIN}:
            if self.subject is None:
                raise ValueError("Sự kiện miền cần subject")
            validate_domain(self.subject)
        elif self.type in {EventType.APP_START, EventType.APP_STOP, EventType.BLOCKED_APP}:
            if not self.subject or not self.subject.lower().endswith(".exe"):
                raise ValueError("Sự kiện ứng dụng cần tên exe")
            if any(char in self.subject for char in "/\\:\n\r"):
                raise ValueError("Chỉ lưu basename exe")
        elif self.subject is not None:
            raise ValueError("Sự kiện hệ thống dùng subject=null")
        if self.type != EventType.APP_STOP and self.duration_sec != 0:
            raise ValueError("v1 chỉ app_stop đóng góp duration_sec")
        return self


class EventItem(DTO):
    event_id: UUID
    event: ActivityEvent


class EventBatch(Envelope):
    batch_id: UUID
    purge_generation: int = Field(strict=True, ge=0)
    items: list[EventItem] = Field(min_length=1, max_length=200)

    @field_validator("items")
    @classmethod
    def unique_ids(cls, value):
        if len({item.event_id for item in value}) != len(value):
            raise ValueError("event_id bị trùng trong batch")
        return value


class EventReceipt(DTO):
    event_id: UUID
    status: Literal["accepted", "duplicate", "rejected", "retry"]
    error_code: str | None = None


class BatchReceipt(Envelope):
    batch_id: UUID
    items: list[EventReceipt]


class ChildRequestInput(Envelope):
    request_id: UUID
    kind: Literal["more_time", "wrong_block"]
    reason: str | None = Field(
        default=None, min_length=1, max_length=500,
        description="Lý do trẻ gửi; optional để đọc dữ liệu v1 cũ, UI mới yêu cầu nhập",
    )
    requested_sec: Annotated[int, Field(strict=True, ge=1, le=7200)] | None = None
    domain: str | None = None

    @field_validator("reason")
    @classmethod
    def request_reason(cls, value):
        if value is not None:
            value = value.strip()
            if not value:
                raise ValueError("Lý do không được chỉ có khoảng trắng")
        return value
    @model_validator(mode="after")
    def request_shape(self):
        if self.kind == "more_time":
            if self.requested_sec is None or self.domain is not None:
                raise ValueError("more_time cần requested_sec và domain=null")
        else:
            if self.domain is None or self.requested_sec is not None:
                raise ValueError("wrong_block cần domain và requested_sec=null")
            validate_domain(self.domain)
        return self


class ChildRequest(ChildRequestInput):
    child_id: UUID
    device_id: UUID
    status: Literal["pending", "approved", "denied"]
    response_reason: str | None = Field(default=None, max_length=240)


class WebChildRequest(ChildRequestInput):
    device_id: UUID


class RequestList(Envelope):
    items: list[ChildRequest]
    next_cursor: str | None = None


class RequestDecision(Envelope):
    decision: Literal["approved", "denied"]
    reason: str = Field(min_length=1, max_length=240)


class AuditEntry(DTO):
    audit_id: UUID
    actor_id: UUID
    child_id: UUID
    ts: datetime
    source_ip: str = Field(description="IP người đổi luật; child-view xem bản che IP theo quyết định D07")
    policy_before: PolicyInput | None
    policy_after: PolicyInput | None
    _utc = field_validator("ts")(require_utc)


class AuditPage(Envelope):
    items: list[AuditEntry]
    next_cursor: str | None


class ReportPoint(DTO):
    day: date
    active_sec: Seconds
    blocked_count: Annotated[int, Field(strict=True, ge=0)]


class ReportRange(DTO):
    start_day: date
    end_day: date

    @model_validator(mode="after")
    def bounded_range(self):
        if not 0 <= (self.end_day - self.start_day).days <= 30:
            raise ValueError("Khoảng báo cáo inclusive phải từ 1 tới 31 ngày")
        return self


class TopSubject(DTO):
    subject: str = Field(max_length=253)
    duration_sec: Seconds
    query_count: Annotated[int, Field(strict=True, ge=0)]


class ActivityReport(Envelope):
    child_id: UUID
    timezone: str
    days: list[ReportPoint]
    top_apps: list[TopSubject] = Field(max_length=10)
    top_domains: list[TopSubject] = Field(max_length=10)
    # DNS query count không được suy ra thời lượng ở một trang.


class ReportSource(DTO):
    """Nội bộ N1 -> N3, lấy trong transaction đã kiểm tra ownership."""
    child_id: UUID
    timezone: str
    events: list[EventItem]


class PolicyView(Envelope):
    child_id: UUID
    version: int = Field(strict=True, ge=0)
    policy: PolicyInput


class DeletionJob(Envelope):
    deletion_id: UUID
    child_id: UUID
    purge_generation: int = Field(strict=True, ge=1)
    status: Literal["pending_agent", "completed"]
    pending_device_ids: list[UUID]


class DeletionAck(Envelope):
    purge_generation: int = Field(strict=True, ge=1)
    deletion_id: UUID


class TrayStatus(Envelope):
    remaining_sec: Seconds
    agent_state: Literal["starting", "ready", "locked", "stopping", "error"]
    policy_id: UUID | None
    reason: str | None = Field(max_length=240)
    set_by: UUID | None


class IPCRequest(Envelope):
    request_id: UUID
    method: Literal["status", "ui_presence", "more_time", "wrong_block", "report", "audit"]
    ui_visible: bool | None = None
    child_request: ChildRequestInput | None = None
    report_range: ReportRange | None = None
    audit_cursor: str | None = Field(default=None, max_length=512)
    audit_limit: int = Field(default=5, strict=True, ge=1, le=20)

    @model_validator(mode="after")
    def ipc_shape(self):
        if self.method != "report" and self.report_range is not None:
            raise ValueError("Chỉ report nhận report_range")
        if self.method != "audit" and (self.audit_cursor is not None or self.audit_limit != 5):
            raise ValueError("Chỉ audit nhận cursor/limit")
        if (self.method == "ui_presence") != (self.ui_visible is not None):
            raise ValueError("ui_presence cần ui_visible, phương thức khác bỏ trường này")
        if self.method in {"more_time", "wrong_block"}:
            if self.child_request is None or self.child_request.kind != self.method:
                raise ValueError("child_request phải khớp method")
        elif self.child_request is not None:
            raise ValueError("Phương thức này không nhận child_request")
        return self


class IPCResponse(Envelope):
    request_id: UUID
    result: TrayStatus | ChildRequest | ActivityReport | AuditPage | Done | None = None
    error: ErrorDetail | None = None

    @model_validator(mode="after")
    def one_outcome(self):
        if (self.result is None) == (self.error is None):
            raise ValueError("IPC response cần đúng một result hoặc error")
        return self


class DomainRecord(DTO):
    domain: str
    category: Category
    source: str = Field(min_length=1, max_length=240)
    reviewed: bool = False
    _domain = field_validator("domain")(validate_domain)


class DNSQuery(DTO):
    qname: str = Field(description="Miền ASCII đã chuẩn hóa; chỉ dùng tạm để phân giải")
    qtype: Literal["A", "AAAA", "CNAME"]
    _domain = field_validator("qname")(validate_domain)


class SafeSearchMapping(DTO):
    search_domain: str
    forced_domain: str
    source: str = Field(min_length=1, max_length=240)
    reviewed: bool = False
    _domains = field_validator("search_domain", "forced_domain")(validate_domain)


class DNSResult(DTO):
    action: Literal["allow", "block", "safesearch", "error"]
    answers: list[str]
    ttl_sec: Seconds
    report_domain: str | None
    reason: str
    error_code: Literal["UPSTREAM_TIMEOUT", "UNCLASSIFIED", "BAD_QUERY", "NOT_IMPLEMENTED"] | None = None
    _domain = field_validator("report_domain")(lambda v: validate_domain(v) if v is not None else v)


class PathRule(DTO):
    """Mở rộng tùy chọn; path là cấu hình lọc, không phải activity telemetry."""
    domain: str
    path_prefix: str = Field(pattern=r"^/[^?#\r\n]*$")
    action: Literal["allow", "block"]
    reason: str = Field(min_length=1, max_length=240)
    _domain = field_validator("domain")(validate_domain)


class ProxyConfig(Envelope):
    enabled: bool = False
    rules: list[PathRule] = Field(default_factory=list)


class ProxyDecision(DTO):
    action: Literal["allow", "block", "error"]
    reason: str
    error_code: str | None = None
