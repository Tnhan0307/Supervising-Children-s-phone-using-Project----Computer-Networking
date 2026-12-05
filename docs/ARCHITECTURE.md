# Kiến trúc dự kiến

## Thành phần và triển khai

```mermaid
flowchart LR
  Parent[Web phụ huynh N3] -->|HTTPS cookie + CSRF| API[FastAPI N1]
  Child[Web trẻ N3] -->|child-view scoped session| API
  API --> Reports[Reporting N3]
  Reports --> Scope[ScopedSession N1]
  API --> DB[(SQLite WAL N1)]
  Scope --> DB
  Service[Windows Service SYSTEM N2] <-->|HTTPS pinned / heartbeat / WSS| API
  Tray[Tray user session N3] <-->|Named pipe authenticated SID/session| Service
  Service --> Cache[(ProgramData cache + outbox N2)]
  Service --> DNS[DNS core N1 / lifecycle N2]
  Browser[Browser lab] -->|127.0.0.1:53 qua resolver| DNS
  DNS --> Upstream[DNS upstream đã cấu hình]
  Browser -. optional .-> Proxy[HTTP/HTTPS proxy N1]
```

Server và service khác process, có thể khác máy LAN. SQLite server chỉ được server mở; cache riêng chỉ service ghi dưới ACL. UI chỉ gọi API/IPC. Khi import module không khởi tạo socket, DB, SCM hay thay cấu hình máy.

## ERD đề xuất cho N1

```mermaid
erDiagram
  PARENT ||--o{ CHILD : owns
  CHILD ||--o{ DEVICE : uses
  PARENT ||--o{ SESSION : authenticates
  CHILD ||--o{ POLICY : versions
  DEVICE ||--o{ DEVICE_TOKEN : rotates
  DEVICE ||--o{ COMMAND : receives
  DEVICE ||--o{ EVENT_ENVELOPE : sends
  EVENT_ENVELOPE ||--|| ACTIVITY_EVENT : wraps
  CHILD ||--o{ CHILD_REQUEST : submits
  CHILD ||--o{ AUDIT : records
  CHILD ||--o{ DELETION_JOB : purges
  DELETION_JOB ||--o{ DELETION_ACK : awaits
```

## Invariant dữ liệu phải hiện thực

N1 sở hữu mọi migration. `child.parent_id`, `device.child_id` là FK bắt buộc. Query theo scope principal ngay trong WHERE/join trước khi trả kết quả cho N3. Child-view chỉ truy vấn child_ids được cấp; admin không tự động được đọc mọi hoạt động, cần quyền scope rõ và audit.

Unique `(device_id, event_id)`, `(device_id, command_id)`, `(parent_id, idempotency_key, operation)`, `(child_id, version)`. Lưu payload digest cho idempotency key, body khác cùng key trả 409. Mã enroll và view-code có namespace, expiry, consumed_at và digest; tiêu thụ trong transaction. Refresh token chỉ lưu hash và rotation family; reuse thu hồi family.

Event transport metadata tách bảng activity 7 trường. Event commit và tăng aggregate cùng transaction. Hoặc report tính từ events đã dedupe; không vừa cộng bảng aggregate vừa cộng lần nữa từ events. SQLite WAL, busy timeout và transaction/unique constraints xử lý concurrent retry; cần test thực.

Command dự định, kết quả và ACK tồn tại bền vững. Request approval tạo đúng một command; quyết định lặp không tạo cộng giờ lặp. Deletion tăng generation và khóa ingestion trước khi purge, có pending devices và tombstone chống upload dữ liệu cũ.

## Luồng dữ liệu

1. Parent tạo child và mã ghép có expiry. Agent enroll được device_id/token, policy và trạng thái purge.
2. Agent heartbeat mỗi 60s, lấy policy mới và commands. WSS chuyển command gấp dùng cùng command_id.
3. Service xác minh policy, lưu cache, chuyển trạng thái sang tray, áp luật sau khi tray hiện hữu.
4. Usage event vào outbox transaction; gửi batch; chỉ bỏ event sau receipt accepted/duplicate hoặc reject vĩnh viễn đã hiện lỗi tối thiểu.
5. Report N3 dùng scoped session của N1. Child-view và parent dùng cùng dữ liệu, trình bày phù hợp tuổi.

Luồng command, HMAC, purge và IPC được đặc tả tại [API_CONTRACTS](API_CONTRACTS.md). Đây là kiến trúc, schema SQLAlchemy và migration vẫn chờ N1 hiện thực.
