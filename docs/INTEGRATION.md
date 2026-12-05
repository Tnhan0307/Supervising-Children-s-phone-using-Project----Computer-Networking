# Phát triển song song và ghép hệ thống

## Quy trình

1. Mỗi người tạo branch `codex/server-dns`, `codex/agent-windows`, `codex/dashboard-reports` hoặc tên nhóm thống nhất. Bộ khung chưa tự tạo branch/commit/push.
2. Chạy pytest và export_contracts sau thay đổi. Chỉ sửa file phần mình, thay shared cần review chủ phần gọi interface.
3. N1 đưa session/auth facade và sample payload trước DB thực; N3 dùng `tests/fakes.py` trong test, giữ dependency override ở test. N2 dùng fake clock/transport để hiện thực state machine trước OS adapter.
4. Ghép đường dọc nhỏ trước: parent đổi luật -> policy -> N2 state -> IPC tray -> event -> report. Sau đó auth/TLS thật, offline/purge, lab admin.
5. Ghép DNS core của N1 vào lifecycle N2 bằng interface, giữ một DNS implementation. Tương tự proxy mở rộng tách lifecycle khỏi filtering core.

## Fake adapters

`FakeClock.advance()` do test điều khiển. `FakeTransport` trả queue response định sẵn. `FakeEnforcer` chỉ ghi nhận lời gọi trong RAM. Không fake ACL, pinning, DNS hoặc OS lock rồi tuyên bố bảo mật/benchmark đạt. Chỉ import fakes từ tests; app thật không có dev bypass hay fake-success mode.

N3 có thể override `get_scoped_session` trong test bằng fake ScopedSession. Principal test được tạo rõ trong fixture. N1 phải kiểm tra boundary thật với DB/auth khi hiện thực, test dependency của khung không chứng minh IDOR đã được chống.

## Một buổi ghép cần chuẩn bị

| Người | Cung cấp |
|---|---|
| N1 | Hợp đồng session scoped, SignedPolicy, receipts, DNS result; cấu hình TLS lab sau này |
| N2 | Agent trạng thái, OS adapter tách biệt, IPC server và cleanup plan |
| N3 | UI pending/error, IPC client, report aggregation và fixtures |

Khi một chức năng chưa làm, trả 501 hoặc NotImplementedError với owner. Khi apply chưa ACK, UI hiển thị đang chờ; không đổi thành đã khóa/đã áp dụng chỉ vì HTTP gửi lệnh thành công.

## Kiểm tra Windows lab sau này

Chỉ trên máy/VM đã đồng ý, snapshot trước khi thay DNS/ACL/service/certificate. N2 viết cài/gỡ và khôi phục cấu hình cũ, thử account child không admin, reboot/logoff/UI crash. DNS không có upstream về chính listener. Khi UI mất, có cách hoàn nguyên DNS/proxy để không làm hỏng mạng. Không có lệnh thay cấu hình thật trong bộ khung.

HTMX được phục vụ local khi UI hiện thực, tránh analytics/CDN nhận metadata của trẻ. App skeleton hiện chỉ API và docs, chưa có trang web hoàn chỉnh.
