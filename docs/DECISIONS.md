# Quyết định đề xuất và điểm cần review

Mọi dòng dưới đây là đề xuất của bộ khung, chưa ghi nhận nhóm duyệt. Các yêu cầu gốc được dẫn theo trang trong [traceability](REQUIREMENTS_TRACEABILITY.md).

| ID | Đề xuất | Lý do, giới hạn, việc xác nhận |
|---|---|---|
| D01 | Python 3.11+, FastAPI, SQLAlchemy 2, SQLite WAL, Uvicorn; web Jinja2 + HTMX tự host | Bám đề và giảm build frontend. N3 tự chọn UI chi tiết; chưa có trang HTML hoàn chỉnh |
| D02 | Tray PySide6 ở user session; service pywin32 LocalSystem; named pipe per session | N2 kiểm tra SID/session từ OS và DACL tường minh. N3 xác minh server pipe, giữ UI hiển thị. Windows adapter chưa làm |
| D03 | API `/api/v1`, payload envelope `schema_version=1.0` | Event activity 7 trường được lồng bên trong envelope, không thêm metadata vào event. Thay field/enum cần review cả ba |
| D04 | Policy offline hợp lệ tối đa 7 ngày, tới expires_at chuyển fail-open | Ưu tiên trẻ lưu bài và truy cập tài nguyên thiết yếu khi server hỏng dài ngày. Vẫn hiển thị trạng thái hết hạn. N2 hoàn nguyên DNS/proxy về cấu hình đã lưu, dừng cưỡng chế; không cam kết chống bypass. N1 cấp policy expiry tương ứng. Nhóm xác nhận 7 ngày |
| D05 | JCS RFC8785 + HMAC-SHA256, key_version, khóa riêng mỗi thiết bị | Payload đầy đủ gồm device_id/version/time/key_version; không ký JSON tùy ý. Khóa dùng để kiểm tra HMAC phải được cấp qua TLS và bảo vệ DPAPI/ACL. Giới hạn admin chiếm máy có thể lấy khóa, cần nêu khi vấn đáp |
| D06 | Event duration chỉ ở app_stop, domain chỉ đếm truy vấn | Đếm active foreground app theo đoạn không chồng lắp; locked/idle loại khỏi đoạn. Không suy ra thời lượng web từ DNS. Tổng quota theo heartbeat là trạng thái, không cộng vào reports. Nhóm cần xác nhận cách trình bày top miền |
| D07 | Child-view xem nội dung thay đổi luật, che IP nguồn bằng chuỗi `[redacted]` | Audit gốc vẫn giữ IP theo đề. Cùng thay đổi, actor, thời điểm, before/after. Cần nhóm xác nhận cách áp dụng NT5 cho IP của phụ huynh |
| D08 | Child-view web có mã cấp riêng do parent tạo, một lần, 8 ký tự/600s | Namespace và storage tách mã enroll device. ParentSession schema hỗ trợ role child-view; quyền bị giới hạn một child. Không đưa device bearer token cho trình duyệt |
| D09 | UTC timestamp tới giây, IANA timezone trong policy, lịch Mon-Sun 7x48 | Monotonic để cộng quota. Ngày được xác định từ anchor server UTC; không tự reset từ đồng hồ có thể bị sửa. Mất nguồn/reboot cần restore anchor và used budget từ disk |
| D10 | Mục thưởng chọn proxy HTTP/HTTPS bằng adapter mitmproxy, tắt mặc định | N1 làm chính, N2 tích hợp, N3 UI/demo. Dành interface riêng; chưa có endpoint phát config đã ký tới device. Sau phần bắt buộc mới chốt signed envelope/versioning và cách cài/gỡ CA lab. WFP giữ trong bảng so sánh M2, không có implementation song song |
| D11 | 60 miền test theo tổng phụ lục, đánh dấu thêm bộ 50 và 20 giáo dục | Giải quyết trang 7 yêu cầu 50 và phụ lục trang 12 tổng 60. Không dùng chỉ 3 dòng sample làm dữ liệu nghiệm thu |
| D12 | Socket UI presence mỗi 2s, timeout 6s; khởi động chờ tray tối đa 10s | N2/N3 cần kiểm tra thực tế máy lab. Trước khi tray xác minh visible thì enforcer chưa bật. Mất UI dừng agent gồm DNS listener và rollback, có watchdog/SCM phối hợp tránh vòng restart ẩn |
| D13 | Session parent và child-view 12h, refresh device 30 ngày với rotation | 12h/900s access theo đề, refresh 30 ngày là lựa chọn nhóm cần review. Khóa tạm 900s sau 5 lần sai; scrypt hoặc Argon2id, mật khẩu >=10 ký tự |
| D14 | Hai GET reports/audit dùng reader cookie hoặc device bearer được map child-view | Cho tray đọc cùng dữ liệu qua service IPC. N1 lọc đúng child từ token trước khi cấp ScopedSession; role device không được dùng reader để gọi mutation/auth session |

## Các điểm phải xác nhận trước nghiệm thu

- Danh sách miễn chặn cụ thể gồm cổng trường, dịch vụ 111, dịch vụ khẩn cấp phải có nguồn xác minh, lưu version và kiểm thử. Chưa có danh sách thật trong khung.
- Windows LockWorkStation có thể hạn chế thao tác truy cập tài nguyên thiết yếu. Nhóm phải thử NT6 và cách duy trì đường truy cập cần thiết trước khi công bố đáp ứng. Chưa xác minh khả năng gọi khẩn cấp trên thiết bị lab.
- Nghị định 13/2023 được đề viện dẫn; luật hiện hành và căn cứ áp dụng chưa được kiểm chứng trong khung. Nhóm bổ sung nguồn pháp lý khi viết báo cáo.
- Mục "ghi sự kiện chỉnh đồng hồ/gỡ ứng dụng" trong mô tả không có enum tương ứng ở F3. Đề xuất ghi trong log kỹ thuật cục bộ tối thiểu, không thêm activity enum. Cần hỏi giảng viên nếu yêu cầu upload loại sự kiện mới.
- Máy sạch cài dưới 15 phút, 15 unit/5 integration, 30 mẫu mỗi phép đo và video 5-7 phút là mục tiêu cuối. Khung chưa đạt nghiệm thu sản phẩm.

## Quyết định hiện thực N3 ngày 10/12/2026

- D15: Jinja2 + JavaScript ES modules thay đề xuất HTMX ban đầu. Không npm build; UI dùng JSON DTO cùng origin, backend auth/DB N1 giữ nguyên ownership.
- D16: Nền kem, chữ đen Segoe UI Semibold/Bold, burgundy #800020; nút nổi có cạnh/bóng theo phản hồi người dùng. Sidebar216→68px, localStorage chỉ lưu preference. Motion tôn trọng reduced-motion.
- D17: ScopedSession trả ReportSource có timezone/events để N3 tổng hợp độc lập. N1 authorize trước query và lấy đoạn giao range. Chống replay/conflict và cắt overlap per device, tổng nhiều máy là device usage.
- D18: Preview một process tách khỏi server live; tray demo gọi API preview chung để tránh hai JSON store ghi đè nhau. Pending command/purge không được diễn giải thành ACK.
- D19: reason của trẻ optional ở wire DTO v1 để đọc bản cũ; UI mới bắt buộc 1–500 ký tự. response_reason thuộc người phản hồi. N1/N2 cần review storage/protocol trước tích hợp.

Hướng dẫn học được lưu trong [CODE_GUIDE](PERSON3_CODE_GUIDE.md); các quyết định trên chưa đại diện việc cả nhóm đã review hoặc nghiệm thu live.
