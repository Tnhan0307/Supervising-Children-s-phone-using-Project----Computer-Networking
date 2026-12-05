# Quyền riêng tư - thiết kế dự kiến

Các kiểm soát dưới đây chưa được triển khai ngoài validation DTO. Chỉ thử trên lab có đồng ý, có tray và màn hình minh bạch. Không thu nội dung gõ, tin nhắn, tài liệu, ảnh chụp màn hình, tiêu đề cửa sổ, URL đầy đủ hay gửi telemetry sang bên thứ ba. Đề xuất không thu tên thật/tuổi chính xác, display_name là biệt danh.

| Dữ liệu | Mục đích | Lưu tối đa dự kiến | Ai xem / bảo vệ |
|---|---|---|---|
| ActivityEvent.ts | Thống kê theo ngày, đối chiếu policy | 90 ngày | Parent sở hữu, child tương ứng; admin theo scope/audit |
| device_id | Gắn hoạt động đúng máy | Event90ngày; cấu hình tới xóa/revoke | Cùng scope; UUID |
| child_id | Gắn hoạt động đúng trẻ | Event90ngày; cấu hình tới xóa | Parent/child scoped |
| type | Phân biệt9loại sự kiện | 90 ngày | Parent/child scoped |
| subject | Basename exe hoặc registrable domain, hệ thống null | 90 ngày | Parent/child scoped |
| duration_sec | Active foreground time, chỉ app_stop | 90 ngày | Parent/child scoped |
| policy_id | Giải thích luật tại thời điểm sự kiện | Event90ngày; policy version tối thiểu cần đối chiếu | Parent/child scoped |
| event_id/batch_id/digest | Retry chống trùng, metadata envelope | Cùng event90ngày, sau đó giữ tombstone thế hệ | Nội bộ server/service; không thêm telemetry |
| policy/quota/schedule/rule/reason/set_by | Thực thi và giải thích luật | Đến xóa; lịch sử audit tối đa90ngày | Parent sửa, child xem nội dung luật |
| username/password hash | Xác thực parent | Đến xóa tài khoản | Parent quản lý; chỉ hash scrypt/Argon2id |
| session ID/CSRF | Phiên web và chống giả yêu cầu | 12h hoặc logout | Cookie HttpOnly và server; không log |
| device token hash/rotation family | Auth/revoke | Access900s, refresh đề xuất30ngày | Server/service, secret local DPAPI |
| fingerprint_sha256 | Ghép thiết bị | Đến revoke/xóa; nhóm cần review tính cần thiết | Nội bộ enroll, không gửi raw hardware ID |
| Enrollment/view-code digest và consent timestamp | Ghép một lần, chứng minh thao tác parent | Code600s; consent tới revoke/xóa | Parent và server scoped |
| display_name child/device | Nhận diện bằng biệt danh | Đến xóa | Parent/child tương ứng |
| request kind/seconds/domain/decision/reason | Trẻ có tiếng nói và nhận phản hồi | 90 ngày hoặc xóa trước | Parent/child scoped; không free-text riêng tư |
| audit actor/ts/IP/before/after | Giải thích thay đổi và truy trách nhiệm | 90 ngày, xóa theo job child | Parent xem; child xem bản che IP theo D07 |
| command ID/status/result | Giao lệnh một lần | Đề xuất90ngày, purge ledger khi xóa generation | Nội bộ server/service; parent xem trạng thái |
| purge_generation/deletion_id/device ACK | Ngăn replay dữ liệu đã xóa | Tới mọi device cleanup/revoke và token hết hạn | Server/service; parent thấy pending/completed |
| Raw DNS qname | Phân giải và match rule | Chỉ RAM lúc truy vấn; DNS cache theo TTL | DNS core local; persist dùng PSL domain |
| IPC request_id/OS SID/session binding | Xác thực và correlation | RAM tới timeout/session end; request IDs theo vòng đời yêu cầu | Service/tray, không báo cáo SID |
| Optional proxy host/path | Quyết định allow/block | Chỉ RAM lúc request | Proxy local, không log/flow/body capture |
| Path rule cấu hình | Parent định nghĩa phần trang được phép | Đến xóa config; lịch sử audit90ngày | Parent sửa, child được giải thích |

N1/N2 phải lập bản đồ trường nhạy cảm -> AES-GCM ở server hoặc DPAPI local, nonce/key rotation và khóa ngoài source trước khi release. Không lấy bảng này làm chứng nhận đã mã hóa. Audit đăng nhập hệ thống tách activity của child, chỉ lưu mã lỗi/ts/IP cần rate limit với retention ngắn do nhóm chốt, không chứa request body.

Job xóa phải báo pending khi agent offline, chặn thế hệ cũ trước upload, sau ACK mới completed. Màn hình giải thích trạng thái này. Tác vụ purge90ngày chạy hằng ngày theo UTC, kiểm thử trên dữ liệu giả có ts cũ. Log kỹ thuật cần allowlist field và hạn lưu; không bật access log chứa query URL.

Nguồn pháp lý hiện hành, consent flow và danh sách exempt chưa xác minh trong khung. Nhóm tự bổ sung nguồn và kiểm thử. Xem [bản cho trẻ](PRIVACY_CHILD.md).
