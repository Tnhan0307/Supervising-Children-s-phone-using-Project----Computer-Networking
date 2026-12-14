# Checklist triển khai

Tất cả ô trống là việc chưa hoàn thành. Trạng thái ban đầu và các điều kiện nghiệm thu cần xem cùng phần cập nhật N3 cuối file; kết quả kiểm tra ở, xem [VERIFICATION](docs/VERIFICATION.md).

| Owner | Việc | Phụ thuộc | Điều kiện hoàn thành |
|---|---|---|---|
| Cả nhóm | Review D01-D14, API/IPC và file ownership | Đọc docs | Ghi quyết định thực, sửa schema+examples đồng bộ |
| N1 | Models SQLAlchemy, migration, WAL, session scoped | ERD | Retry concurrent không sai unique/FK; DB init có migration |
| N1 | Parent/child-view auth, CSRF, session/logout, rate limit | DB | Test sai password/lockout/IDOR; cookie chuẩn; child chỉ đúng child |
| N1 | Enroll, refresh rotation, revoke, TLS/pinning, AES-GCM/DPAPI | Auth/DB | Token 900s, mã600s, không hardcode; lỗi pin/revoke fail rõ |
| N1 | Policy version/HMAC/key lifecycle, heartbeat/WSS, ACK | Auth/DB | <=60s policy, <5s lệnh; replay không cộng giờ lặp |
| N1 | Event ingestion, audit, 90 ngày, deletion job | DB/generation | Unique event, partial receipt, offline purge không tái tạo dữ liệu |
| N1 | DNS core, SafeSearch, exempt list, PSL | Policy/data N3 | >=95% bộ50, 0 false positive bộ20; nslookup và browser |
| N2 | Clock/quota/idle/schedule và crash recovery | Policy interfaces | ±30s/giờ, idle300s, lùi giờ3h không tăng quota |
| N2 | App identity/blocking, warning/grace/lock | Tray interface | Hash nhận ra app đổi tên; 10/5/1 phút, grace60s; lý do+actor |
| N2 | Service/ACL/IPC/offline/command ledger | DNS N1, tray N3 | Cache/outbox bền vững; UI không visible thì dừng và cleanup |
| N3 | Dashboard, child-view, forms, requests, audit | API N1 | Mobile, feedback pending/error, dữ liệu child/parent thống nhất |
| N3 | Aggregation/router reports | ScopedSession N1 | Query scoped trước aggregate, duration không đếm lặp, miền theo count |
| N3 | Tray PySide6 và pipe client | IPC N2 | Icon+startup notice, minh bạch, remaining, warning, child requests |
| N3 | Dataset 200 classification +60 test, subset50 và20 giáo dục | data/README.md | Có nguồn/review; miễn chặn được xác minh, dữ liệu an toàn |
| Cả nhóm | >=15 unit +5 integration nghiệm thu, M1-M6 | Nghiệp vụ | Kết quả thật, >=30 mẫu/phép đo, ảnh kết quả |
| N1/N2/N3 | Báo cáo từng phần -> N3 ghép | Kết quả thực | BaoCao.docx20-30 trang, kỹ thuật PDF, đủ docs riêng |
| N1/N2/N3 | Kịch bản -> quay -> dựng | Bản chạy ổn | video.mp4 5-7 phút, tiếng Việt, không lộ secrets |

## Mục nâng cao, giữ phân loại của đề

| Mức | Mục | Owner | Phụ thuộc và điều kiện |
|---|---|---|---|
| Nên có | Ngân sách theo nhóm ứng dụng | N2 +N3 | Quota nền ổn; hai bộ đếm độc lập |
| Nên có | DoH canary/endpoints và DNS thủ công | N1 +N2 | DNS cơ bản; thử thực và ghi giới hạn |
| Nên có | Export report CSV/PDF | N3 | Reports scoped đã đúng |
| Nên có | Gỡ cài hợp pháp | N2 +N1 | Auth và revoke, cleanup có log |
| Có thì tốt | Thưởng giờ theo nhiệm vụ | N3 +N1/N2 | Request/command ledger chống cộng lặp |
| Có thì tốt | Nghỉ mắt 20-20-20 | N3 | Tray notification |
| Có thì tốt | Phụ huynh tạm nghỉ 2h | N1 +N2/N3 | Command/expiry/audit, không áp lệnh lặp |
| Điểm cộng F5 | TOTP | N1 | Auth nền, recovery codes cần thiết kế riêng |
| Có thì tốt | HTTP/HTTPS path proxy | N1 chính, N2 lifecycle, N3 UI/demo | [PROXY_EXTENSION](docs/PROXY_EXTENSION.md), chỉ bật sau review và lab consent |

Các mục nâng cao chưa có nghiệp vụ trong khung. Proxy có interface/DTO và route cấu hình dự phòng; phát hành cấu hình tới agent và CA lifecycle vẫn cần chốt.

## Cập nhật N3 ngày 10/12/2026

Đã có implementation web/tray UI/client/reporting, app preview riêng, CSV và in PDF, test logic/contract và tài liệu PERSON3. Các hàng N3 phía trên còn điều kiện ghép live; không đánh dấu hoàn tất nghiệm thu toàn hệ thống.

N1/N2 cần ưu tiên adapter ScopedSession.read_activity, auth/session, các route UI, chuyển reason, native pipe/service và ACK. Dataset246/60/50/20 có fixture, còn review nội dung/exempt list/PSL và đo thật. Proxy/WFP chưa triển khai, giữ đúng owner/phần thưởng.
