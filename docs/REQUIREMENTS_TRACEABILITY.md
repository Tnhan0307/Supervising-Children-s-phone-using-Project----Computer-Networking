# Đối chiếu yêu cầu với đề 12 trang

Nguồn nhóm cung cấp là `DoAn_UD_QL_SD_PC_TreEm.pdf`. Trang tính từ1. Bắt buộc, nên có và có thì tốt giữ đúng nhãn trong đề. `Khung` nghĩa đã có contract hoặc stub, chưa có tính năng. Mọi kiểm thử nghiệm thu trong bảng đang là kế hoạch.

| ID / trang | Mức và yêu cầu | Module / owner | Kiểm thử hoặc demo dự kiến | Trạng thái |
|---|---|---|---|---|
| LO1 /2 | Client-server, giao thức | shared, server, agent / N1/N2 | Enroll-policy-event-report | Khung |
| LO2-3 /2 | DNS/process, phân tích bypass | agent/dns, windows / N1/N2 | M1-M3 | Chưa hiện thực |
| LO4-5 /2 | Privacy/security và pháp lý Việt Nam | docs, auth / cả nhóm | Threat model, nguồn luật cập nhật, quyết định code | Thiết kế, pháp lý chưa xác minh |
| LO6 /2 | Đo/test/vấn đáp cá nhân | tests/docs / cả nhóm | M4 và từng người giải thích code | Khung test |
| NT1 /2 | Tray luôn visible, notice startup, màn minh bạch | tray, runtime / N2/N3 | Startup, UI crash/logoff | Khung |
| NT2 /2 | Metadata tối thiểu | ActivityEvent / cả nhóm | Reject extra field, URL/title/body | Có validation khung |
| NT3 /2 | Xin thêm giờ/báo chặn nhầm và phản hồi | requests, IPC, UI / N1/N2/N3 | Request->decision->command | Khung |
| NT4 /2 | Lý do và người đặt luật khi chặn | Policy/AppRule/DomainRule/TrayStatus / cả nhóm | Block app/domain hiện reason+actor | Khung |
| NT5 /3 | Trẻ xem cùng report và audit thay đổi luật | reports/audit / N1/N3 | Scoped child-view, dữ liệu thống nhất | Khung, D07 cần review |
| NT6 /3 | Miễn chặn trường/111/khẩn cấp; lock không cản khẩn cấp | DNS/windows / N1/N2 | Exempt test thực + lock emergency | Chưa xác minh danh sách/OS |
| Cấm /3 | Không nội dung riêng tư, rootkit, ẩn, bên thứ ba, thử không đồng ý | toàn hệ thống / cả nhóm | Review imports/log/network và lab consent | Ràng buộc thiết kế |
| Kiến trúc /3-4 | Service SYSTEM, tray user, web mobile, SQLite WAL/cache ACL | server/agent/dashboard / cả nhóm | Deploy lab sạch | Khung |
| Lifecycle /4 | Mã8 ký tự/10phút; token; consent | enroll/auth / N1 | Expiry/use-once/concurrency | DTO/route |
| Lifecycle /4 | Heartbeat60s, GET policy khi version lệch | server/runtime / N1/N2 | Policy<=60s | DTO/route |
| Lifecycle /4 | WSS lệnh gấp<5s | commands/runtime / N1/N2 | Lock/unlock/add900s, duplicate ACK | Stub đóng1008 |
| Lifecycle /4-5 | Offline cache/outbox, idempotency, expiry decision | offline/server / N1/N2 | Mất mạng/replay/7ngày | Contract D04 |
| F1 /6 | Quota ngày thường/cuối tuần | Quota/runtime / N2/N3 | Quota3phút khóa đúng | DTO/stub |
| F1 /6 | Lịch7x48, cấm hiệu lực<=5s | Schedule/runtime / N2/N3 | Slot boundary | Validation khung |
| F1 /6 | Idle300s/locked không tính, ±30s/giờ | runtime/clock / N2 | Đồng hồ bấm tay | Chưa hiện thực |
| F1 /6 | Warn10/5/1phút +grace60s | runtime/tray / N2/N3 | D1 tự xây kịch bản | Chưa hiện thực |
| F1 /6 | Lùi giờ3h không tăng quota, ghi nhận | runtime / N2 | M6; enum thiếu cần xác nhận | Contract |
| F1 /6 | Nên có ngân sách nhóm app | runtime/UI / N2/N3 | Hai counter độc lập | TODO |
| F1 /6 | Có thì tốt thưởng giờ theo nhiệm vụ | requests/commands/UI / cả nhóm | Approve lặp không cộng lặp | TODO |
| F2 /6 | App allow/block tên+SHA256, kill+giải thích | windows/tray / N2/N3 | Đổi tên notepad->game vẫn nhận | DTO/stub |
| F2 /7 | DNS127.0.0.1:53, subdomain, >=95%/50, 0FP/20edu | DNS core/lifecycle / N1/N2 | Dataset và nslookup/browser | Stub |
| F2 /7 | 6 category, mặc định6-11, >=200 mục | data/policy / N1/N3 | Validate/count/review | Schema +3sample |
| F2 /7 | SafeSearch DNS | DNS / N1 | nslookup+browser | Stub |
| F2 /7 | Nên có DoH canary/endpoints/browser policy | DNS/windows / N1/N2 | Chrome DoH thực | TODO |
| F2 /7 | Nên có chống đổi DNS thủ công | windows / N2 | Đổi8.8.8.8, nêu giới hạn | TODO |
| F2 /7 | Có thì tốt HTTP/HTTPS path proxy hoặc WFP | path_proxy / N1, N2/N3 hỗ trợ | Path allow/block, TLS lab, cleanup | Interface tắt mặc định |
| Testdata /7,12 | Miền công khai/an toàn, không miền người lớn thật | data / N3 | Review nguồn trước lab | Sample trung tính |
| F3 /7 | Event đúng7field/9enum, subject tối thiểu | models/events / N1/N2 | Contract exact fields/enum/URL | Có validation |
| F3 /8 | Ngày/tuần, top10app/domain, blocked, requests | reporting/UI / N3 | Dedupe aggregate, parent-child match | DTO/stub |
| F3 /8 | Màn hôm nay cho trẻ | dashboard / N3 | Đọc dễ hiểu, minh họa | TODO |
| F3 /8 | 90ngày purge, xóa server+agent | server/offline / N1/N2 | Offline pending/ACK, stale replay | Contract |
| F3 /8 | PRIVACY bảng và bản trẻ | docs / N3 | Đối chiếu mọi trường | Khung tài liệu |
| F3 /8 | Nên có PDF/CSV | reports / N3 | Export scoped, nội dung khớp | TODO |
| F3 /8 | Có thì tốt nghỉ mắt20-20-20 | tray / N3 | Notification | TODO |
| F4 /8 | 1parent:nchild:mdevice | DB / N1 | FK/ownership/concurrency | ERD |
| F4 /8 | Policy<=60s, lệnh<=5s | server/agent / N1/N2 | >=30 mẫu latency | Contract |
| F4 /8 | Version+HMAC/chữ ký | shared/signing / N1/N2 | Canonical vector, tamper/downgrade | Canonical bytes khung |
| F4 /8 | Audit ai/giờ/IP/old/new, trẻ xem | audit / N1/N3 | Mutation và audit atomic | DTO/route |
| F4 /8 | Nên có gỡ hợp pháp | windows/auth / N2/N1 | Password+revoke+cleanup | Stub |
| F4 /8 | Có thì tốt parent pause2h có log | commands/UI / cả nhóm | Expiry/replay | TODO |
| F5 /8 | Argon2id/scrypt, >=10char, 5sai khóa15phút, IP rate limit; TOTP cộng | auth / N1 | Lockout/recovery | Password validator, auth chưa có |
| F5 /8 | Cookie HttpOnly/Secure/Lax,12h,CSRF,logout server | auth / N1 | Cookie/session mutation tests | Contract |
| F5 /9 | TLS1.2+, cert pinning | transport / N1/N2 | Wrong pin reject | Chưa hiện thực |
| F5 /9 | Access15phút+refresh, revoke/device binding | auth / N1 | Expiry/rotation/reuse | DTO/route |
| F5 /9 | AES-GCM, env/DPAPI, secret hash | DB/cache / N1/N2 | Key absent/reuse nonce/storage audit | Chưa hiện thực |
| F5 /9 | Parent/child-view/admin; query ownership | dependencies/DB / N1/N3 | IDOR thực với2families | Stub fail501 |
| F5 /9 | Child nonadmin; SYSTEM/Admin write ACL | windows / N2 | Windows real user matrix | Chưa hiện thực |
| F5 /9 | >=8STRIDE gồm child attacker/stalkerware, ASVS | docs / N1 | Review threat->test | 10threat khung |
| F5 /9 | Không tray thì agent dừng; legal scope | runtime/IPC / N2/N3 | UI crash, session switch | Contract |
| M1-M6 /10 | Đủ6mục, M3>=7bypass, M4>=30samples/phép | docs/evidence / N1/N2 | Wireshark, raw samples, fault recovery | Template chưa có số đo |
| Nộp /11 | agent/server/dashboard/tests/docs/demo,15unit+5integration | repo / cả nhóm | Cài Windows sạch<=15phút | Khung chưa nghiệm thu |
| Nộp /11 | BaoCao.docx20-30trang, kỹ thuậtPDF,PRIVACY/THREATMODEL/AI_USAGE | docs / cả nhóm | Review định dạng và nội dung thật | Markdown templates |
| Nộp /11 | Video5-7phút tiếng Việt, demo/video.mp4 | demo / N1/N2/N3 | Kịch bản->quay->dựng | Checklist |

## Khác biệt cách đếm dữ liệu

Trang7 cần bộ50 và20 miền giáo dục, phụ lục12 gồm20+10+8+7+5+10=60. Đề xuất tạo60 unique, đánh dấu subset50 và subset20 giáo dục, đồng thời có classification>=200 unique. Bộ20 giáo dục đều thuộc bộ50 để kiểm tra FP, có thể dùng chung mục trong classification. N3 phải ghi rõ subset nào dùng làm denominator >=95%, không gộp sample .test vào số miền công khai đã review.
