# Threat model dự kiến

Assets gồm credentials, policy keys, cache/outbox, báo cáo trẻ, ACL và quyền điều khiển. Trust boundaries gồm browser-server, agent-server, child tray-SYSTEM service, DNS-upstream và local disk. Attacker gồm trẻ có tài khoản standard, mạng LAN, parent khác, người có admin local và người lạm dụng ứng dụng để theo dõi người lớn. Local admin compromise là giới hạn phải trình bày, không rootkit/chống gỡ kiểu mã độc.

| ID | STRIDE | Kịch bản | Biện pháp dự kiến / owner | Test cần có | Trạng thái |
|---|---|---|---|---|---|
| T01 | Spoofing | Giả server/agent trên LAN | TLS1.2+, pin, short token / N1/N2 | Wrong pin, revoked token | Chưa làm |
| T02 | Tampering | Trẻ sửa policy/cache hoặc rollback version | HMAC/version/ACL/DPAPI / N1/N2 | Tamper payload, key/version sai | Canonical bytes khung |
| T03 | Repudiation | Parent phủ nhận đổi luật | Audit atomic actor/ts/IP/before/after / N1 | Mutation rollback audit | Chưa làm |
| T04 | Information disclosure | Parent khác đoán child_id (IDOR) | Query scope trước aggregate / N1/N3 | Hai family không đọc chéo | Dependency khung fail501 |
| T05 | Denial of service | Flood login/enroll/DNS/IPC | IP rate limit, TTL, frame64KiB, timeout / N1/N2 | Flood có giới hạn tài nguyên | Chưa làm |
| T06 | Elevation of privilege | Child gọi localhost/pipe để unlock | DACL+OS SID/session, method allowlist / N2/N3 | Sai SID/session, method lạ | DTO method allowlist; OS chưa làm |
| T07 | Tampering | Child đổi giờ/restart để tăng quota | Monotonic+server anchor+persistent ledger / N2 | Lùi3h, reboot/crash | Chưa làm |
| T08 | Information disclosure | Lạm dụng thành stalkerware theo dõi người lớn | Tray visible bắt buộc, consent, tự dừng khi UI mất, data minimisation / cả nhóm | UI crash, hidden startup, review log | Thiết kế; event field validation có |
| T09 | Tampering | Replay event/command hoặc dữ liệu đã xóa | Unique ID, digest, generation barrier / N1/N2 | Retry/concurrency/offline purge | Contract |
| T10 | Information disclosure | Proxy thưởng lưu URL/body hoặc lộ CA key | Tắt flow capture/log, scope lab, key DPAPI, cleanup / N1/N2 | Inspect output/log, stop/uninstall | Mục thưởng chưa làm |

## Checklist lấy chủ đề từ ASVS

Nhóm cần chốt phiên bản ASVS và mapping requirement ID khi viết báo cáo. Các ô dưới đây là kế hoạch kiểm tra, chưa phải kết quả tuân thủ tiêu chuẩn.

- [ ] Auth password hashing, lockout/rate limit, refresh reuse, revoke.
- [ ] Session expiration/logout, cookie flags, CSRF/Origin, same-origin CORS.
- [ ] Access control query-scoped theo actor/child/device và role.
- [ ] Input validation, DTO extra-forbid, bounded lists/frame size, lỗi không phản chiếu secret.
- [ ] Crypto/TLS/pinning, AES-GCM nonce, key generation/rotation/storage ngoài source.
- [ ] Logging/audit có mục đích, data retention, không log URL/body/token.
- [ ] Secure configuration, Windows privilege separation, explicit IPC DACL.
- [ ] Error handling, offline state/retry/idempotency, không báo fake success.

Validation khung không thay các test security trên DB/Windows thực. Chỉ ghi đã triển khai sau khi có code và bằng chứng.
