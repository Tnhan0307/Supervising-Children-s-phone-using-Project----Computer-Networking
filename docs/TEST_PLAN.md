# Kế hoạch kiểm thử

## Test khung đang có

Chạy `python -m pytest -q`. Kiểm tra schema/event enum/field, schedule/category, UTC, IPC method/outcome, request/command shape, canonical signature fixture, app/OpenAPI/samples và dependency boundary fail rõ trước report aggregation. Fakes chỉ trong tests. Kết quả chính xác trong [VERIFICATION](VERIFICATION.md).

## Mục tiêu sản phẩm cuối

Ít nhất15 unit test nghiệp vụ và5 kịch bản tích hợp, có ảnh kết quả. Các test contract khung không tự chứng minh 15 unit nghiệp vụ hoặc5 integration cuối đã hoàn thành.

| Chủ trì | Kịch bản tích hợp phải viết | Điểm lỗi bắt buộc |
|---|---|---|
| N1 | I1 enroll/auth/policy/command | Code expiry/use-once, refresh/revoke, wrong owner, hai kênh cùng command_id, ACK/crash |
| N1 | I2 DNS/SafeSearch/classification | >=95% subset50,0FP subset20edu, subdomain boundary, UDP/TCP/A/AAAA, upstream timeout, exempt |
| N2 | I3 quota/schedule/clock/UI | Idle/locked, quota3phút, lịch<=5s, warn10/5/1, grace60, lùi3h/reboot, tray crash dừng |
| N2 | I4 process/offline/fault/purge | Đổi tên vẫn hash-match, giải thích, cache/outbox retry, partial receipts, server down, agent killed, deletion offline/replay |
| N3 | I5 dashboard/report/requests/privacy | Child/parent cùng report, IDOR2families, approve chỉ cộng một lần, audit, deletion pending,90ngày purge, mobile |

## Unit tests gợi ý theo phần

N1 ít nhất5 test cho enrollment consume, scope query, event digest/dedupe, policy signature/tamper và DNS match/SafeSearch. N2 ít nhất5 cho monotonic, idle boundaries, command ledger/recovery, offline purge và UI watchdog. N3 ít nhất5 cho aggregation dedupe/timezone, top10, role-view UI, request errors và tray payload. Tách case lỗi/retry/concurrency khi code được hiện thực, không thêm assert rỗng để đủ số.

## Windows lab và phép đo

Chạy tài khoản child standard và admin riêng trên Windows10/11x64 sạch, ghi OS/Python/config/commit. Thử ACL/pipe SID-session, startup/logoff/reboot, cert mismatch, DNS rollback, cleanup uninstall. Dùng VM có đồng ý và snapshot. Khung chưa chạy các thao tác này.

M4 cần >=30 mẫu cho mỗi phép đo CPU/RAM idle/peak, DNS latency có/không agent, policy latency. Ghi phương pháp, workload, thời gian warmup, đơn vị, raw samples, cách tính p50/p95. File [mẫu raw](../tests/fixtures/measurement_template.csv) chỉ có header, không có số đo. Không lấy thời gian fake transport hoặc health API làm benchmark agent.

## Acceptance gate trước nộp

- [ ] Cài trên máy sạch theo README trong15phút có bằng chứng.
- [ ]15unit +5integration nghiệp vụ chạy thật, ảnh kết quả.
- [ ] M1-M6 đủ bảng/ảnh/số đo, M3>=7bypass (đề xuất thử đủ9mục liệt kê).
- [ ] PRIVACY/threat/AI_USAGE khớp code và phần đã kiểm chứng.
- [ ] Báo cáo20-30trang, phụ lụcPDF, video5-7phút tiếng Việt.
- [ ] Phần điểm thưởng chỉ nhận đạt khi có code/test/demo và giới hạn rõ.
