# Phân công và bàn giao

N1/N2/N3 là vị trí, nhóm điền tên và tỷ lệ đóng góp thực tế sau khi làm. Chưa có thành viên nào được ghi là đã duyệt thiết kế.

| Người | File ownership và phần code | Báo cáo | Video |
|---|---|---|---|
| N1 - Database/server/DNS | `server/` trừ reporting và reports router; `agent/dns.py`, `agent/path_proxy.py`; migrations, auth, đồng bộ, policy/signing, event dedupe, audit, purge | Kiến trúc, DB, đồng bộ/bảo mật; M1-M2; bypass mạng M3; THREATMODEL | Viết kịch bản, tài khoản/dữ liệu demo, hướng dẫn server/DNS |
| N2 - Agent Windows | `agent/` trừ DNS/proxy core; service, quota/idle/time, lock/app, offline, ACL, recovery, IPC server; tích hợp lifecycle DNS/proxy | Agent/cài đặt, M4-M6; bypass Windows M3; lấy số đo với N1 | Quay màn hình và thuyết minh toàn video theo kịch bản |
| N3 - Dashboard/UI/reporting | `dashboard/`, `server/reporting.py`, `server/routes/reports.py`, `data/`; report aggregation, child-view, tray client | Hướng dẫn, PRIVACY và bản trẻ; ghép báo cáo chính từ nội dung hoàn chỉnh của N1/N2 | Dựng/cắt/phụ đề, xuất video 5-7 phút |

## Ranh giới chung

- N1 sở hữu DB schema/migration và quyền truy cập. N3 dùng ScopedSession/auth dependency, không tạo DB/session/auth thứ hai.
- N3 sở hữu tray UI, N2 sở hữu service + IPC server. `shared/models.py` định nghĩa IPC duy nhất.
- N1 sở hữu DNS và tùy chọn proxy HTTP/HTTPS. N2 sở hữu process lifecycle/config/rollback trên Windows. DNS proxy bắt buộc khác proxy path HTTP/HTTPS điểm thưởng.
- `shared/` thay đổi do người cần tính năng đề xuất, hai chủ phần liên quan review trước merge. Giữ API/version/fixtures đồng bộ bằng exporter và test.
- Mỗi người viết test và nội dung báo cáo của phần mình, kèm ảnh/số đo thật. N3 tổng hợp bố cục, không tự suy đoán nội dung kỹ thuật còn thiếu.
- Mỗi người ghi công cụ AI, file được hỗ trợ, phần tự kiểm chứng. Tỷ lệ đóng góp dựa công việc thực tế và lịch sử commit.

## Bàn giao đầu tiên

| Người | Việc bắt đầu | Điều kiện bàn giao |
|---|---|---|
| N1 | DB/session/auth và enroll; DNS core trên fake resolver | Auth và query ownership có test âm, enroll một lần, sample SignedPolicy hợp lệ, resolver chưa cần admin |
| N2 | Clock/usage state và IPC dispatch trên fake | Tick không dựa wall clock, UI mất thì dừng, outbox/command ledger/purge có test crash/retry |
| N3 | Report aggregation với scoped fake; trang và tray gọi fake transport | Không cần service/admin; trạng thái pending/error hiện rõ; không có UI giả báo đã chặn |

## Kế hoạch đến 24/12/2026

| Hạn nội bộ | Bàn giao |
|---|---|
| 06/12 | Review hợp đồng, điền tên, chốt branches và sample payload; cần xác nhận giờ nộp từ lớp |
| 09/12 | Web đổi luật -> agent nhận -> lý do hiển thị -> event về report |
| 16/12 | Chức năng bắt buộc chạy được, tài liệu/test làm song song |
| 18-19/12 | Rà tiến độ, chỉ nhận thêm proxy khi phần còn lại và hồ sơ đủ ổn |
| 20/12 | Test tích hợp, số đo thật, bản nháp báo cáo; cài trên Windows sạch |
| 21-22/12 | N1 kịch bản; N2 quay/thuyết minh; N3 dựng; cả nhóm tập vấn đáp |
| 23/12 | Chốt source, README, DOCX/PDF, bằng chứng và video |
| 24/12 | Nộp theo kênh lớp thông báo |

## Tiến độ N3 ngày 10/12/2026

Dashboard/reporting, preview, UI tray/client và tài liệu học đã có source. N1/N2 cần nối live theo [RUNBOOK](PERSON3_RUNBOOK.md). Dataset246 là ứng viên chưa manual review; kiểm thử native pipe/service và DNS nghiệm thu còn chờ. N2 vẫn phụ trách quay/thuyết minh, N3 dựng video/ghép báo cáo sau khi nhận nội dung và bằng chứng thật. Proxy core vẫn do N1 làm chính.
