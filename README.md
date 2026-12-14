# OpenGuard Kids

Đồ án Mạng máy tính cho nhóm 3 người. Hỗ trợ phụ huynh đồng hành cùng trẻ trên máy Windows lab có sự đồng ý và giao diện minh bạch.

## Trạng thái hiện tại

Phần người 3 đã có dashboard phụ huynh, góc của con, form luật/lịch, yêu cầu có lý do, báo cáo/CSV/in PDF, lịch sử thay đổi, tray UI/IPC client và thuật toán reporting. Có preview loopback riêng với dữ liệu hư cấu để thao tác. Nền kem, chữ đen Segoe UI Semibold/Bold, burgundy `#800020`, nút nổi và sidebar thu gọn.

Server auth/DB/DNS, Windows Service/enforcement và IPC server vẫn cần N1/N2 hiện thực/tích hợp. Route control còn stub trả `501 NOT_IMPLEMENTED`; reporting có logic thật nhưng live vẫn cần adapter/auth N1. `/healthz` chưa xác nhận hệ thống nghiệp vụ sẵn sàng. Tray native chưa kiểm chứng với service thật. Dataset có 246 ứng viên, còn chờ duyệt nội dung và đo DNS thực.

## Xem phần người 3 ngay

Sau khi cài môi trường ở bên dưới, chạy `python -m dashboard.preview` bằng Python trong venv. Mở `http://127.0.0.1:8765/`. Dữ liệu ngày mẫu 10/12/2026 lưu trong `work/preview-data.json`. Đây là bản mô phỏng một process, không dùng cho trẻ thật. Không cần quyền admin hoặc npm build.

- [Hướng dẫn chạy, bàn giao N1/N2 và video](docs/PERSON3_RUNBOOK.md)
- [Giải thích từng cụm code và ví dụ](docs/PERSON3_CODE_GUIDE.md)
- [32 câu luyện vấn đáp](docs/PERSON3_VIVA.md)

Web dùng Jinja2 + JavaScript modules; tray dùng PySide6 trong user session. Named pipe live giữ hợp đồng kiểm tra peer của N1/N2 theo [DECISIONS](docs/DECISIONS.md).

## Cài và kiểm tra khung

Chạy PowerShell tại gốc repo, Python 3.11+ có trên PATH.

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m tools.export_contracts
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m tools.check_scaffold
.\.venv\Scripts\python.exe -m uvicorn server.app:create_app --factory --host 127.0.0.1 --port 8000
```

Mở `http://127.0.0.1:8000/docs` để xem hợp đồng và `http://127.0.0.1:8000/openapi.json` để lấy schema sinh từ source. Server loopback HTTP trên đây chỉ phục vụ kiểm tra khung, chưa đáp ứng TLS/bảo mật của sản phẩm cuối.

Sao chép `.env.example` thành `.env` để nhóm điền sau khi hiện thực config loader. App khung chưa đọc env, tạo DB hay cài dịch vụ. Các secrets trong file mẫu đang để trống. Người 2 sẽ bổ sung hướng dẫn `pip install -r agent/requirements.txt` từ gốc repo khi bắt đầu Windows adapter. Extra `proxy` chỉ cài khi nhóm chọn triển khai phần thưởng và đã kiểm tra phiên bản công cụ.

## Bắt đầu theo người

| Người | Source bắt đầu | Hợp đồng cần đọc |
|---|---|---|
| N1 - server/DB/DNS | `server/dependencies.py`, `server/database.py`, `server/routes/control.py`, `agent/dns.py`, `agent/path_proxy.py` | API, ownership, idempotency, policy signing |
| N2 - agent Windows | `agent/runtime.py`, `agent/offline.py`, `agent/ipc.py`, `agent/windows.py` | Command ledger, purge, đồng hồ, tray presence |
| N3 - UI/reporting | `dashboard/web.py`, `dashboard/tray.py`, `server/reporting.py`, `server/routes/reports.py` | ScopedSession, IPC, report API |

## Cấu trúc và tài liệu

`agent/`, `server/`, `dashboard/`, `shared/`, `tests/`, `docs/`, `demo/`, `data/`, `tools/`.

- [Phân công, báo cáo và video](docs/TEAM_TASKS.md)
- [Checklist triển khai có owner](TODO.md)
- [Kiến trúc và ERD](docs/ARCHITECTURE.md)
- [Hợp đồng API, IPC, DNS](docs/API_CONTRACTS.md)
- [Bảng endpoint, ví dụ sinh từ source](docs/API_REFERENCE.md)
- [OpenAPI sinh từ router](docs/openapi.json)
- [Tích hợp song song](docs/INTEGRATION.md)
- [Yêu cầu đối chiếu theo đề](docs/REQUIREMENTS_TRACEABILITY.md)
- [Kế hoạch test](docs/TEST_PLAN.md) và [kết quả kiểm tra khung](docs/VERIFICATION.md)
- [Proxy HTTP/HTTPS mở rộng](docs/PROXY_EXTENSION.md)
- [Khung báo cáo chính](docs/REPORT_OUTLINE.md), [phụ lục M1-M6](docs/TECHNICAL_REPORT.md), [checklist video](demo/README.md)
- [Quyền riêng tư](docs/PRIVACY.md), [bản dành cho trẻ](docs/PRIVACY_CHILD.md), [threat model](docs/THREATMODEL.md), [sử dụng AI](docs/AI_USAGE.md)

Hạn nhóm cung cấp là 24/12/2026, giờ nộp cần xác nhận từ lớp. Mục tiêu nội bộ 23/12 chốt bản. Tài khoản demo, dữ liệu thật, ảnh kết quả, báo cáo DOCX/PDF và video MP4 sẽ do nhóm bổ sung sau khi hiện thực.
