# Biên bản kiểm tra bộ khung

Ngày kiểm tra05/12/2026. Repo ban đầu chỉ có `.git`, nhánh main chưa có commit, không có AGENTS.md tại repo hoặc gốc ổE. Không có code cũ cần chỉnh. Bộ khung được tạo trực tiếp trong repo đã clone. Git chưa commit hoặc push.

## Môi trường

Windows, Python3.12.16 của runtime Codex. Thư viện kiểm thử được cài vào thư mục `work/python-deps` trong workspace Codex, không cài vào Python hệ thống. Nhóm dùng venv theo README để tái lập từ repo.

| Thư viện | Phiên bản đã kiểm tra |
|---|---|
| FastAPI | 0.165.1 |
| Pydantic | 2.14.4 |
| SQLAlchemy | 2.1.10 |
| HTTPX | 0.29.0 |
| pytest | 9.2.0 |
| RFC8785 | 0.1.4 |
| Uvicorn | 0.55.0 |
| Jinja2 | 3.1.6 |

## Lệnh thực chạy trong phiên dựng khung

PowerShell tại gốc repo. `python` trong các lệnh bên dưới tương đương executable runtime đã dùng; các biến được đặt chỉ trong process kiểm tra.

```powershell
$env:PYTHONPATH='C:/Users/DUY BINH/Documents/Codex/2026-12-03/new-chat/work/python-deps'
$env:PYTHONIOENCODING='utf-8'
$env:PYTEST_DISABLE_PLUGIN_AUTOLOAD='1'
$py='C:/Program Files/WindowsApps/OpenAI.CodexPrimaryRuntime.v26-1205-35-0_26.1205.35.0_x64__3k8sg7r9htsxt/dependencies/python/python.exe'
& $py -m tools.export_contracts
& $py -m pytest -q
& $py -m tools.check_scaffold
```

Đường runtime trên là môi trường tác giả kiểm tra. Thành viên khác dùng `.venv/Scripts/python.exe` theo README, không cần sao chép đường dẫn cá nhân hoặc đặt PYTHONPATH như trên.

## Kết quả import, DTO và API

- App factory/OpenAPI import được;28HTTP paths gồm health,29business operations và1WSS stub.43ví dụ DTO được validate.
- `pytest -q` đạt **78 test**, gồm unit validation/canonical, contract examples/API và2smoke integration khung. Đây không phải xác nhận15unit nghiệp vụ và5kịch bản tích hợp của đề đã hoàn thành.
- TestClient đi qua mỗi route nghiệp vụ với request phù hợp và nhận501. WSS từ chối1008. Health trả business_ready=false.
- OpenAPI lưu trên đĩa và API_REFERENCE khớp source app/exporter; thay router/model phải chạy exporter rồi test lại.
- Vector canonical JCS và HMAC test cố định có key công khai chỉ dùng test; chưa có production signing/key distribution/verification.

## Kết quả tài liệu và định dạng

`tools.check_scaffold` kiểm tra cú pháp Python, liên kết Markdown nội bộ, JSON schema mẫu và ví dụ DTO. Link tới các artifact nộp cuối chưa có được ghi bằng code/text, không tạo link giả tới DOCX/PDF/video.

Lần chạy cuối kiểm tra33file Python,23file Markdown,43ví dụ DTO và3domain sample, không có lỗi cú pháp, trailing whitespace hay link local hỏng.

## Cảnh báo dependency

Lần chạy hiện có2deprecation warnings từ thư viện upstream: OpenTelemetry logs API và Starlette TestClient đang chuyển từ HTTPX sang HTTPX2. Tests vẫn chạy đạt. Nhóm review và cập nhật dependency/test tooling trước khi chốt môi trường cuối, giữ phiên bản đã test nếu cần tái lập.

## Chưa kiểm tra và chưa triển khai

Chưa có authentication/ownership DB thật, SQLite migration, TLS/pinning, HMAC lifecycle, AES-GCM/DPAPI, DNS packet filtering, quota/process/lock thật, IPC DACL/SID, Windows Service hoặc UI hoàn chỉnh. Chưa có performance30mẫu, Wireshark capture, cài Windows sạch15phút, dataset200/50/20, báo cáo Word/PDF và video.

Không có thao tác khóa máy, killprocess, thay DNS/ACL/firewall/certificate, cài service hay upload/push trong bước dựng khung. Các quyết định thiết kế và điểm cần nhóm review nằm trong [DECISIONS](DECISIONS.md), việc tiếp theo của từng người ở [TEAM_TASKS](TEAM_TASKS.md).
