# OpenGuard Kids

Đồ án Mạng máy tính cho nhóm 3 người. Hỗ trợ phụ huynh đồng hành cùng trẻ trên máy Windows lab có sự đồng ý và giao diện minh bạch.

## Chạy demo web trên Windows

**Bản lưu tài khoản cố định trên máy đã cài Python global:** chạy `.\Chay-that.cmd`, mở **http://localhost:8766/login** rồi dùng tài khoản/mật khẩu in trong terminal. Web chỉ nghe trên loopback; Agent dùng endpoint HTTPS riêng tại `https://127.0.0.1:8443`. `Ctrl+C` dừng cả hai. Database và cấu hình nằm trong `work/live`, được giữ lại khi mở lại.

Sau khi enroll máy Windows, mở **Bat-Agent.cmd → Run as administrator** để kiểm tra khóa policy, mở Tray và bật Service. Giữ Tray mở. **Tat-Agent.cmd → Run as administrator** dừng Service và khôi phục DNS. Cấu hình kết nối lưu trong `C:\ProgramData\OpenGuardKids\connection.json`; token/khóa được DPAPI bảo vệ. Khi thay đổi code server, cần dừng và mở lại `Chay-that.cmd` để nhận bản mới; không cần enroll lại máy đang ghép với cùng server.

1. Cài Python 3.11 trở lên. Cần Internet ở lần đầu để tải thư viện.
2. Clone hoặc giải nén repo, rồi mở [Chay-demo.cmd](Chay-demo.cmd) trong thư mục gốc. Cũng có thể chạy `.\Chay-demo.cmd` từ terminal tại thư mục này.
3. Mở link terminal in ra. Chọn **Phụ huynh** và nhập tên đăng nhập, mật khẩu hiển thị ngay bên dưới link.

Demo chạy trên server và SQLite cục bộ với dữ liệu mẫu được tạo mới mỗi lần mở. Để thử **Góc của con**, phụ huynh vào **Thiết bị → Tạo mã vào Góc của con**, rồi mở trang đăng nhập trong cửa sổ riêng tư và nhập mã vừa tạo. Để chạy agent thật, xem [hướng dẫn cài trên Windows lab](agent/INSTALL_WINDOWS.md).

## Trạng thái hiện tại

Phần người 3 đã có dashboard phụ huynh, góc của con, form luật/lịch, yêu cầu có lý do, báo cáo/CSV/in PDF, lịch sử thay đổi, tray UI/IPC client và thuật toán reporting. Có preview loopback riêng với dữ liệu hư cấu để thao tác. Nền kem, chữ đen Segoe UI Semibold/Bold, burgundy `#800020`, nút nổi và sidebar thu gọn.

Bản tích hợp chạy được đăng nhập, báo cáo và luồng gửi/duyệt yêu cầu qua server. DNS đã có bộ lọc và bài test logic. Phần nhận truy vấn DNS trong Windows Service và nghiệm thu trên máy Windows lab còn đang hoàn thiện.

## Chạy giao diện preview

Cần cài Python 3.11 trở lên. Mở thư mục repo trong File Explorer, gõ `powershell` vào thanh địa chỉ rồi nhấn Enter để mở PowerShell đúng thư mục. Nếu dùng GitHub Desktop, chọn **Repository → Open in Terminal**.

### 1. Cài lần đầu

Chạy lần lượt tại gốc repo (thư mục có `pyproject.toml`):

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

Chỉ cần tạo môi trường một lần. Chạy lại lệnh cài thư viện khi nhóm cập nhật dependencies. Các lệnh dùng trực tiếp Python trong `.venv`, không cần activate hoặc đổi execution policy.

### 2. Khởi chạy web mỗi lần sử dụng

```powershell
.\.venv\Scripts\python.exe -m dashboard.preview
```

Khi terminal hiện `Uvicorn running on http://127.0.0.1:8765`, mở **[OpenGuard Kids](http://127.0.0.1:8765/)** trong trình duyệt. Giữ cửa sổ PowerShell mở trong lúc dùng web.

### 3. Dừng và mở lại

Nhấn **Ctrl+C** trong terminal đang chạy server để dừng web. Muốn mở lại, chạy lại lệnh ở bước 2. Đóng tab trình duyệt chỉ đóng trang xem; server vẫn chạy nếu terminal chưa dừng.

### Lỗi thường gặp

| Hiện tượng | Cách xử lý |
|---|---|
| Không nhận lệnh `py` | Cài Python 3.11+; nếu máy đã có lệnh `python` đúng phiên bản, dùng `python -m venv .venv` ở bước 1 |
| Không tìm thấy `.venv\Scripts\python.exe` | Kiểm tra đang ở gốc repo rồi chạy bước 1 |
| Báo thiếu module | Chạy lại `.\.venv\Scripts\python.exe -m pip install -e ".[dev]"` |
| Port 8765 đã được dùng | Mở thử địa chỉ web; nếu server cũ còn chạy thì dùng luôn, hoặc Ctrl+C ở terminal cũ trước khi chạy lại |
| Trình duyệt không kết nối được | Kiểm tra terminal có báo server đang chạy; tải lại tab sau khi khởi động server |

Đây là **bản xem thử dùng dữ liệu mô phỏng**, chưa điều khiển máy trẻ thật. Ngày dữ liệu mẫu cố định là 10/12/2026, các thao tác được lưu cục bộ tại `work/preview-data.json`. Không cần quyền admin hoặc npm build. Hướng dẫn tích hợp server/agent thật và chạy tray nằm trong tài liệu bên dưới.

- [Hướng dẫn chạy, bàn giao N1/N2 và video](docs/PERSON3_RUNBOOK.md)
- [Giải thích từng cụm code và ví dụ](docs/PERSON3_CODE_GUIDE.md)
- [32 câu luyện vấn đáp](docs/PERSON3_VIVA.md)

Web dùng Jinja2 + JavaScript modules; tray dùng PySide6 trong user session. Named pipe live giữ hợp đồng kiểm tra peer của N1/N2 theo [DECISIONS](docs/DECISIONS.md).

## Chạy bộ kiểm thử

Chạy PowerShell tại gốc repo, Python 3.11+ có trên PATH.

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m tools.export_contracts
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m tools.check_scaffold
```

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
