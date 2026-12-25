# Cài đặt OpenGuard Kids trên Windows

## 1. Chuẩn bị

- Windows 10/11 x64, Python 3.11+ x64; chọn **Add Python to PATH** khi cài.
- Thử trên máy lab/VM đã được đồng ý, tạo snapshot trước khi cài service hoặc đổi DNS.
- Tạo hai tài khoản tại **Settings > Accounts > Other users**: một **Administrator** để cài đặt, một **Standard User** cho trẻ.
- Đặt repo và Python ở vị trí cố định mà LocalSystem đọc được; tài khoản trẻ không được sửa code/runtime của service.
- Các lệnh bên dưới chạy tại gốc repo, nơi có `pyproject.toml`. Những bước cài service, đặt biến Machine và khôi phục DNS cần **PowerShell > Run as administrator**.

## 2. Cài Python và thư viện

Môi trường phát triển/chạy thử:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r .\agent\requirements.txt
.\.venv\Scripts\python.exe -c "import win32serviceutil, psutil, PySide6, pydantic, rfc8785, tzdata; print('OK')"
```

`agent/requirements.txt` đã có `-e .[windows]`, cài cả gói dự án và thư viện cần thiết; không cần thêm gói khác.

Để cài Windows Service, dùng Python cài cho toàn máy, có quyền truy cập từ LocalSystem. Đổi đường dẫn ví dụ dưới đây cho đúng máy và dùng `$AgentPython` này cho các bước tiếp theo:

```powershell
$AgentPython = 'C:\Program Files\Python311\python.exe'
$env:PYTHONUTF8 = '1'
& $AgentPython -m pip install -r .\agent\requirements.txt
& $AgentPython -m pywin32_postinstall -install
& $AgentPython -m pip check
```

**Không chạy `pywin32_postinstall` trong `.venv`**; pywin32 hướng dẫn chỉ dùng bước này cho cài đặt global. Nếu service lỗi DLL, kiểm tra đúng interpreter, kiến trúc x64 và quyền đọc thư mục Python. [Hướng dẫn pywin32](https://github.com/mhammond/pywin32/blob/main/README.md#installing-globally).

## 3. Đặt cấu hình Machine

Nhận từ người làm server: **HTTPS origin**, **SHA-256 chứng chỉ**, **policy key version** và **mã đăng ký thiết bị**. Thay các giá trị mẫu trước khi chạy.

**PowerShell Admin:**

```powershell
[Environment]::SetEnvironmentVariable('OGK_PUBLIC_ORIGIN', 'https://TEN_SERVER:8443', 'Machine')
[Environment]::SetEnvironmentVariable('OGK_SERVER_CERT_SHA256', 'SHA256_CHUNG_CHI_64_KY_TU_HEX_THUONG', 'Machine')
[Environment]::SetEnvironmentVariable('OGK_AGENT_DATA_DIR', 'C:\ProgramData\OpenGuardKids', 'Machine')
[Environment]::SetEnvironmentVariable('OGK_UPSTREAM_DNS', '1.1.1.1,8.8.8.8', 'Machine')
[Environment]::SetEnvironmentVariable('OGK_POLICY_KEY_VERSION', 'PHIEN_BAN_KHOA_TU_SERVER', 'Machine')
```

Service chạy bằng **LocalSystem** và không tự đọc `.env` hay biến User của người đang mở terminal. Sau khi đặt cấu hình, khởi động lại máy lab để service nhận môi trường mới. Khi mở PowerShell mới, khai báo lại `$AgentPython` và vào lại gốc repo.

N1 lấy SHA-256 từ chứng chỉ server bằng OpenSSL:

```powershell
openssl x509 -in .\server.crt -noout -fingerprint -sha256
```

Lấy phần sau dấu `=`, bỏ dấu `:`, chuyển sang chữ thường. Không dùng hash nội dung file PEM thay cho dấu vân tay chứng chỉ. Điền `OGK_POLICY_KEY_VERSION` theo `key_version` của server đang chạy. Giữ token, mật khẩu và khóa HMAC ngoài Git.

`OGK_ENABLE_DNS_GUARD` mặc định tắt. Trên máy lab, chỉ bật biến mức Machine này sau khi kiểm tra DNS listener và quy trình khôi phục DNS.

## 4. Đăng ký, cài và quản lý service

Chuẩn bị server live trước; web preview cổng 8765 không cung cấp API enroll cho agent. Chuẩn bị lệnh tray ở mục 5 trước khi khởi động service.

**A. Đăng ký thiết bị — Admin:**

```powershell
$EnrollCode = Read-Host 'Mã đăng ký 8 ký tự từ Dashboard live'
& $AgentPython -m agent.service enroll --code $EnrollCode --device-name 'May-lab' --require-pin
```

Lệnh tạo `C:\ProgramData\OpenGuardKids`, đặt ACL, lưu credential bằng DPAPI và tạo `device_public.json`. Kiểm tra lệnh không báo lỗi và server nhận đúng thiết bị. Có thêm `--fingerprint SHA256` khi cần tự cấp fingerprint, `--no-acl` chỉ dành cho bài thử riêng, không dùng để nghiệm thu quyền tài khoản trẻ.

**B. Cài và bật dịch vụ — Admin:**

```powershell
& $AgentPython -m agent.service install-service
& $AgentPython -m agent.service start-service
```

Tên dịch vụ: `OpenGuardKidsAgent`; tên hiển thị: **OpenGuard Kids Agent**. Khi cài, code cấu hình LocalSystem, ACL và SCM Recovery.

**C. Chạy trong terminal để chẩn đoán:**

```powershell
& $AgentPython -m agent.service run-foreground --require-pin
```

Mặc định không đổi DNS Windows; chỉ bật `--apply-os-dns` khi DNS controller đã được tích hợp. Có thể thêm `--ui-timeout 30` để đổi thời gian chờ tray trong bài thử. Chế độ này vẫn có logic khóa/chặn; tray live yêu cầu server pipe chạy LocalSystem nên không dùng foreground bằng Admin để thay kiểm thử service thật.

**D. Khôi phục DNS khi mạng bị kẹt — Admin:**

```powershell
& $AgentPython -m agent.service rollback-dns
```

Khôi phục theo `dns_backup.json` trong thư mục dữ liệu. Nếu chưa có snapshot thì chưa thể kết luận DNS đã được phục hồi.

**E. Gỡ dịch vụ — Admin:**

```powershell
& $AgentPython -m agent.service uninstall-service
```

Lệnh cố dừng/gỡ service, gọi hoàn nguyên DNS và ghi `audit_local.log`. Task Scheduler, dữ liệu cục bộ và credential trên server cần xử lý riêng; lệnh này chưa tự thu hồi thiết bị.

**F. Gỡ có xác thực phụ huynh — Admin:**

```powershell
& $AgentPython -m agent.service authorized-uninstall --require-pin
```

Lệnh yêu cầu tài khoản phụ huynh để thu hồi thiết bị trên server trước khi dọn service và dữ liệu cục bộ.

Xem các lệnh bằng `& $AgentPython -m agent.service --help`.

## 5. Chạy tray và khởi động khi đăng nhập

Trong phiên **Child Standard**, mở PowerShell thường tại gốc repo. Đặt `$AgentPython` như mục 2, điền đúng executable host của service và URL child-view do nhóm cung cấp:

```powershell
$Device = Get-Content 'C:\ProgramData\OpenGuardKids\device_public.json' -Raw | ConvertFrom-Json
$SessionId = (Get-Process -Id $PID).SessionId
$PipeName = '\\.\pipe\OGK.' + $Device.device_id + '.' + $SessionId
$ServiceExe = 'C:\DUONG_DAN_THAT\pythonservice.exe'
$ServiceHash = (Get-FileHash -LiteralPath $ServiceExe -Algorithm SHA256).Hash.ToLowerInvariant()
& $AgentPython -m dashboard.tray --show --pipe $PipeName --service-executable $ServiceExe --service-sha256 $ServiceHash --dashboard-url 'https://TEN_SERVER:8443/child'
```

Người cài xác nhận executable tin cậy từ `sc.exe qc OpenGuardKidsAgent`; hash ở đây là hash **file host service**, khác pin chứng chỉ HTTPS.

- Service chờ tray gửi `ui_presence(visible=True)` tối đa **10 giây**. Chuẩn bị sẵn lệnh, bật service rồi chạy tray ngay. Nếu lỡ timeout, xử lý kết nối rồi bật lại service.
- Khi boot mà chưa ai đăng nhập, service có thể tự dừng do chưa có tray. Cần bật lại khi trẻ đăng nhập.
- Trong **Task Scheduler**, Admin tạo task **At log on** của trẻ, chạy bằng **SYSTEM**, action `C:\Windows\System32\sc.exe`, arguments `start OpenGuardKidsAgent`.
- Tray phải chạy bằng tài khoản trẻ, chọn **Run only when user is logged on**, không chọn quyền cao nhất. Pipe cần tính lại theo session mỗi lần đăng nhập; task tray tự động cần launcher N2/N3 bàn giao. Trước khi có launcher, chạy thủ công như trên.
- Sau **6 giây** không nhận tín hiệu tray, agent dừng cưỡng chế và gọi cleanup. Đóng cửa sổ bằng X chỉ ẩn cửa sổ; dùng **Đóng giao diện hỗ trợ** trong menu icon để thử thoát hẳn.

## 6. Kiểm tra sau cài đặt

**Admin:**

```powershell
Get-Service OpenGuardKidsAgent
sc.exe qc OpenGuardKidsAgent
sc.exe qfailure OpenGuardKidsAgent
icacls 'C:\ProgramData\OpenGuardKids'
icacls 'C:\ProgramData\OpenGuardKids\device_public.json'
Get-DnsClientServerAddress -AddressFamily IPv4
```

- Trong `services.msc`, thấy **OpenGuard Kids Agent**, tài khoản chạy LocalSystem.
- Child Standard đọc được `device_public.json` nhưng không được sửa/xóa dữ liệu đặc quyền như `agent_state.db`; kiểm tra ACL trên máy thật.
- Tray kết nối, hiện thời gian còn lại; gửi thử yêu cầu có lý do và đối chiếu với web live.
- Thoát tray, đợi quá ngưỡng watchdog rồi kiểm tra service dừng và DNS trở lại cấu hình cũ nếu trước đó đã đổi.
- Thử đăng nhập lại, gỡ dịch vụ và kiểm tra mạng vẫn hoạt động.

Nếu service lỗi khởi động, xem **Event Viewer > Windows Logs > Application/System** và kiểm tra interpreter/DLL, biến Machine, pin, pipe và phiên đăng nhập. Nếu HTTP 501, kiểm tra API còn chưa hiện thực. Tại bản hiện tại, DNS core của N1 còn chờ tích hợp; bật service không đồng nghĩa đã lọc DNS/SafeSearch.
