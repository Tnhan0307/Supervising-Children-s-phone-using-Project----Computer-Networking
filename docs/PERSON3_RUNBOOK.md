# Hướng dẫn chạy và bàn giao phần người 3

Ngày cập nhật 10/12/2026. Đọc tiếp [giải thích code](PERSON3_CODE_GUIDE.md) và [ôn vấn đáp](PERSON3_VIVA.md).

## Bản này làm được gì?

| Phần | Đã hiện thực | Giới hạn cần biết |
|---|---|---|
| Dashboard phụ huynh | Tổng quan, biểu đồ, báo cáo 7/30 ngày và khoảng tùy chọn, CSV, in PDF | Dữ liệu live cần auth và DB của N1 |
| Chính sách | Hạn mức thường/cuối tuần, lịch 7×48, SafeSearch, 6 nhóm, quy tắc miền/ứng dụng | N1 lưu/ký, N2 nhận và áp dụng |
| Yêu cầu của con | Xin thêm giờ, báo chặn nhầm, phản hồi có lý do | Gửi yêu cầu không tự cấp quyền |
| Thiết bị, lịch sử, riêng tư | Mã ghép, tạo lệnh, thu hồi, diff chính sách, yêu cầu xóa | Lệnh/xóa cần ACK của agent để hoàn tất |
| Reporting API | Tổng hợp sự kiện, chia ngày local, dedupe, xử lý overlap, top 10 | N1 phải cung cấp `ScopedSession.read_activity` đúng scope |
| Tray | PySide6, bộ đếm từ status, cảnh báo 10/5/1 phút, gửi yêu cầu, IPC client | Chưa kiểm tra với Windows Service thật của N2 |
| Dataset | 246 miền ứng viên, 60 fixture gồm bộ công khai 50 và 20 giáo dục | Chưa duyệt nội dung theo lứa tuổi; chưa có số đo DNS |

Bản xem thử dùng hồ sơ An/Bình, thiết bị và sự kiện hư cấu. Nó cho phép thao tác và lưu kết quả cục bộ. `dashboard.preview` là app riêng, không được import vào server thật. Trong live, các dependency auth/DB của N1 còn stub sẽ trả 501; UI hiển thị lỗi có giải thích.

## Cài lần đầu

Mở PowerShell ở gốc repo. Cần Python 3.11+; Node chỉ cần khi chạy kiểm thử JavaScript. Không cần npm hoặc bước build frontend.

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

Để chạy tray Windows, cài thêm Qt và adapter Windows.

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev,windows]"
```

Nếu PowerShell không cho activate venv, tiếp tục dùng trực tiếp đường dẫn `.venv\Scripts\python.exe` như các lệnh ở đây. Không cần đổi execution policy.

## Mở bản xem thử

```powershell
.\.venv\Scripts\python.exe -m dashboard.preview
```

Mở `http://127.0.0.1:8765/`. Giữ terminal đang chạy. Ctrl+C tại terminal sẽ dừng web. Chỉ bind loopback; middleware còn kiểm tra địa chỉ client. Không chạy preview với địa chỉ public hoặc coi phiên tự tạo này là cơ chế đăng nhập sản phẩm.

Ngày dữ liệu mẫu cố định là **10/12/2026** để tái lập báo cáo. Lịch sử thao tác dùng thời điểm máy thực hiện. Dữ liệu lưu tại `work/preview-data.json`, được Git bỏ qua. Muốn bắt đầu một lượt thử sạch, dừng server rồi **đổi tên** file này thành `preview-data.backup.json`, sau đó chạy lại. Giữ bản cũ nếu muốn phục hồi; không đưa dữ liệu trẻ thật vào preview.

Preview chỉ dùng một process web, không chạy nhiều worker. Tray demo gọi API của process này để web và tray cùng thấy thay đổi, không tự ghi một bản JSON thứ hai.

## Thử một vòng đầy đủ

1. **Tổng quan** — chọn An hoặc Bình, chuyển 7/30 ngày. Chỉ số, biểu đồ và danh sách ứng dụng phải đổi cùng hồ sơ. Mở bảng số liệu bên dưới biểu đồ để đọc giá trị chính xác.
2. **Thời gian & quy tắc** — đổi hạn mức ngày thường, bấm một ô 30 phút trong lịch, chọn quy tắc nhóm. Có ba mẫu lịch. Ô lịch hỗ trợ Tab và các phím mũi tên. Thêm miền bằng tên thuần như `library.example.test`; thêm ứng dụng cần tên `.exe`, SHA-256 64 ký tự hex và lý do.
3. **Lưu** — thấy trạng thái đã lưu và phiên bản mới. Nếu phiên bản cũ, máy chủ trả 409 để yêu cầu tải lại. Chuyển trang hoặc làm mới khi chưa lưu sẽ có xác nhận bỏ bản nháp.
4. **Góc của con** — bấm “Con muốn xin thêm giờ”, chọn 15/30/45 phút, nhập lý do bắt buộc (tối đa500 ký tự) rồi gửi. Sang **Yêu cầu của con**, xem yêu cầu mới, đồng ý hoặc từ chối với lý do. Quay lại góc của con để xem phản hồi. Trong preview, duyệt thêm giờ chỉ thay đổi số liệu mô phỏng.
5. **Lịch sử thay đổi** — xem hạn mức trước/sau và những nhóm luật đã sửa. Góc của con ẩn thông tin IP của người lớn.
6. **Báo cáo** — thử khoảng 1–31 ngày, xuất CSV rồi mở trong Excel. “In / Lưu PDF” mở hộp thoại in của trình duyệt, chọn Save as PDF nếu cần. CSV chứa giây và truy vấn DNS, không trộn hai đơn vị.
7. **Thiết bị** — tạo mã ghép, xem thời hạn, mở hộp thoại tạo lệnh. Preview chỉ ghi nhận lệnh chờ, không khóa máy thật. Thu hồi thiết bị có bước xác nhận.
8. **Quyền riêng tư** — đọc phần dữ liệu/retention. Thử xóa chỉ khi chấp nhận mất dữ liệu mô phỏng của hồ sơ; UI yêu cầu nhập `XÓA`. Sau khi gửi, trạng thái phải là `pending_agent`, chưa được nói “đã xóa trên mọi máy”.

Nút ở đầu thanh bên thu về các icon, bấm lại để mở rộng. Khi thu gọn, icon vẫn có tên truy cập và tooltip. Tùy chọn này được lưu trong localStorage, không chứa token hoặc dữ liệu trẻ. Trên điện thoại dùng menu trượt và vùng nền để đóng.

## Chạy tray xem thử

Giữ web preview đang chạy. Mở terminal thứ hai tại gốc repo.

```powershell
.\.venv\Scripts\python.exe -m dashboard.tray --demo --show
```

Tray demo dùng hồ sơ đầu tiên là An. Xin thêm giờ ở tray rồi bấm Làm mới trên web để thấy cùng yêu cầu. Đổi hạn mức ở web rồi đợi một lượt poll để tray đọc lại. Tắt cửa sổ chỉ ẩn cửa sổ; chọn “Đóng giao diện hỗ trợ” trong menu icon để thoát hẳn.

Không có system tray thì ứng dụng báo lỗi và yêu cầu agent giữ trạng thái dừng. Bản demo không khởi chạy service, không đổi DNS, không khóa/kill ứng dụng. Thông báo native còn phụ thuộc cài đặt thông báo và chế độ Do Not Disturb của Windows.

## Chạy live khi hai bạn tích hợp xong

```powershell
.\.venv\Scripts\python.exe -m uvicorn server.app:create_app --factory --host 127.0.0.1 --port 8000
```

Web dùng cùng origin với API `/api/v1`. N1 phải hoàn thiện session/cookie/CSRF, quyền sở hữu và persistence trước khi đăng nhập sử dụng được. HTML công khai chỉ là vỏ trang; API phải bảo vệ dữ liệu. Live cần cấu hình TLS và cookie an toàn theo hợp đồng nhóm, không dùng HTTP loopback như bản triển khai cuối.

Tray live cần pipe và executable tin cậy do N2 cung cấp. Ví dụ dưới đây là chỗ điền cấu hình, không phải các giá trị có sẵn.

```powershell
.\.venv\Scripts\python.exe -m dashboard.tray --show --pipe "\\.\pipe\OGK.DEVICE.SESSION" --service-executable "C:\Program Files\OpenGuard\service.exe" --service-sha256 "SHA256_64_KY_TU_CUA_EXE_DA_DUYET" --dashboard-url "https://MAY_CHU/child?device=UUID_THIET_BI"
```

Service phải xác minh client SID/session, DACL, phương thức được phép và tray presence. Client kiểm tra server PID, token LocalSystem, đường dẫn executable và hash. Hãy kiểm tra quyền query process thực tế trên tài khoản Windows thường. Không bỏ bước xác minh để che lỗi tích hợp. Web child-view cần N1 cấp phiên chỉ đọc đúng hồ sơ; N3 không tự tạo token truy cập từ query string.

## Những điểm phải bàn giao cho N1/N2

| Chủ phần | Việc phải nối | Bằng chứng cần có |
|---|---|---|
| N1 | `ScopedSession.read_activity(principal, child_id, start_day, end_day)` trả `ReportSource` | Query được authorize trước, kể cả hồ sơ không có sự kiện; kiểm thử parent khác/child khác/admin |
| N1 | GET hồ sơ, GET policy/version, POST child web request trong `server/routes/ui_contracts.py` | Không trả dữ liệu ngoài scope; CSRF, device thuộc child, idempotency |
| N1 | Các route control hiện có: session, policy, request, audit, enrollment, command, purge | Cookie thật, transaction, If-Match, chống cộng giờ lặp, audit đồng transaction |
| N2 | Pipe byte stream, 4-byte little endian + JSON, response cùng request_id | Client thường gọi được; peer giả bị từ chối; timeout/malformed frame bị xử lý |
| N2 | Status và presence heartbeat 2 giây | remaining do agent tính; tray mất thì agent dừng theo thiết kế; khóa có reason/set_by |
| N1+N2 | ACK lệnh/purge, đồng bộ luật và event | Demo thật web→agent→event→report, có cả offline/retry |
| N1+N3 | Duyệt dataset và bộ ngoại lệ trường/khẩn cấp | Ghi reviewer/ngày, kiểm tra PSL/IDNA; test DNS thật có mẫu số |

`ReportSource` gồm child_id, timezone tin cậy và các EventItem. DB phải trả cả app_stop kết thúc sau khoảng truy vấn nhưng đoạn `[ts-duration, ts)` có giao với khoảng đó; chỉ lọc `ts BETWEEN` sẽ làm mất đoạn chạy qua nửa đêm. timezone lấy từ cấu hình đáng tin, không nhận tùy ý từ trình duyệt.

**Proxy HTTP/HTTPS theo đường dẫn vẫn thuộc N1**, N2 lo lifecycle/config/rollback, N3 chỉ nối UI/trạng thái nếu nhóm chọn làm. Đây là phần thưởng khó vì HTTPS mã hóa path, CONNECT tunnel không tự đọc được URL path. Chỉ nhận sau chức năng chính và hồ sơ đã ổn. Đọc [PROXY_EXTENSION](PROXY_EXTENSION.md); phần N3 hiện tại chưa triển khai proxy hoặc WFP.

## Kiểm tra lại sau khi sửa

```powershell
.\.venv\Scripts\python.exe -m tools.export_contracts
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m tools.check_scaffold
node --test tests/frontend/core.test.mjs tests/frontend/motion.test.mjs
```

Các test kiểm tra logic báo cáo, contract, IPC framing, preview và frontend core. Chúng không thay thế kiểm thử Windows Service, DNS, TLS, throughput hoặc tỷ lệ lọc thật. Cập nhật [VERIFICATION](VERIFICATION.md) khi nhóm thu được bằng chứng mới.

## Giao diện đã chốt

Nền kem `#f5f0e8`, chữ đen `#282326`, burgundy `#800020`. Segoe UI dùng xuyên suốt, Semibold cho chữ thường, Bold cho tiêu đề/số liệu, số có tabular figures. Sidebar 216px, thu về 68px. Biểu đồ là vùng chính, cùng baseline cho các label và metric. Các mặt nút có gradient ngắn, viền sáng và bóng cạnh dưới tạo độ nổi theo ảnh người dùng.

Hover nâng thẻ 2px, reveal khi cuộn 16px bằng IntersectionObserver. Không tự cuộn trang. `prefers-reduced-motion: reduce` tắt chuyển động; máy đang bật thiết lập này sẽ không thấy hiệu ứng dù code có đầy đủ. Bản in luôn hiện tất cả nội dung.

Tham khảo workflow audit typography/spacing từ [Unslop của Damir Sokolovsky (@heydamir)](https://github.com/heydamir/unslop), giấy phép [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Người dùng điều chỉnh hướng cuối sang nền kem, chữ đậm hơn và nút nổi 3D. Icon SVG là bộ hình học nét thống nhất trong source dự án. Không sao chép code UI của nhóm bạn.

## Báo cáo và video

N3 có thể đưa mô tả dashboard/reporting, flow chart, cấu trúc dữ liệu, ảnh UI, test case và quyền riêng tư vào báo cáo. Chỉ ghi chức năng đã ghép thật là hoàn tất; dùng nhãn mô phỏng cho preview. Điền tên/tỷ lệ đóng góp sau khi người học đã đọc, sửa và kiểm chứng code. Không tự nhận toàn bộ phần server hoặc thuật toán agent.

N1 chuẩn bị kịch bản và dữ liệu lab, N2 quay màn hình/thuyết minh toàn video, N3 dựng/cắt/phụ đề theo phân công. Đoạn UI khoảng 60–90 giây gồm tổng quan→đổi luật→gửi yêu cầu→phản hồi→lịch sử→xuất báo cáo. Đoạn DNS/service phải quay máy lab thật sau tích hợp. Kênh upload và quyền xem dùng thông báo chính thức của lớp; tài liệu này không suy đoán nơi nộp.

## Xử lý lỗi thường gặp

| Hiện tượng | Cách xử lý |
|---|---|
| 8765 đã dùng | Dừng terminal preview cũ, hoặc chạy Uvicorn factory với port khác và truyền `--preview-url`/`--dashboard-url` tương ứng cho tray |
| UI live báo 501 | N1 chưa hiện thực dependency/route, dùng preview để thử phần N3 |
| Lưu luật báo 409 | Có phiên bản mới; giữ nội dung cần thiết rồi tải lại, không bỏ kiểm tra version |
| Không thấy yêu cầu mới | Chọn cùng hồ sơ, bấm Làm mới; tray demo dùng An |
| Tray chưa kết nối | Kiểm tra preview chạy trước khi dùng `--demo`; live kiểm tra pipe/config N2 |
| Font khác trên máy khác | Segoe UI là font Windows; máy không có sẽ dùng Arial/sans-serif, giữ một family thống nhất |
| Hiệu ứng đứng yên | Kiểm tra Reduce motion trong hệ thống; không tắt thiết lập của người dùng bằng code |
| Số web khác status agent | Web là báo cáo theo event đã đồng bộ, tray là trạng thái agent trực tiếp; kiểm tra lag, idle, bonus và policy version |
