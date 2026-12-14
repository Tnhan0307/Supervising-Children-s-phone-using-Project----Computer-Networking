# Đọc hiểu code phần người 3 theo từng cụm

Tài liệu này giải thích source đã có trong repo, cập nhật 10/12/2026. Chạy bản xem thử theo [RUNBOOK](PERSON3_RUNBOOK.md) rồi vừa bấm giao diện vừa mở file tương ứng. Phần N1/N2 còn stub được ghi rõ trong [INTEGRATION](INTEGRATION.md).

## 1. Hiểu luồng trước khi đọc chi tiết

```mermaid
flowchart LR
  Browser[Web phụ huynh / góc của con] --> API[FastAPI cùng origin]
  API --> Auth[Auth và query scope N1]
  Auth --> DB[(DB N1)]
  DB --> Report[Tổng hợp báo cáo N3]
  Report --> Browser
  Tray[Tray N3] --> Pipe[Named pipe]
  Pipe --> Agent[Service N2]
  Agent --> API
```

Trong preview, app riêng thay auth/DB bằng dữ liệu hư cấu và dùng đúng hàm tổng hợp báo cáo. Tray demo đi qua API loopback của preview. Trong live, N1 cung cấp auth/DB, N2 cung cấp service và pipe. N3 không tự tính quota hay chặn ứng dụng bằng JavaScript.

Thứ tự đọc gợi ý là `shared/models.py` → `server/reporting.py` → `dashboard/web.py` → `core.js` → `app.js` → `charts.js` → `pipe_client.py` → `tray.py` → preview và tests.

## 2. DTO là hợp đồng dữ liệu

File `shared/models.py` chứa các Pydantic model. Khi FastAPI nhận JSON, model kiểm tra kiểu, giới hạn và tổ hợp trường trước khi gọi nghiệp vụ. `extra=forbid` giúp phát hiện sai tên trường thay vì bỏ qua âm thầm.

| Model liên quan N3 | Ý nghĩa và ví dụ |
|---|---|
| `ActivityEvent` | Đúng 7 trường nghiệp vụ: thời điểm UTC, thiết bị, trẻ, loại, subject, duration_sec, policy_id |
| `EventItem` | Bọc thêm event_id để chống trùng mà không sửa cấu trúc 7 trường |
| `ReportRange` | Ngày đầu/cuối, tối đa 31 ngày tính cả hai đầu |
| `ReportSource` | N1 đã authorize, trả child_id, timezone tin cậy và EventItem cho N3 |
| `ActivityReport` | Mỗi ngày có active_sec và blocked_count; top_apps/top_domains chứa số liệu khác đơn vị |
| `PolicyView` | PolicyInput và version hiện tại để form gửi If-Match khi lưu |
| `ChildRequestInput` | kind, số giây hoặc miền tùy kind, request_id, reason |
| `ChildRequest` | Thêm child/device, trạng thái và response_reason của phụ huynh |
| `WebChildRequest` | Bản request từ web có device_id, N1 phải kiểm tra nó thuộc child/session |
| `IPCRequest` / `IPCResponse` | Các phương thức tray được phép, request_id đối chiếu response |

`reason` là lý do của **con**, còn `response_reason` là phản hồi của **phụ huynh**. UI mới bắt buộc nhập reason, trim khoảng trắng và giới hạn 500 ký tự. DTO cho phép `None` để đọc được yêu cầu v1 cũ; chuỗi rỗng hoặc chỉ khoảng trắng bị từ chối. Phải bàn giao cột/JSON field này cho N1/N2 trước khi ghép. Không thêm reason vào ActivityEvent vì đó là loại bản ghi khác.

`more_time` có requested_sec và domain=null. `wrong_block` có domain và requested_sec=null. Một request chỉ có đúng một ý nghĩa. Ví dụ 30 phút được gửi thành 1800 giây, không gửi số 30 rồi để mỗi phía tự đoán đơn vị.

## 3. `server/reporting.py` — thuật toán báo cáo

Đầu vào của `aggregate_report` là session theo scope, principal, child_id và hai ngày. Đầu ra là ActivityReport, không ghi DB.

**Cụm xác thực phạm vi.** Hàm từ chối admin đọc dữ liệu trẻ và từ chối child-view khác child_id trước khi gọi adapter. Parent ownership phải được N1 kiểm tra trong `read_activity`, bằng query có scope, kể cả kết quả rỗng. Hàm còn kiểm tra child_id của nguồn và từng event để phát hiện adapter trả nhầm dữ liệu.

**Cụm khoảng ngày.** `ReportRange` kiểm tra thứ tự và tối đa 31 ngày. `ZoneInfo(source.timezone)` tạo múi giờ thực. Mỗi ngày local chuyển thành cặp UTC `[đầu ngày, đầu ngày kế tiếp)`. Cách này xử lý ngày DST 23/25 giờ; không mặc định ngày nào cũng 86400 giây.

**Cụm dedupe.** Dictionary dùng khóa `(device_id, event_id)`. Cùng ID/cùng payload chỉ đếm một lần. Cùng ID nhưng payload khác trả 409 vì không có cơ sở chọn bản đúng. Agent/server vẫn cần dedupe bền vững khi ghi DB; bước này là kiểm tra phòng vệ khi tổng hợp.

**Cụm đoạn ứng dụng.** Chỉ `app_stop` đóng góp thời lượng. Đoạn được hiểu là `[ts-duration_sec, ts)`. `app_start` không được cộng một lần nữa. Ví dụ đoạn 23:50→00:10 gồm 1200 giây, ngày trước nhận 600 và ngày sau nhận 600.

Phần giao giữa một đoạn và một ngày được tính bằng:

```python
seconds = max(0, int((min(end, upper) - max(begin, lower)).total_seconds()))
```

`max(begin, lower)` chọn điểm bắt đầu muộn hơn, `min(end, upper)` chọn điểm kết thúc sớm hơn. Nếu không giao nhau, kết quả âm được đưa về 0. Do đó cùng công thức xử lý đoạn ngoài range, cắt đầu/cuối và chạy qua nửa đêm.

**Cụm overlap.** Sắp đoạn theo thời điểm bắt đầu/kết thúc và các khóa ổn định. Mỗi device có `last_end`. Đoạn bắt đầu sau chỉ nhận phần chưa được đoạn trước chiếm. Hai segment 10:00→10:20 và 10:10→10:30 trên cùng máy có tổng 30 phút. Nếu hai máy chạy song song, chúng được cộng riêng thành *device usage*; không tuyên bố đây là thời gian duy nhất của một người.

**Cụm sự kiện điểm.** blocked_app/blocked_domain tăng blocked_count tại ngày local của timestamp. domain_query tăng query_count của domain, không cộng giây. Ngày chưa có sự kiện vẫn xuất hiện với 0 để trung bình không bị lệch vì bỏ ngày trống.

**Cụm top 10.** Counter cộng theo subject, sắp số giảm dần rồi tên tăng dần để kết quả hòa điểm vẫn ổn định. Top ứng dụng dùng duration_sec; top domain dùng query_count. Không suy ra “đã vào một trang 15 phút” từ một DNS query.

Độ phức tạp chính là sắp xếp O(E log E), chia đoạn vào tối đa 31 cửa sổ ngày và bộ nhớ O(E). Sau này dữ liệu lớn có thể chuyển một phần aggregation vào DB, nhưng phải giữ nguyên timezone/dedupe/overlap semantics và test.

## 4. Routes và HTML shell

`server/routes/reports.py` nhận query ngày và dependency `require_viewer`, lấy `ScopedSession` của N1 rồi gọi aggregate_report. Route có metadata implemented=true cho logic N3; nếu dependency N1 còn stub thì live vẫn chưa chạy dữ liệu thật.

`server/routes/ui_contracts.py` khai báo ba hợp đồng còn chờ N1: đọc một hồ sơ, đọc policy/version và tạo request từ child web. Nó không giả trả thành công. `server/app.py` lắp router và static assets cùng origin.

`dashboard/web.py` dùng Path theo vị trí file để tìm templates/static, tránh phụ thuộc thư mục terminal. Mỗi URL màn hình trả cùng `app.html`; `include_in_schema=False` giữ HTML route khỏi bảng API nghiệp vụ. Mode được server render thành `data-mode=demo/live` để UI ghi đúng nhãn.

HTML không chứa dữ liệu trẻ nhạy cảm. JavaScript gọi API sau khi có session. Header no-store tránh cache HTML phiên; CSP chỉ cho script/connect/font cùng origin, không nhúng iframe. `style-src` còn cho inline style để vẽ bar/ring theo giá trị số. Auth/CSRF/ownership vẫn phải nằm ở API, CSP không thay chúng.

## 5. `dashboard/static/core.js` — hàm thuần và HTTP

| Cụm | Cách hoạt động | Điều cần nhớ |
|---|---|---|
| `escapeHTML` | Thay `& < > " '` thành entity | Dùng với tên/lý do/miền từ API khi nội suy HTML; tránh XSS |
| `duration` | Giây → phút làm tròn → giờ/phút | Chỉ định dạng để đọc; CSV giữ giây gốc |
| `dateRange` | Lùi count−1 ngày từ ngày cuối | 7 ngày kết thúc 10/12 bắt đầu 04/12 |
| `reportCSV` | BOM UTF-8, quote cell, escape quote, CRLF | Prefix dấu nháy với cell bắt đầu =/+/@/− để hạn chế formula injection |
| `ApiError` | Mang status và thông báo cho UI | UI có thể phân biệt lỗi 401/409/422/501 |
| `ApiClient.request` | Prefix /api/v1, cookie same-origin, JSON, timeout | Không để token trong localStorage |

Lệnh ghi thêm `X-CSRF-Token` và UUID `Idempotency-Key`. Nếu mạng lỗi, client thử lại một lần với **cùng key và body**. Nếu đổi key, server có thể tạo hai thao tác. HTTP 4xx/5xx đã nhận phản hồi sẽ hiện lỗi, không tự lặp thao tác. N1 cần transaction và unique constraint để key thực sự có tác dụng.

Timeout dùng AbortController 10 giây cho mỗi lần. Việc abort không đảm bảo server chưa commit, nên retry vẫn phải giữ key. `finally` dọn timer. Fetch mặc định được bọc bằng hàm để không mất context của API trình duyệt.

## 6. `app.js` — state và dựng màn hình

`state` là dữ liệu UI đang xem: page, children, child, devices, report, todayReport, requests, audit, policy, draft, dirty, range, warnings. Đây là cache trong RAM của trang, không phải nguồn quyền hạn.

`pages` ánh xạ pathname sang màn hình. `titles` giữ tiêu đề/mô tả. Các helper `childName`, `childURL`, `period`, `pending`, `sumUsed`, `friendlyApp` làm cho các màn hình dùng chung định nghĩa thay vì tự cộng/đặt tên khác nhau.

### Nhóm dựng HTML

| Hàm | Dữ liệu đọc → nội dung tạo |
|---|---|
| `toast`, `fail`, `mutationMessage` | Thông báo ngắn, lỗi, nhãn mô phỏng; dùng textContent với message |
| `notice`, `empty` | Lỗi tải một phần và trạng thái chưa có dữ liệu |
| `metric`, `statsHTML` | Tổng, trung bình cả ngày trống, blocked, pending |
| `chartHTML` | Canvas có tên truy cập, legend và bảng HTML giá trị tương đương |
| `todayUsed`, `todayQuota`, `quotaHTML` | Report hôm nay + policy thường/cuối tuần + bonus preview → vòng còn lại |
| `appsHTML`, `domainsHTML` | Thời lượng ứng dụng và số truy vấn miền; tên/lý do luôn escape |
| `requestTitle`, `badge`, `miniRequestsHTML` | Loại yêu cầu, trạng thái và lý do ngắn trên tổng quan |
| `overviewHTML`, `reportsHTML` | Ghép các khối, form ngày và nút in |
| `scheduleHTML` | Ma trận 7 ngày ×48 ô, nhãn giờ, checkbox accessible và ba preset |
| `rulesTable`, `policiesHTML` | Bản nháp policy, bảng luật riêng, nhóm nội dung, save bar/version |
| `requestsHTML` | Tabs pending/approved/denied/all và thao tác phụ huynh |
| `devicesHTML` | Trạng thái ghép, tạo mã, lệnh chờ, thu hồi |
| `changeSummary`, `auditHTML` | So sánh quota/schedule/rules/SafeSearch; child mode ẩn IP |
| `privacyHTML` | Nội dung minh bạch, retention theo thiết kế, xóa dữ liệu có xác nhận |
| `childHTML` | Thời gian, gửi yêu cầu có lý do, phản hồi và lịch sử dành cho con |
| `loginHTML` | Form đăng nhập gọi API N1, không tạo auth giả trong live |

Web remaining là số suy từ **report đã đồng bộ**, không có độ chính xác thời gian thực của agent. Không có todayReport/policy thì hiển thị thiếu dữ liệu thay vì tự cho remaining=0. Live bonus/time/idle cần N1/N2 hoàn thiện nguồn trạng thái; bộ đếm đáng tin để enforcement nằm ở service/tray status.

### Nhóm lifecycle và tải dữ liệu

`start()` gắn icon/sidebar, đọc session/CSRF. Preview lấy ngày/bonus hư cấu. Parent đọc danh sách con; child-view chỉ đọc hồ sơ thuộc child_ids của phiên. Child role đi vào màn hình con và không được mở form quản trị bằng URL. Ẩn menu chỉ hỗ trợ trải nghiệm; server phải tự kiểm tra quyền.

`load()` tăng `generation`, bật loading và gửi các GET độc lập bằng Promise.allSettled. Khi đổi child liên tục, response của generation cũ không được ghi đè dữ liệu mới. Một API lỗi không làm mất mọi màn hình; warnings chỉ rõ phần chưa tải. Nếu report không có, UI không vẽ số 0 giả như đã đọc thành công.

`render()` dọn ResizeObserver của biểu đồ cũ trước khi thay innerHTML, cập nhật tiêu đề/menu/count, tạo màn hình, vẽ chart và đăng ký reveal. `navigate()` cảnh báo bản nháp chưa lưu, dùng History API, đóng mobile menu rồi render. `popstate` hỗ trợ Back/Forward; `beforeunload` nhắc khi rời tab có bản nháp. Đừng coi state.dirty là lưu DB.

### Nhóm chỉnh sửa chính sách

`draft` là structuredClone(policy.policy). Thay ô lịch/nhóm nội dung chỉ sửa draft. `syncPolicyInputs()` đưa number input/SafeSearch về draft trước khi render lại hoặc gửi. `dirty()` đánh dấu chưa lưu.

Ô `day=0, slot=14` là thứ Hai 07:00–07:30. Lịch dùng role checkbox, aria-checked và aria-label có giờ/trạng thái. Phím mũi tên đổi vị trí focus theo cột/hàng, chỉ có một ô trong thứ tự Tab để không bắt người dùng Tab qua 336 ô.

`addRule()` mở dialog, thu domain hoặc tên exe/hash/lý do, rồi thêm vào draft. Xóa luật cũng chỉ xóa draft cho đến khi bấm Lưu. Submit policy gửi PUT với `If-Match: "version"`. Server trả 409 nếu version đã đổi để tránh phụ huynh ghi đè lẫn nhau. Chỉ sau response thành công UI mới đọc policy/version mới.

### Nhóm dialog, request và thiết bị

`dialog()` tái dùng native dialog + form; nút gửi bị disable khi đang gửi, bật lại trong finally. Error hiện toast và giữ dialog để sửa. Không gắn listener mới mỗi lần mà không dọn; handler form được thay cho lần mở hiện tại.

`ask()` kiểm tra device, lấy số phút hoặc domain, lý do bắt buộc tối đa 500 ký tự, tạo request_id, gửi API. Request cũ chưa có reason được ghi “Chưa có lý do trong yêu cầu cũ”, không tự bịa lý do. `decide()` gửi decision + response reason, tải lại state. Con gửi request chưa được cấp giờ ngay.

Event delegation trong listener click xử lý link, range, tab, slot, preset và data-action. Các action ghép mã/lệnh/thu hồi/xóa dữ liệu gọi API tương ứng. Command receipt mới là đã tạo lệnh; UI không khẳng định đã khóa máy khi chưa ACK. Xóa yêu cầu nhập `XÓA`; server trả pending_agent nếu thiết bị chưa purge.

Form submit handler xử lý policy, khoảng ngày và login. Change/input handler đồng bộ draft hoặc đổi child. Export tạo Blob CSV và thu hồi object URL sau download để không giữ bộ nhớ mãi. Print dùng CSS @media print, không phát sinh server PDF.

## 7. `charts.js` — biểu đồ đúng với số liệu

`drawUsage(canvas, days)` tạo canvas HiDPI theo devicePixelRatio, tính trục phút và vị trí điểm từ active_sec. Trục Y luôn bắt đầu 0, mức tối đa ít nhất 60 phút. Trục X bớt nhãn khi nhiều ngày; bảng bên dưới vẫn có đủ ngày.

Đường cubic Bézier dùng y của hai đầu làm control y, x ở giữa đoạn. Vì các control y đều nằm trong hai đầu, đường không tạo đỉnh vượt số liệu. Đây chỉ là làm mượt hình hiển thị; báo cáo/CSV dùng số gốc. Pointer tooltip chọn điểm có x gần nhất, hiện ngày và thời lượng bằng text node.

ResizeObserver vẽ lại khi sidebar hoặc viewport đổi. beforeprint/afterprint vẽ màu phù hợp. Hàm trả disposer để ngắt observer/listener và bỏ tooltip khi render màn hình mới. Canvas có bảng HTML tương đương để người đọc màn hình truy cập được.

## 8. CSS, icon, sidebar và animation

`styles.css` giữ layout, grid, form, bảng, responsive và print. `theme.css` được nạp sau, chứa hướng thiết kế cuối theo phản hồi người dùng: nền kem, đen, burgundy #800020, Segoe UI Semibold/Bold và mặt nút nổi.

Gradient phía trên sáng hơn và bóng inset/ngoài tạo cảm giác mặt/cạnh. Kích thước chữ và baseline giữ nguyên khi hover. `font-variant-numeric: tabular-nums` giúp các số cùng độ rộng. Bộ icon trong `icons.js` dùng chung viewBox/stroke; mountIcons chỉ đưa SVG tĩnh của dự án vào node data-icon, không dùng HTML từ người dùng.

`sidebar.js` đọc một boolean localStorage. Class `sidebar-collapsed` đổi sidebar 216→68px và margin của main tương ứng. Text được ẩn thị giác, link giữ aria-label/title. Toggle cập nhật aria-expanded và label “Thu gọn/Mở rộng”. Khi viewport nhỏ, media query dùng drawer thay collapse desktop. Nếu storage bị chặn, UI vẫn dùng được trong phiên.

`motion.js` chỉ quan sát thẻ nằm dưới màn hình đầu. Khi thẻ giao viewport, bỏ class reveal-wait rồi unobserve. Root mới thì disconnect observer cũ. Reduce motion hoặc trình duyệt không hỗ trợ IntersectionObserver sẽ hiện nội dung ngay. CSS cũng tắt transition/animation khi giảm chuyển động và luôn hiện toàn bộ khi in. Không chặn wheel hoặc thay đổi scroll position.

## 9. `pipe_client.py` — đóng khung và xác minh IPC

`encode_request` serialize JSON UTF-8, thêm số byte payload dạng uint32 little endian ở đầu, giới hạn 64 KiB. Header chứa độ dài **byte**, không phải số ký tự; tiếng Việt có thể chiếm nhiều byte. `decode_response` kiểm tra độ dài thực, model và request_id tương ứng trước khi chấp nhận.

`WindowsPipeChannel.__init__` yêu cầu prefix pipe OGK, đường dẫn executable tuyệt đối và SHA-256 64 ký tự. `verify_server` lấy PID server từ handle pipe, kiểm tra token LocalSystem, đường dẫn process và hash executable tin cậy. Đối tượng service tin cậy vẫn cần N2 bảo vệ executable/config bằng ACL. Client không được lấy hash tin cậy từ chính peer chưa xác minh.

`exchange` mở pipe overlapped, verify peer rồi gửi/đọc đủ số byte. read_exact lặp vì một lần read có thể chưa đủ frame. Deadline dùng monotonic. Timeout hủy I/O và đóng handle; malformed size bị từ chối. Cấu hình tích hợp phải dùng byte-stream tương ứng. Phần native này đã có code nhưng chưa được chứng minh với service LocalSystem thật.

`TrayClient.call` đẩy exchange sang thread bằng asyncio.to_thread để không block event loop, decode response và chuyển error thành exception. `crossed_warnings` nhận remaining trước/sau, chỉ báo khi đi xuống qua 600/300/60 giây. Lần đầu kết nối không tự phát ba cảnh báo lịch sử.

## 10. `tray.py` — UI thread và worker

`make_window` tạo QDialog và lớp TrayWindow nội bộ. Bridge(QObject) mang Signal từ worker về UI thread. Widget, QLabel và tray message được cập nhật trong slot UI, không tùy tiện từ worker.

| Cụm | Nhiệm vụ |
|---|---|
| `__init__` | Dựng label/nút, icon/menu tray, executor một worker, QTimer 2 giây |
| `start` | Kiểm tra tray có thể hiển thị, show icon minh bạch, bắt đầu poll |
| `presence` | Gửi ui_presence, không tự sửa trạng thái service |
| `submit`, `poll` | Đẩy IPC ra worker; tránh poll và request đè nhau; busy thì báo đợi |
| `received` | Cập nhật remaining/reason/set_by, cảnh báo ngưỡng, báo đã gửi request |
| `failure` | Hiện chưa kết nối thay vì giữ một remaining tưởng như còn chính xác |
| `request_reason` | Lấy lý do, trim, kiểm tra 1–500 ký tự; cancel thì không gửi |
| `ask_time`, `wrong_block` | Tạo DTO + UUID, gửi phương thức được phép |
| `closeEvent` | Ẩn cửa sổ, icon vẫn còn; không âm thầm tắt hỗ trợ |
| `shutdown` | Dừng timer, báo presence=false, ẩn tray và thoát app |
| `main` | Chọn preview API hoặc WindowsPipeChannel dựa CLI; không tự fallback live sang demo |

N2 phải dừng agent khi heartbeat mất, không được tin một cờ true còn sót vô hạn. N3 chỉ gửi presence khi icon thực sự hiện; UI không cưỡng chế việc N2 tuân thủ bằng chính nó.

`preview_channel.py` chuyển IPC giả lập sang các API preview loopback. Status đọc report/policy/bonus của cùng process web; request được POST qua API với CSRF/key. Do đó đổi quota trên web rồi poll tray sẽ thấy thay đổi và không ghi đè dữ liệu của nhau. Đây là mô phỏng để thử UI, không phải cơ chế IPC live.

## 11. `demo_store.py` và `preview.py`

`seed_data` tạo 31 ngày hư cấu, hai hồ sơ, hai máy, luật mẫu, request có lý do. `DemoStore` đọc JSON hoặc seed, authorize scope trên dữ liệu mẫu, trả ReportSource. save ghi temporary rồi replace để hạn chế file viết dở.

`mutate_once` khóa RLock trong process, dùng operation+key và nội dung request đã serialize ổn định. Cùng key/cùng body trả response trước; body khác trả 409. Callback thực hiện thay đổi, ghi receipt và save. Cơ chế này chỉ phục vụ preview một process; nó không thay transaction/rollback/unique index của DB thật.

`create_preview_app` lắp middleware loopback, phiên cookie HTTPOnly tự cấp, CSRF và Origin cho write. Các endpoint trả DTO giống contract, dùng DemoStore và aggregate_report. Policy preview dùng key công khai dành riêng demo để tạo fixture SignedPolicy, tuyệt đối không dùng key đó cho deployment. Lệnh thiết bị/purge trả trạng thái chờ có nhãn mô phỏng.

## 12. Dataset và bằng chứng

`classification.json` có 246 unique candidates, mỗi hàng là DomainRecord. Source là URL cần reviewer kiểm tra, không có nghĩa đã duyệt nội dung. `reviewed=false` được giữ trung thực. 10 miền `.test` mô phỏng category age_inappropriate, không truy cập site người lớn thật.

`test_domains.csv` có 60 dòng, gồm 50 miền công khai định trước và 10 `.test`. Trong 50 có 20 education controls. `source_review.json` ghi kết quả HTTP/tiêu đề hoặc lỗi ngày kiểm tra; 403/timeout không chứng minh miền không tồn tại và HTTP 200 không chứng minh nội dung phù hợp trẻ. N1/N3 vẫn phải duyệt PSL/IDNA, nội dung và chạy DNS lab đo TP/FP theo chính sách cụ thể.

## 13. Tests đọc theo hành vi

| File | Điều chứng minh |
|---|---|
| `tests/unit/test_reporting.py` | Cắt ngày/range, dedupe/conflict, overlap, nhiều máy, quyền, DST, top 10 |
| `tests/unit/test_tray_client.py` | Byte framing, request correlation, cấu hình peer, ngưỡng cảnh báo, web↔tray preview nhất quán |
| `tests/unit/test_request_reason.py` | Trim, đọc request cũ, từ chối rỗng/quá dài |
| `tests/unit/test_person3_data.py` | Unique/schema/sáu nhóm và denominator 60/50/20 |
| `tests/integration/test_person3_preview.py` | Loopback, CSRF, version conflict, replay, approve một lần, reason round-trip, purge pending, HTML/assets |
| `tests/frontend/core.test.mjs` | Escape, đơn vị/ngày, CSV formula và retry giữ cùng key |
| `tests/frontend/motion.test.mjs` | Reveal thẻ ngoài viewport, unobserve và giảm chuyển động |

Contract tests còn kiểm tra OpenAPI/export/fixtures khớp source. Nếu đổi DTO, chạy exporter trước pytest. Test framing và Qt offscreen không chứng minh DACL, service peer verification hoặc enforcement Windows thật. Đọc [VERIFICATION](VERIFICATION.md) để phân biệt đã chạy và còn chờ.

## 14. Tự sửa để chứng minh đã hiểu

1. Đổi nhãn một metric, chỉ ra dữ liệu gốc và nơi format giây thành phút.
2. Tạo event 23:50→00:10, tự tính hai ngày nhận bao nhiêu trước khi chạy test.
3. Giải thích vì sao retry approve phải giữ key, rồi chỉ ra test chống cộng giờ lặp.
4. Thêm một reason có ký tự `<script>` trong preview; chỉ ra chỗ escape khiến nó chỉ thành chữ.
5. Chuyển 7→30 ngày, thu sidebar và giải thích ResizeObserver làm gì.
6. Chỉ rõ ba module N1/N2 phải hiện thực để một thay đổi luật thực sự tác động lên máy trẻ.

Nếu chưa tự làm được các việc trên, đọc lại cụm liên quan trước khi nhận là đã hiểu hoàn toàn. Ghi sử dụng AI và phần tự kiểm chứng trong [AI_USAGE](AI_USAGE.md).

## Cập nhật bố cục 11/12/2026

Tổng quan dùng dải metrics chung, overview-main gồm biểu đồ chính và rail hạn mức/yêu cầu, overview-detail gồm ứng dụng và tên miền. chartMode trong state chọn combined/bars/line; nút data-chart-mode chỉ render lại, không gọi API hoặc đổi số liệu. drawUsage nhận mode, đặt điểm tại tâm mỗi ngày và dùng cùng trục phút bắt đầu0 cho cả ba chế độ. Cột có chiều cao từ active_sec, gradient chỉ phục vụ trình bày. Không tạo dữ liệu hoạt động theo giờ từ báo cáo theo ngày.
