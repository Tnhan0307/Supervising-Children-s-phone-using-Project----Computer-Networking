# Ôn vấn đáp phần người 3

Đây là câu hỏi luyện tập, không phải thông tin xác nhận hình thức thi của giảng viên. Cần đọc source và tự chạy theo [RUNBOOK](PERSON3_RUNBOOK.md). Trả lời theo đúng bản nhóm đã ghép và kiểm chứng tại ngày báo cáo.

## Giới thiệu 30–45 giây

“Phần em phụ trách là web phụ huynh và góc của con, tray UI cùng IPC client, tổng hợp báo cáo hoạt động và bộ dữ liệu phân loại/test. Web dùng FastAPI/Jinja2 và JavaScript module cùng origin. Báo cáo tổng hợp sự kiện có kiểm tra scope, chống trùng, chia ngày theo múi giờ và xử lý segment chồng lắp. Auth, DB, DNS do một thành viên khác phụ trách; service cưỡng chế và IPC server do thành viên còn lại phụ trách. Em có bản preview dữ liệu hư cấu để kiểm tra UI độc lập; khi demo chức năng máy thật phải dùng bản đã tích hợp.”

Chỉ nhận những phần bản thân đã đọc và thực sự tham gia. Không học thuộc câu giới thiệu để che việc chưa hiểu code.

## Kiến trúc và API

**1. Em làm frontend hay backend?**

Em làm giao diện web/tray và logic backend tổng hợp báo cáo. DB/auth thuộc N1; quota/enforcement thuộc N2. Frontend gửi yêu cầu, không có quyền tự cấp giờ hoặc tự quyết định ownership.

**2. Vì sao dùng Jinja2 + JavaScript thuần?**

Jinja2 render một HTML shell, module JS xử lý state, biểu đồ và form. Nhóm dùng chung FastAPI và DTO, không cần build frontend hoặc thêm một server dev. Có thể tách view module khi dự án lớn hơn; bản này ưu tiên số thành phần nhóm có thể đọc và vận hành.

**3. Một lần mở dashboard diễn ra thế nào?**

Nhận HTML/static → gọi session lấy principal/CSRF → chọn child thuộc phiên → gọi report/policy/request/audit/device → render. Các GET độc lập dùng allSettled, lỗi từng phần hiện warning. Response cũ không ghi đè child mới nhờ generation.

**4. Nếu chỉ sửa child_id trong URL thì có xem trẻ khác được không?**

Không được phép. API và query DB phải scope theo principal trước khi đọc dữ liệu. Child-view bị giới hạn child_ids; admin vận hành không được đọc hoạt động trẻ. Ẩn menu hoặc kiểm tra JS không đủ bảo mật. Cần chỉ test âm DB/auth thật do N1 hoàn thiện, không lấy preview làm chứng cứ auth production.

**5. CSRF và Idempotency-Key khác nhau ra sao?**

CSRF hạn chế website khác lợi dụng cookie để gửi lệnh. Idempotency-Key giúp một thao tác retry không bị thực hiện nhiều lần. Một cái không thay cái còn lại. Server phải kiểm tra Origin/token và lưu receipt/key trong transaction đúng scope.

**6. Nếu bấm Lưu khi một phụ huynh khác đã sửa luật?**

Form gửi If-Match phiên bản đã đọc. Server phát hiện version cũ thì 409. UI yêu cầu tải lại, tránh ghi đè thay đổi của người khác. Không xóa If-Match chỉ để thao tác chạy qua.

**7. Tại sao không lưu token trong localStorage?**

Session dựa cookie theo thiết kế N1; localStorage chỉ chứa trạng thái thu sidebar. Dữ liệu JS có thể bị đọc nếu XSS, nên còn phải escape nội dung và dùng CSP. Cookie live cần thiết lập bảo mật/TLS phù hợp ở server.

**8. Nhập lý do có mã HTML thì sao?**

Reason được trim/giới hạn 500 ký tự ở model và hiển thị qua escapeHTML. Nó trở thành chữ, không thành thẻ/script. Reason là của con; response_reason là phản hồi của phụ huynh. Yêu cầu cũ thiếu lý do được báo thiếu, không tự tạo nội dung.

## Báo cáo và thuật toán

**9. Thời gian hoạt động tính từ đâu?**

Từ app_stop đã có duration_sec do agent ghi. Mỗi segment là `[ts-duration, ts)`. app_start không cộng thời gian nữa. Việc phát hiện foreground/idle và đo monotonic thuộc agent, báo cáo không thể tự sửa sự kiện đo sai.

**10. Chạy từ 23:50 đến 00:10 thì tính thế nào?**

Tạo hai cửa sổ ngày theo timezone, lấy giao của segment với mỗi cửa sổ. Ví dụ không có DST thì mỗi ngày nhận 600 giây. Adapter DB phải trả segment giao range dù timestamp kết thúc nằm sau ngày cuối.

**11. Sao không group theo ngày UTC luôn?**

Phụ huynh đọc ngày local. 18:00 UTC là 01:00 ngày sau ở Việt Nam. Dùng ZoneInfo còn xử lý DST nơi khác, không mặc định một ngày luôn đúng 24 giờ.

**12. Cùng event gửi lại hai lần?**

Khóa `(device_id,event_id)` cùng payload chỉ đếm một. Nếu ID giống nhưng payload khác thì 409 để phát hiện dữ liệu mâu thuẫn. N1 còn cần unique constraint khi ingest, vì dedupe lúc report không thay thế dedupe lưu trữ.

**13. Hai foreground segment trên cùng máy bị overlap?**

Sắp thứ tự ổn định rồi cắt phần đã bị segment trước chiếm bằng last_end theo device. 10:00–10:20 và 10:10–10:30 thành 30 phút tổng. Đây là quy tắc xử lý dữ liệu lỗi có tính xác định; agent vẫn phải tạo segment đúng.

**14. Hai máy chạy cùng lúc thì sao?**

Tổng hiện tại là tổng device usage, nên hai máy cùng dùng 10 phút tạo 20 phút. Nếu đề hoặc nhóm muốn “thời gian duy nhất theo trẻ” thì phải đổi semantics, hợp nhất interval xuyên device và cập nhật tests/UI. Không âm thầm đổi định nghĩa giữa báo cáo và quota.

**15. Domain được tính bao nhiêu phút?**

Domain chỉ có query_count. DNS query không cho biết trang còn mở hay người dùng còn đọc. Report không suy thời lượng web từ query. Muốn có thời gian truy cập cần nguồn đo khác và cân nhắc quyền riêng tư.

**16. Trung bình và top 10 tính thế nào?**

Trung bình chia tổng active_sec cho toàn bộ ngày được chọn, có cả ngày 0. Top app theo giây, top domain theo truy vấn; hòa điểm sắp theo tên để ổn định. UI làm tròn để đọc, dữ liệu xuất giữ đơn vị gốc.

**17. Đường cong có làm sai số liệu?**

Điểm lấy trực tiếp active_sec. Control y của đoạn Bézier nằm ở y hai đầu nên không tạo đỉnh vượt dữ liệu. Bảng số và CSV giữ nguyên dữ liệu. Đường mượt là cách trình bày, không dự báo hoạt động giữa hai ngày.

**18. Độ phức tạp?**

Sắp E segment O(E log E), duyệt từng segment qua tối đa 31 ngày, bộ nhớ O(E). Với dữ liệu lớn cần adapter query range đúng và có thể tối ưu aggregation/stream, nhưng phải giữ kết quả đối với các test timezone/overlap/dedupe.

## Tray và Windows

**19. Vì sao service và tray tách riêng?**

Service làm nhiệm vụ nền/quyền hệ thống; tray chạy trong user session để người dùng nhìn thấy và tương tác. Windows Session 0 không phải nơi đặt UI cho trẻ. N2 sở hữu service; N3 gọi IPC có phạm vi phương thức hẹp.

**20. Named pipe gửi JSON sao cần header?**

Byte stream không tự chỉ ra JSON kết thúc ở đâu. Bốn byte little endian ghi độ dài payload UTF-8, read_exact đọc đủ, giới hạn 64 KiB tránh cấp phát tùy ý. Phải đếm byte vì tiếng Việt có thể nhiều byte cho một ký tự.

**21. Biết mình đang nói chuyện với service thật bằng cách nào?**

Client lấy server PID từ pipe handle, kiểm tra token LocalSystem, đường dẫn và SHA-256 executable tin cậy. Phía server vẫn phải kiểm tra SID/session client và DACL. Mã native hiện có cần test trên máy lab với service thật; test framing không chứng minh đầy đủ xác minh peer.

**22. Vì sao UI không đứng khi service chậm?**

IPC chạy ở worker, kết quả về UI bằng Qt Signal. Có timeout và trạng thái chưa kết nối. Widget chỉ cập nhật trên UI thread. Một worker và busy flag tránh poll/request ghi đọc đè nhau.

**23. Cảnh báo 10/5/1 phút hoạt động ra sao?**

So remaining trước/sau, phát cảnh báo khi đi xuống qua ngưỡng, không phát lặp mỗi poll. Lần đầu kết nối không phát hàng loạt ngưỡng đã qua. Số remaining đến từ agent status, không đếm bằng timer giao diện.

**24. Tắt tray có làm agent chạy ẩn không?**

Thiết kế yêu cầu agent dừng khi không còn tray presence hợp lệ. N3 gửi presence định kỳ và false khi thoát; N2 phải có timeout heartbeat và thực thi việc dừng. Không chỉ dựa cờ true cũ còn trong RAM. Cần demo/test thật phần này khi tích hợp.

## Trạng thái, dữ liệu và phạm vi

**25. Bấm khóa máy trên web có nghĩa là đã khóa chưa?**

Response tạo command mới chỉ nghĩa là đã tiếp nhận. Chờ ACK của agent mới được xác nhận thực hiện. Preview chỉ ghi nhận lệnh mô phỏng. Không lấy toast “đã tạo lệnh” làm bằng chứng khóa Windows.

**26. Web còn 20 phút mà tray còn 15 phút?**

Web là báo cáo từ event đã đồng bộ; tray là trạng thái agent trực tiếp. Kiểm tra sync lag, idle, quota/bonus và policy version. Enforcement dùng agent, web không được tự mở khóa dựa số báo cáo. N1/N2 cần nối nguồn status/bonus live đầy đủ.

**27. Xóa dữ liệu khi thiết bị offline?**

Server tạo purge job/generation và trạng thái pending_agent. Khi agent nhận và xóa/ACK thì mới hoàn tất. Cần ngăn outbox cũ hồi sinh dữ liệu đã xóa bằng purge_generation. Phần N3 thể hiện trạng thái; protocol/DB/agent purge do N1/N2 hiện thực.

**28. 246 miền có nghĩa đã lọc đúng 95% chưa?**

Chưa. Đó là bộ ứng viên đủ số lượng/sáu nhóm, chưa manual review. Testset có 60 fixture, 50 miền công khai và 20 education control; 10 miền .test không tính là công khai. Phải chạy DNS lab với policy cụ thể, ghi TP/FP và mẫu số mới có số đo. HTTP title check chỉ là kiểm tra nguồn.

**29. Proxy HTTP/HTTPS làm ở đâu, khó chỗ nào?**

N1 sở hữu core proxy/DNS, N2 tích hợp lifecycle Windows; N3 thêm UI nếu có. DNS chặn theo domain, không đọc path HTTPS. CONNECT tunnel thường chỉ thấy host/port. Lọc path HTTPS cần cơ chế nhìn được nội dung sau TLS, chứng chỉ lab/đồng ý/rollback, hoặc giải pháp khác có giới hạn rõ. Đó là phần thưởng tùy chọn, chưa có trong phần N3 hiện tại.

**30. Có gì hơn giao diện skeleton ban đầu?**

Có màn hình thật và state/error/empty, form chính sách, chart+bảng/CSV, gửi/duyệt yêu cầu có lý do, diff audit, tray UI và thuật toán reporting được kiểm thử. Có thể chỉ source/test và demo hành vi cụ thể. Không suy từ hình đẹp thành kết luận điểm số hoặc toàn hệ thống hơn nhóm khác.

**31. AI hỗ trợ đến đâu?**

Ghi đúng công cụ/phạm vi file được hỗ trợ trong AI_USAGE. Ví dụ “AI hỗ trợ hiện thực ban đầu và tài liệu; em đã đọc từng cụm, chạy các test này, sửa các trường hợp này” chỉ nói nếu đã tự làm. Nếu chưa kiểm tra phần nào, nói rõ còn chờ. Không nhận đã viết tay hoặc kiểm chứng chức năng chưa làm.

**32. Vì sao giao diện dùng ba màu và chữ đậm?**

Nền kem giảm cảm giác nặng, chữ đen tạo tương phản, burgundy #800020 nhấn thao tác/số liệu. Segoe UI dùng đồng nhất; Semibold cho chữ thường và Bold cho heading/metrics theo yêu cầu người dùng. Nút có gradient/viền/bóng tạo độ nổi; animation giảm khi hệ thống yêu cầu. Sidebar thu gọn vẫn có label truy cập.

## Cách luyện trước buổi hỏi

Mỗi câu trả lời 20–40 giây, sau đó mở đúng hàm/test nếu được hỏi sâu. Tự sửa một nhãn UI, thêm một reason, tự tính ví dụ qua nửa đêm và chạy lại test. Chuẩn bị một flow thật đã tích hợp để đi từ thao tác→HTTP/IPC→state→DB/event→report; đánh dấu rõ bước nào còn dùng mock.

Khi không nhớ API Windows hoặc chưa test điều kiện cụ thể, nói đúng giới hạn rồi chỉ code và kế hoạch kiểm chứng. Đọc code của hai bạn ở mức hiểu luồng/ranh giới để giải thích hệ thống chung, không cần nhận làm thay phần họ.
