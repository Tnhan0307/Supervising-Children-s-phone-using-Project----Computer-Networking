# Hợp đồng tích hợp v1

## Nguồn schema và endpoint

Source chuẩn là `shared/models.py`, `shared/protocols.py`, `server/routes/control.py`, `server/routes/reports.py`. [API_REFERENCE](API_REFERENCE.md) và [openapi.json](openapi.json) sinh từ app bằng `python -m tools.export_contracts`. Mỗi endpoint có owner/caller/auth/checks/timeout/retry trong `x-contract`. Tham số bắt buộc, kiểu, optional, đơn vị, response/errors xem schema OpenAPI. Ví dụ request/response ở reference được validate tự động, chỉ là fixture minh họa. Endpoint thật hiện trả 501.

Prefix HTTP `/api/v1`, envelope `schema_version=1.0`. UUID dùng chuỗi canonical, thời gian UTC ISO8601 tới giây có `Z` hoặc `+00:00`, duration dùng giây nguyên >=0. Strict extra-forbid để lộ lỗi tích hợp. Đổi field/enum cần đồng bộ và tăng schema version, không âm thầm bỏ field không hiểu; version sai trả 422. Thêm phiên bản major mới khi thay nghĩa hoặc yêu cầu bắt buộc, giữ v1 tới khi mọi agent nâng cấp.

## Auth, status, timeout

Cookie `ogk_session` HttpOnly, Secure, SameSite=Lax, session server-side 12h. Mọi ghi từ web có CSRF token qua `X-CSRF-Token`, so khớp session + kiểm tra Origin. CORS same-origin, không cho wildcard credentials. Logout hủy server session, clear cookie. Parent/child-view/admin giới hạn ownership tại query, trả 404 khi object ngoài scope để tránh lộ tồn tại. Auth lỗi 401, quyền/CSRF lỗi 403.

Device `Authorization: Bearer ...`, access 900s, refresh rotate (đề xuất 30 ngày). Device ID trên path/body/event phải khớp token và child mapping DB. Device bị revoke trả 410, không refresh lại bằng token cũ. Không dùng parent cookie để gọi device endpoints. Login/enroll/refresh/view-code là public route có rate limit, bí mật trao đổi và transaction riêng; public không có nghĩa được bỏ kiểm tra.

Cookie/security và DB dependencies hiện fail 501, chưa có bảo vệ thật. Child-view session được parent tạo code riêng qua `/children/{child_id}/view-codes`, đổi tại `/auth/child-session`; namespace tách enroll. N3 gọi cùng report/audit endpoints bằng session role child-view. Hai GET reports/audit dùng dependency `reader`, nhận cookie hoặc device bearer được map thành child-view đúng child sở hữu để N2 proxy qua IPC. Device không được gọi auth/session, auth/logout hoặc các mutation parent bằng reader token; chỉ hai GET được dùng adapter này. Các route còn lại dùng parent/viewer/device tương ứng.

Mọi POST/PUT/DELETE yêu cầu `Idempotency-Key: UUID`; PUT yêu cầu `If-Match: "<version>"` (tạo lần đầu `"0"`). N1 hiện thực storage key theo principal + operation, TTL đề xuất 24h; không lưu password/token plaintext trong idempotency store. Refresh/enroll retry cùng key trong TTL trả cùng issued result được mã hóa ở storage, quá TTL yêu cầu enroll lại hoặc đăng nhập lại. Body khác cùng key, If-Match stale hoặc event body khác cùng ID trả 409. Không tự retry 401/403/404/409/410/422. 429 theo Retry-After. Transport timeout 10s, retry 1/2/4s + jitter, giữ ID; sau đó đệm offline. Lệnh gấp có SLA <5s nên theo WSS, không chờ HTTP timeout.

Schema lỗi do input không hợp lệ trả 422 cả request và không ghi phần nào. App trả lỗi validation rút gọn để tránh phản chiếu password/token. 503 đã khai báo, N1 cần trả503 + Retry-After khi có sự cố DB/upstream. JSON lỗi có `schema_version`, `error.code/message/owner`; HTTP exception của framework cũng được bọc envelope rút gọn. Error list chính có trong OpenAPI.

## Policy, lịch và chữ ký

PolicyInput có quota ngày thường/cuối tuần, schedule IANA timezone + ma trận Mon-Sun 7x48, danh sách app tên+SHA256, danh sách miền, đủ 6 category và SafeSearch. Khuyến nghị mặc định 6-11 tuổi ở tài liệu dữ liệu; chưa tự cấp policy. N1 bỏ qua/ghi đè set_by từ client bằng principal thật khi tạo audit. Policy GET là bản theo device, version tăng riêng theo child; mọi device của child nhận payload có đúng device_id của mình.

N1 validate effective_at/expires_at, cấp version monotonic trong transaction, ký. N2 kiểm tra device/child, expiry, key_version và version đã lưu trước apply, từ chối downgrade hoặc version bằng nhưng digest khác. effective_at theo UTC server anchor. Slot 0 là 00:00-00:30, slot 47 là 23:30-24:00, cuối tuần là Saturday/Sunday. DST dùng timezone database, ngày 23/25h vẫn ánh xạ local wall slot, thời lượng thực cộng theo monotonic. Lịch cấm cần hiệu lực <=5s, policy đổi <=60s; SLA phải đo cuối kỳ.

Canonical bytes là `rfc8785.dumps(policy.model_dump(mode="json"))`, UTF-8, bao gồm tất cả field kể cả default và null. Signature ngoài là HMAC-SHA256 lowercase hex, khóa random >=32 bytes riêng cho device/key_version, compare constant-time. Key rotation có current/previous có thời hạn; không nhận key_version không biết hoặc lấy key từ payload. Agent chỉ có verify key được DPAPI bảo vệ, parent UI không nhận key. Test vector trong [fixture](../tests/fixtures/policy_signature.json) dùng khóa public chỉ cho test; chưa có code cấp/xác minh khóa sản phẩm.

N2 cộng quota từ monotonic, không dùng wall clock để tăng allowance. Dùng UTC server anchor + monotonic delta, persistence budget để chống restart/time rollback. Heartbeat đối chiếu UTC, ngưỡng cảnh báo đề xuất 120s. Không reset ngày chỉ vì client đổi giờ. Quyết định offline hết hạn theo D04 cần test.

## Command nhận qua heartbeat và WebSocket

WSS `/api/v1/devices/{device_id}/commands/ws`, N1 owner, N2 caller. Authorization header device, TLS/pinning, xác thực trước accept và đóng/reauth khi token hết hạn/revoke. Frame server `Command`, không có wrapper thứ hai; ACK qua HTTP endpoint dùng CommandAck. Ping 20s, mất pong 10s reconnect 1/2/4s jitter. Schema WSS nằm trong models; WSS không thuộc paths OpenAPI chuẩn.

Một command_id dùng ở cả hai kênh. Durable ledger N2 theo `(device_id,command_id)` với intent/result; trạng thái server pending -> delivered -> applied/rejected/failed. Delivery lặp trả ACK already_applied với applied_at gốc. Thêm giờ được biểu diễn bằng allowance ledger unique command_id rồi tính lại tổng, không làm `quota += 900` trên mỗi delivery. Lock/unlock áp desired state có thể gọi lại an toàn. Commit intent/allowance và persistence trong transaction, apply OS side effect từ desired state, sau crash reconcile trước ACK. Command quá hạn reject, ACK body/path phải khớp ID; server không coi đã gửi là applied. Timeout/lỗi không báo thành công giả.

## Activity event và partial receipt

ActivityEvent chỉ có `ts, device_id, child_id, type, subject, duration_sec, policy_id`. Enum chính xác 9 giá trị trong đề. `subject` app là basename exe, domain là registrable domain đã chuẩn hóa bằng PSL được ghim offline, hệ thống dùng null. Qname đầy đủ chỉ sống tạm trong DNS core. Validation cú pháp miền không thay thế kiểm tra PSL, N1 phải xử lý `example.co.uk` đúng. Không URL, path, title hay nội dung trong event.

EventBatch chứa batch_id, purge_generation, items; mỗi EventItem chứa event_id + event 7 trường. Batch 1-200 items. Unique `(device_id,event_id)` bền vững qua retry và hết batch, payload digest phát hiện ID reuse. batch_id dùng correlation, không thay event_id. N1 kiểm tra ownership từng item trong transaction trước cập nhật report. Pydantic 422 => cả batch bị từ chối, client sửa envelope và không giả định item nào đã nhận.

Request hợp lệ có thể nhận một phần về nghiệp vụ: HTTP 200 BatchReceipt có đúng một receipt mỗi input ID gồm accepted/duplicate/rejected/retry. accepted+duplicate bỏ khỏi outbox; rejected vĩnh viễn không gửi lại, chỉ giữ mã lỗi tối thiểu trong trạng thái kỹ thuật; retry giữ nguyên event_id/payload, gom batch_id mới. Nếu response thiếu ID hoặc mất mạng, retry các ID chưa biết, server dedupe. Không sửa body để tái dùng event_id. Chỉ app_stop có duration >0, app_start là mốc và domain_query là số truy vấn. N2 tạo foreground segments không chồng lắp, có checkpoint riêng, reports không cộng heartbeat.

## Xóa dữ liệu và agent offline

DELETE `/children/{child_id}/data` là job có pending_agent, không hứa đã xóa đồng thời khi mất mạng. N1 transaction tăng purge_generation, chặn upload từ generation cũ, xóa events/aggregates/requests/audit activity liên quan, tạo tombstone tối thiểu và purge commands cho từng device. N2 nhận generation mới qua heartbeat trước khi replay, dừng uploader, xóa cache/outbox/ledger cũ, reset local usage và ACK deletion. Sau đó lấy policy mới và gửi generation mới. Request cũ đang bay kiểm tra generation trong cùng transaction ghi để không lọt qua barrier.

Replay generation cũ trả 409 STALE_GENERATION, không ghi lại dữ liệu đã xóa. Job completed chỉ khi tất cả thiết bị ACK. Thiết bị đã revoke mà chưa ACK vẫn phải hiển thị pending với hướng dẫn cleanup lab, không giả định disk đã xóa. Tombstone tối thiểu tồn tại đến cleanup/revoke và hết thời hạn token; không chứa hoạt động. Cần chốt riêng retention control records trong PRIVACY.

## Public Python interface và IPC

| Interface | Owner / caller | Input, output | Lỗi và timing |
|---|---|---|---|
| Clock.monotonic_sec | N2 / AgentRuntime | float giây monotonic | Fake chỉ test; không dùng làm UTC |
| Enforcer.apply_policy/apply_command_once/stop_when_ui_unavailable | N2 / scheduler, transport, watchdog | Policy/Command -> None hoặc ACK | Reject signature/version trước apply; ledger như trên; TODO hiện raise |
| DeviceTransport.fetch_policy/send_events | N1 protocol adapter, N2 dùng | UUID -> SignedPolicy; UUID+EventBatch -> BatchReceipt | HTTP auth/retry/timeout như trên, pin bắt buộc |
| EventRepository.ingest_batch | N1 / events route | device UUID + batch -> receipt | Atomic ownership/dedupe/generation; lỗi không tăng report |
| ScopedSession.report_for_child | N1 / reporting N3 | principal+child UUID+ISO dates -> ActivityReport | WHERE scope trước aggregation; ngoài scope 404; N3 không mở DB riêng |
| IPCClient.call / IPCServer.serve_authenticated_session | N3 client, N2 server | IPCRequest -> IPCResponse | 2s RPC timeout; 64KiB frame max; request_id correlation |
| DNSCore.resolve/registrable_domain | N1 / Windows adapter N2 | DNSQuery + Policy -> DNSResult; qname -> registrable domain | upstream 2s, tối đa 1 retry, tổng 4s; report error rõ; không chặn miền exempt |
| DNSCore.classify/safesearch_mapping | N1 / DNSCore.resolve | qname ASCII -> Category hoặc SafeSearchMapping/None | Chỉ lookup local, fallback unclassified; mapping chỉ dùng sau khi review nguồn |
| PathProxy.decide/start/stop | N1 / lifecycle N2 | host+path -> ProxyDecision | Mục thưởng. 2s decision budget, lỗi hiển thị; chưa triển khai |

Named pipe dự kiến `\\.\pipe\OGK.<device_id>.<session_id>` ở Windows. Frame 4-byte unsigned little-endian length rồi UTF-8 JSON IPCRequest, max64KiB. Service tạo explicit DACL chỉ SYSTEM + SID child hiện tại + administrators, từ chối remote clients. Authenticate peer qua OS impersonation/token SID + session ID rồi RevertToSelf, server giữ allowlist method. Không tin SID/session do JSON gửi lên. Tray kiểm tra server pipe thuộc service được cài đúng, chống pipe squatting; N2/N3 cần test ACL thực.

Method status/report/audit read-only; more_time/wrong_block chỉ tạo request; ui_presence chỉ thông báo icon visible. report_range optional chỉ với report, thiếu thì lấy hôm nay theo policy timezone. Audit có cursor và limit1-20 (mặc định5), chỉ method audit nhận các tham số này. Nếu frame báo cáo/audit vượt64KiB thì trả FRAME_TOO_LARGE và UI giảm limit hoặc mở child-view web, không gửi frame quá cỡ. Không có method unlock/apply-policy từ child. request_id dùng dedupe cho yêu cầu ghi, retry cùng body, lỗi bằng IPCResponse.error. ui_presence mỗi2s, timeout6s, chờ startup tối đa10s; chưa visible thì chưa bật enforcer. UI báo visible=false hoặc crash/timeout thì service dừng và cleanup DNS/proxy an toàn. Service Recovery không được khởi động lại enforcement khi UI chưa có.

DNSCore ưu tiên miễn chặn an toàn, sau đó rule phù hợp, category default và SafeSearch. Phải xử lý label boundary khi match subdomain, TTL, A/AAAA và loop upstream khác 127.0.0.1; raw DNS UDP/TCP listener là adapter N2. DNSResult chỉ là quyết định, chưa có packet encoder/decoder. DNS không dựng trang chặn HTTPS bằng giả chứng chỉ; N2/N3 hiển thị lý do qua tray. Default 6-11 tuổi cần nhóm duyệt; SafeSearch mappings phải xác minh nguồn chính thức khi hiện thực.

## Reporting, audit và requests

N3 chỉ tổng hợp dữ liệu nằm trong scope principal do N1 cấp. `start_day/end_day` là ngày local theo timezone policy, inclusive, max31 ngày, ReportRange có validation khoảng ngày. top_apps có duration_sec, top_domains dùng query_count, duration_sec=0 cho miền. Ngày active_sec từ foreground app_stop segments đã dedupe, app_start không cộng. Child-view xem cùng số liệu.

Request more_time có requested_sec, wrong_block có domain chuẩn hóa; không gửi free-text/URL. Quyết định cần reason và audit, approve more_time sinh một add_time command. wrong_block approve tạo policy version mới sau xác nhận parent, không trực tiếp mở mọi miền. Danh sách children/devices/requests/audit có cursor opaque và limit1-100, next_cursor=null khi hết. Audit/requests newest first ổn định theo ts+ID; children/devices theo UUID tăng dần. Cursor phải được ràng buộc scope/query, không cho client đổi scope qua cursor.

## Nguồn kỹ thuật đã tham khảo

- [FastAPI response models và OpenAPI](https://fastapi.tiangolo.com/tutorial/response-model/).
- [Pydantic validation](https://docs.pydantic.dev/latest/concepts/validators/).
- [Named pipe security](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights).
- [Chứng chỉ proxy lab](https://docs.mitmproxy.org/stable/concepts/certificates/).

Các nguồn trên hỗ trợ thiết kế API và adapter; chưa chứng minh sản phẩm đáp ứng bảo mật hay nghiệm thu.

## Phần bổ sung N3 ngày 10/12/2026

HTML tại /, /reports, /policies, /requests, /devices, /audit, /privacy, /child, /login và assets không xuất hiện trong OpenAPI nghiệp vụ. Dữ liệu đi qua cùng-origin /api/v1 với cookie/CSRF của N1. Preview là app riêng chỉ mở loopback, không thay cơ chế auth live.

GET child profile và GET policy/version trả Child/PolicyView; POST child web request nhận WebChildRequest (device_id + input request), phải kiểm tra child/session/device ownership. Các route này do N1 hiện thực trong ui_contracts. ChildRequestInput có reason optional cho dữ liệu cũ, tối đa500 ký tự; UI mới bắt buộc. N1/N2 chuyển đầy đủ field này. Xem [API_REFERENCE](API_REFERENCE.md) và [INTEGRATION](INTEGRATION.md).

ScopedSession.read_activity trả ReportSource đã authorize. Timezone từ policy đáng tin. Phải trả đoạn app_stop giao range kể cả kết thúc ngoài range. N3 tổng hợp, không mở DB/session/auth thứ hai. Report không gán thời lượng cho domain_query; tổng nhiều máy là device usage.
