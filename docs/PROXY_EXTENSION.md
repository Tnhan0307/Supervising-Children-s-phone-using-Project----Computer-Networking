# Mục thưởng proxy HTTP/HTTPS theo đường dẫn

## Phạm vi và trạng thái

Đề trang7 cho lựa chọn proxy HTTP/HTTPS cục bộ lọc theo đường dẫn hoặc WFP. Nhóm đang đề xuất hướng proxy bằng adapter mitmproxy. Đây là mục có thì tốt, làm sau các phần còn lại nếu tiến độ ổn. Chưa có nghiệp vụ proxy, chưa cài CA hoặc thay thiết lập trình duyệt. `ProxyConfig.enabled` mặc định false, app chưa đọc flag env; stub start luôn fail rõ.

## Phân công

| Người | Công việc |
|---|---|
| N1 chủ trì | `agent/path_proxy.py`, match domain/path, xử lý lỗi, ký và phát config theo device, giải thích HTTPS/CA và test |
| N2 hỗ trợ | Lifecycle trong service, cấu hình/khôi phục proxy, quản lý CA lab với đồng ý, UI-presence shutdown/rollback, tích hợp vào Windows lab |
| N3 hỗ trợ | Form rule đường dẫn, phản hồi lỗi/lý do chặn, cập nhật tài liệu và dựng đoạn video |

## Hợp đồng dự phòng

`PathProxy.decide(host, path) -> ProxyDecision`, `start()`, `stop()`. `ProxyConfig` gồm schema_version, enabled, rules. `PathRule` có domain ASCII, path_prefix bắt đầu `/`, action và reason. Chỉ path thuần, loại query/fragment trước xử lý; chuẩn hóa percent-encoding/Unicode, redirect và prefix boundary cần test trước khi chốt semantics. Pattern `/games` phải ghi rõ có match `/games2` hay chỉ `/games/`; đề xuất path-segment boundary. Hiện validator chỉ kiểm tra cú pháp, chưa match.

Parent GET/PUT `/api/v1/children/{child_id}/proxy-config` là route reserved trả501, dùng parent auth/CSRF/audit/If-Match. N1 phải bổ sung signed config envelope có device_id/config_version/effective_at/expires_at/key_version, domain-separated signing purpose và đường nhận của agent trước khi bật. Không gửi config chưa ký bằng kênh thứ hai để lách policy HMAC. N1/N2/N3 cùng review schema, API và examples khi mở rộng.

## Giới hạn HTTPS và dữ liệu

Proxy tunnel CONNECT thông thường chỉ chuyển byte mã hóa. Để lọc path HTTPS, client lab phải tin CA của proxy và proxy giải mã TLS trên kết nối đó. Certificate pinning hoặc app bỏ proxy có thể làm phương án không áp dụng được. N1/N2 phải ghi giới hạn và đo thật, không coi demo một trình duyệt là bao phủ toàn máy.

host/path chỉ dùng tạm trong RAM để quyết định. Tắt flow persistence, request/response body capture và access log chứa URL. Không đọc nội dung tài liệu/tin nhắn; không gửi flow bên thứ ba. Hoạt động ghi về server chỉ dùng đúng ActivityEvent, subject là registrable domain. Đây là thiết kế cần kiểm chứng với tool, chưa có cấu hình privacy production trong khung.

## Thử nghiệm đề xuất

- HTTP và HTTPS lab có hai path `/lessons` được phép và `/games` bị chặn, trang demo do nhóm kiểm soát.
- Lý do chặn hiển thị, domain miễn chặn vẫn truy cập được.
- Chứng chỉ sai/hết hạn, app pin cert, tắt proxy, UI crash, stop service, gỡ CA và rollback cấu hình.
- Kiểm tra log/file output không chứa URL/body, kiểm tra rule version và retry apply.
- N1 viết kịch bản; N2 quay/thuyết minh; N3 ghép đoạn vào video tổng5-7 phút.

Nguồn để nghiên cứu khi hiện thực gồm [mitmproxy HTTPS flow](https://docs.mitmproxy.org/stable/concepts/how-mitmproxy-works/) và [CA certificates](https://docs.mitmproxy.org/stable/concepts/certificates/). M2 vẫn phải so sánh WFP theo đề, kể cả khi chọn proxy cho mục thưởng.
