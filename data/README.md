# Dữ liệu phân loại và fixture kiểm thử

Cập nhật 10/12/2026. Các file `.sample` cũ chỉ phục vụ schema. Bộ ứng viên mới nằm trong `classification.json`, `test_domains.csv` và `source_review.json`.

`classification.json` có **246 unique records** thuộc đủ sáu Category. 236 miền công khai là ứng viên có nguồn URL, 10 miền `.test` mô phỏng age_inappropriate. Tất cả giữ `reviewed=false` vì kiểm tra HTTP/tiêu đề không thay thế review nội dung theo lứa tuổi. Không có miền người lớn thật, không truy cập nội dung đó để test.

| Nhóm test | Số miền | Trong bộ 50 công khai | Kỳ vọng theo policy fixture |
|---|---:|---|---|
| Giáo dục | 20 | Có, đồng thời là education_control | allow |
| Giải trí | 10 | Có | allow |
| Mạng xã hội | 8 | Có | block |
| Trò chơi | 7 | Có | block |
| DoH endpoint | 5 | Có | block theo danh sách endpoint cần N1 áp dụng |
| Chặn mô phỏng `.test` | 10 | Không | block trong lab |

Các cột in_test50, education_control, public_domain, expected_block giữ mẫu số rõ ràng. Bộ testset là fixture với kỳ vọng theo policy, không phải số đo thực tế hoặc xác nhận an toàn chung của từng site. Miền public có thể đổi nội dung hoặc trả 403/timeout; nhóm phải duyệt lại trước nghiệm thu.

`source_review.json` lưu HTTP status/title/final URL hoặc tên lỗi ở lần kiểm tra ngày 10/12. Trường scope ghi rõ giới hạn. Đại học Huế thay cho miền qu.edu.vn chưa xác định. Không tự đổi reviewed=true khi chỉ thấy HTTP 200.

N1/N3 cần kiểm tra PSL/IDNA và phạm vi subdomain, xác minh category, ghi reviewer/ngày và lấy phiên bản dữ liệu được duyệt. Không tự tách hai nhãn cuối vì có public suffix nhiều nhãn như .edu.vn. Thu thập danh sách miễn chặn trường/111/khẩn cấp riêng với nguồn; nhóm education không tự động là exempt list đầy đủ.

Đo tỷ lệ lọc trên máy lab bằng DNS core thật của N1, công bố policy và mẫu số blocked/control. Các domain .test chỉ dùng local fixture/resolver lab, không tính thành miền công khai đã xác minh. Chưa có kết quả >=95% hoặc 0 false positive trong bộ dữ liệu hiện tại. Xem [TEST_PLAN](../docs/TEST_PLAN.md).
