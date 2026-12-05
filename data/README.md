# Dataset mẫu và yêu cầu cuối

`classification.sample.json` có3miền trung tính để kiểm tra schema, tất cả unclassified và chưa review. Không coi là dữ liệu phân loại thực. `test_domains.sample.csv` chỉ minh họa cột, không thỏa bộ50/20giáo dục.

N3 chuẩn bị classification>=200 unique domains với category một trong6enum, nguồn và reviewed=true sau kiểm tra. Dữ liệu cần kiểm tra IDNA/PSL, không tự lấy hai nhãn cuối. Tạo testset60unique theo phụ lục: education20, entertainment10, social8, games7, DoH5, simulated-block10. Đánh dấu `in_test50` sao cho50unique và `education_control`20unique nằm trong50. Ghi denominator cho kết quả>=95% blocked và0FP.

Nguồn miền phải công khai/an toàn, không miền người lớn thật. Category age_inappropriate dùng miền mô phỏng trung tính cho test, không truy cập nội dung người lớn. `.test` chỉ dùng fixture/local resolver lab, không tính là miền công khai đã xác minh cho nghiệm thu. `example.com` có thể dùng minh họa trung tính nhưng không bịa nó là cổng giáo dục.

Default policy6-11 đề xuất education/entertainment allow, social/games/age_inappropriate/unclassified block. Exempt list ưu tiên cao nhất. N1/N3 cần duyệt, giải thích giới hạn và xử lý nội dung chưa phân loại; đây là đề xuất, không phải taxonomy đã được xác minh.

Danh sách miễn chặn trường/111/khẩn cấp phải thu thập và xác minh nguồn riêng, chưa có trong sample. SafeSearch mapping và DoH endpoint list cũng cần nguồn/phiên bản/ngày review khi hiện thực. DomainRecord schema được exporter sinh tại `domain_record.schema.json`.
