# Video demo dự kiến

Tệp cuối `demo/video.mp4`,5-7phút, tiếng Việt bằng thuyết minh hoặc phụ đề. N1 viết kịch bản/tài khoản mẫu; N2 quay và thuyết minh toàn bộ; N3 dựng/phụ đề. Cả nhóm thử kịch bản trước quay. Chưa có video trong khung.

| Đoạn | Thời lượng đề xuất | Người chuẩn bị nội dung |
|---|---|---|
| Kiến trúc, parent/child và tray minh bạch | 40s | N1/N3 |
| Ghép thiết bị, đổi lịch/quota từ dashboard | 60s | N1/N2/N3 |
| Quota ngắn, cảnh báo/ân hạn/khóa; app hash | 100s | N2/N3 |
| DNS, SafeSearch, lý do chặn, child request | 80s | N1/N2/N3 |
| Report/audit, offline/replay và xóa pending/ACK | 80s | N1/N2/N3 |
| Giới hạn và kết quả test thật | 30s | Cả nhóm |

Tổng đề xuất390s (6phút30). Nếu có proxy thưởng, điều chỉnh các đoạn để vẫn<=7phút, ghi rõ phạm vi lab.

- [ ] Build/commit và môi trường lab ghi rõ.
- [ ] Chuẩn bị dữ liệu mẫu, quyền đồng ý, tài khoản parent/child standard.
- [ ] Che password/token/key, IP riêng tư không cần thiết; không quay dữ liệu trẻ thật.
- [ ] Quota3phút có thể dựng tăng tốc hoặc cắt chờ, ghi rõ tăng tốc, không sửa kết quả.
- [ ] Mọi trạng thái applied dựa ACK thật; cảnh offline/purge giữ đúng pending.
- [ ] Âm thanh/phụ đề rõ, đủ5-7phút, xuất MP4 và xem lại từ đầu.

Nguồn clip thô đặt `demo/raw/` (gitignored). Video lớn chỉ đưa vào kênh nộp lớp hoặc Git LFS nếu nhóm thống nhất; không tự upload từ khung này.
