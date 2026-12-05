# Khung phụ lục kỹ thuật mạng M1-M6

N1/N2 điền kết quả thực, N3 ghép và xuất `docs/BaoCaoKyThuatMang.pdf` sau review. Các ô trống chưa thử, không suy ra đã đạt.

## M1 - Luồng gói tin, N1

Vẽ browser -> stub resolver -> local DNS proxy -> rule lookup -> reply, kèm upstream và UI giải thích. Ghi interface capture, display filter, packet number, query ID, thời điểm và tên miền an toàn. Đặt ảnh Wireshark thật trong docs/evidence khi có; chưa có ảnh capture trong khung.

## M2 - So sánh, N1

| Phương án | Độ chính xác | HTTPS | Chi phí hiện thực | Khả năng vượt | Hiệu năng | Nguồn và lý do chọn |
|---|---|---|---|---|---|---|
| hosts | | | | | | |
| DNS proxy | | | | | | |
| HTTP/HTTPS proxy | | | | | | |
| WFP | | | | | | |

Phân biệt HTTPS theo tên miền với đường dẫn đã mã hóa. Bổ sung nguồn primary khi phân tích. Hướng proxy thưởng ở PROXY_EXTENSION, chưa có kết quả thực.

## M3 - Bypass, N1 mạng/N2 Windows

| Kỹ thuật | Owner | Cách thử được đồng ý | Kết quả thực | Đối phó hoặc chấp nhận rủi ro | Bằng chứng |
|---|---|---|---|---|---|
| Đổi DNS thủ công | N1/N2 | | | | |
| DoH | N1 | | | | |
| DoT | N1 | | | | |
| VPN/proxy công cộng | N1 | | | | |
| IP trực tiếp | N1 | | | | |
| Safe Mode | N2 | | | | |
| Boot USB | N2 | | | | |
| Windows account khác | N2 | | | | |
| Kết thúc tiến trình | N2 | | | | |

## M4 - Hiệu năng, N2 với N1

| Metric | Workload và phương pháp | N>=30 | p50 | p95 | Đơn vị | Raw file | Giới hạn |
|---|---|---|---|---|---|---|---|
| CPU idle | | | | | % | | |
| CPU peak | | | | | % | | |
| RAM idle | | | | | MiB | | |
| RAM peak | | | | | MiB | | |
| DNS baseline | | | | | ms | | |
| DNS có agent | | | | | ms | | |
| Policy dashboard->agent | | | | | ms | | |
| Lệnh khẩn dashboard->agent | | | | | ms | | |

## M5 - Chịu lỗi, N2 với N1

| Lỗi | Hành vi mong đợi | Hành vi thực | Thời gian phục hồi | Mất/trùng dữ liệu | Bằng chứng |
|---|---|---|---|---|---|
| Mất mạng | Cache policy +outbox,expiry theo D04 | | | | |
| Server ngừng | Agent tiếp tục luật hợp lệ, reconnect bounded | | | | |
| Agent bị kết thúc | SCM recovery có tray gate, không làm hỏng DNS | | | | |

## M6 - Đồng bộ thời gian, N2

Mô tả UTC anchor, monotonic delta, persistence qua restart, ngưỡng lệch, rollover ngày theo timezone và log kỹ thuật chỉnh giờ. Thử lùi3h, nhảy tới ngày mới, reboot/offline, heartbeat time anchor mới. Điền pseudocode từ code thực, thời lượng so đồng hồ bấm tay và giải thích sai số.
