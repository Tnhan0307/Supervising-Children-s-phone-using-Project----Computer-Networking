# Dashboard và tray người 3

Web dùng HTML/Jinja2 và JavaScript modules. Cài thư viện bằng `python -m pip install -e ".[dev]"`, chạy `python -m dashboard.preview`, rồi mở `http://127.0.0.1:8765/login`. Bấm **Phụ huynh** hoặc **Con** để điền tài khoản mẫu, sau đó bấm **Đăng nhập**. Phụ huynh vào `/parent`, trẻ vào `/child` và chỉ đọc hồ sơ của mình. Có thể mở cửa sổ riêng tư để thử hai phiên song song.

Trên trang báo cáo, chọn khoảng ngày rồi bấm **Tải PDF** hoặc **Tải CSV**. PDF dùng Segoe UI trên Windows. Nếu máy chủ thiếu font hỗ trợ tiếng Việt, đặt `OGK_PDF_FONT` tới đường dẫn file TTF.

App live được mount trong `server.app` và dùng API xác thực của N1. Phụ huynh đăng nhập bằng tài khoản máy chủ, trẻ dùng mã child-view.

`web.py` lắp HTML/static, `static/app.js` điều khiển UI, `core.js` chứa helper/HTTP, `charts.js` vẽ chart. `icons.js`, `sidebar.js`, `motion.js` quản lý trình bày. `styles.css` giữ layout và `theme.css` là bảng màu/typography/độ nổi cuối.

Tray `python -m dashboard.tray --demo --show` cần cài extra windows và giữ web preview đang chạy. `preview_channel.py` dùng API loopback chung, `pipe_client.py` là transport Windows live. Không có fallback từ pipe lỗi sang demo. Native peer/service integration còn chờ N2.

Đọc [hướng dẫn chạy](../docs/PERSON3_RUNBOOK.md), [giải thích code](../docs/PERSON3_CODE_GUIDE.md), [ôn vấn đáp](../docs/PERSON3_VIVA.md), [kết quả kiểm tra](../docs/VERIFICATION.md).
