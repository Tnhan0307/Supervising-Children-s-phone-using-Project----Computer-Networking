# Dashboard và tray người 3

Web dùng HTML/Jinja2 + JavaScript modules, không có npm build. Chạy `python -m dashboard.preview`, mở `http://127.0.0.1:8765/` để thử dữ liệu hư cấu. App live được mount trong `server.app` và cần API/auth/DB của N1.

`web.py` lắp HTML/static, `static/app.js` điều khiển UI, `core.js` chứa helper/HTTP, `charts.js` vẽ chart. `icons.js`, `sidebar.js`, `motion.js` quản lý trình bày. `styles.css` giữ layout và `theme.css` là bảng màu/typography/độ nổi cuối.

Tray `python -m dashboard.tray --demo --show` cần cài extra windows và giữ web preview đang chạy. `preview_channel.py` dùng API loopback chung, `pipe_client.py` là transport Windows live. Không có fallback từ pipe lỗi sang demo. Native peer/service integration còn chờ N2.

Đọc [hướng dẫn chạy](../docs/PERSON3_RUNBOOK.md), [giải thích code](../docs/PERSON3_CODE_GUIDE.md), [ôn vấn đáp](../docs/PERSON3_VIVA.md), [kết quả kiểm tra](../docs/VERIFICATION.md).
