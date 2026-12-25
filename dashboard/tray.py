"""Tray UI user-session. --demo dùng dữ liệu hư cấu, --pipe nối service N2."""

import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys
from uuid import uuid4
from dashboard.pipe_client import TrayClient, WindowsPipeChannel, crossed_warnings
from shared.models import ChildRequestInput, IPCRequest, IPCResponse, TrayStatus


def make_window(client, *, demo=False, dashboard_url="http://127.0.0.1:8765/child"):
    from PySide6.QtCore import QObject, QTimer, Signal, QUrl, Qt
    from PySide6.QtGui import (
        QAction,
        QColor,
        QDesktopServices,
        QIcon,
        QFont,
        QPainter,
        QPixmap,
    )
    from PySide6.QtWidgets import (
        QApplication,
        QDialog,
        QInputDialog,
        QLabel,
        QMenu,
        QMessageBox,
        QPushButton,
        QSystemTrayIcon,
        QVBoxLayout,
    )

    class Bridge(QObject):
        result = Signal(object, bool)
        failed = Signal(str, bool)

    class TrayWindow(QDialog):
        def __init__(self):
            super().__init__()
            self.setWindowTitle("Góc của con · OpenGuard Kids")
            self.setFont(QFont("Segoe UI", 10, QFont.Weight.DemiBold))
            self.setMinimumWidth(390)
            self.setStyleSheet(
                'QDialog,QMessageBox,QInputDialog{background:#f5f0e8} QLabel{color:#282326;font-family:"Segoe UI";font-size:14px;font-weight:600} QPushButton{background:#800020;color:#fff7ed;border:0;border-radius:9px;padding:12px;font-family:"Segoe UI";font-size:14px;font-weight:600} QPushButton:hover{background:#4c1427}'
            )
            layout = QVBoxLayout(self)
            layout.setContentsMargins(28, 26, 28, 26)
            layout.setSpacing(16)
            layout.addWidget(QLabel("OpenGuard Kids"))
            title = QLabel("Thời gian của con")
            title.setStyleSheet("font-size:27px;font-weight:700")
            layout.addWidget(title)
            self.remaining = QLabel("Đang kết nối…")
            self.remaining.setStyleSheet(
                "font-size:36px;color:#800020;font-weight:700;padding:12px 0"
            )
            layout.addWidget(self.remaining)
            self.status = QLabel("Đang đọc trạng thái từ ứng dụng hỗ trợ.")
            self.status.setTextFormat(Qt.TextFormat.PlainText)
            self.status.setWordWrap(True)
            layout.addWidget(self.status)
            for text, handler in [
                ("Con muốn xin thêm 15 phút", self.ask_time),
                ("Báo trang bị chặn nhầm", self.wrong_block),
                (
                    "Xem báo cáo của con",
                    lambda: QDesktopServices.openUrl(QUrl(dashboard_url)),
                ),
            ]:
                button = QPushButton(text)
                button.clicked.connect(handler)
                layout.addWidget(button)
            privacy = QLabel(
                "Tên ứng dụng, tên miền và thời lượng được ghi nhận.\nEm được biết lý do chặn và xem phản hồi của phụ huynh."
            )
            privacy.setWordWrap(True)
            privacy.setStyleSheet("font-size:12px;color:#807267")
            layout.addWidget(privacy)
            if demo:
                layout.addWidget(QLabel("Bản xem thử · Dữ liệu mô phỏng"))
            self.bridge = Bridge()
            self.bridge.result.connect(self.received)
            self.bridge.failed.connect(self.failure)
            self.executor = ThreadPoolExecutor(
                max_workers=1, thread_name_prefix="ogk-tray-ipc"
            )
            self.polling = False
            self.submitting = False
            self.quitting = False
            self.previous_remaining = None
            self.previous_agent_state = None
            self.tray = QSystemTrayIcon(self)
            image = QPixmap(64, 64)
            image.fill(QColor("#800020"))
            painter = QPainter(image)
            painter.setPen(QColor("#fff3df"))
            font = painter.font()
            font.setPixelSize(47)
            font.setBold(True)
            painter.setFont(font)
            painter.drawText(image.rect(), 0x84, "o")
            painter.end()
            self.tray.setIcon(QIcon(image))
            self.tray.setToolTip("OpenGuard Kids · Giao diện hỗ trợ đang hiển thị")
            menu = QMenu()
            for text, handler in [
                ("Thời gian của con", self.show),
                ("Đóng giao diện hỗ trợ", self.shutdown),
            ]:
                action = QAction(text, self)
                action.triggered.connect(handler)
                menu.addAction(action)
            self.tray.setContextMenu(menu)
            self.tray.activated.connect(
                lambda reason: (
                    self.show()
                    if reason == QSystemTrayIcon.ActivationReason.Trigger
                    else None
                )
            )
            self.timer = QTimer(self)
            self.timer.setInterval(2000)
            self.timer.timeout.connect(self.poll)

        def start(self):
            if not QSystemTrayIcon.isSystemTrayAvailable():
                self.presence(False)
                raise RuntimeError(
                    "Không có system tray. Agent cần giữ trạng thái dừng."
                )
            self.tray.show()
            if not self.tray.isVisible():
                self.presence(False)
                raise RuntimeError("Không hiển thị được biểu tượng hỗ trợ")
            self.tray.showMessage(
                "OpenGuard Kids đang chạy",
                "Con có thể xem thời gian còn lại, báo cáo và gửi yêu cầu ở biểu tượng này.",
            )
            self.timer.start()
            self.poll()

        def presence(self, visible):
            try:
                asyncio.run(
                    client.call(
                        IPCRequest(
                            request_id=uuid4(), method="ui_presence", ui_visible=visible
                        )
                    )
                )
            except Exception:
                pass

        def submit(self, request):
            if self.quitting:
                return
            if self.submitting:
                self.status.setText("Yêu cầu trước đang được gửi.")
                return
            self.submitting = True
            self.status.setText("Đang gửi yêu cầu…")

            def task():
                try:
                    response = asyncio.run(client.call(request))
                    self.bridge.result.emit(response.result, False)
                except Exception as exc:
                    self.bridge.failed.emit(str(exc), False)

            self.executor.submit(task)

        def poll(self):
            if self.quitting:
                return
            if not self.tray.isVisible():
                self.shutdown()
                return
            if self.polling or self.submitting:
                return
            # Presence cũng phải ở worker, không để IPC timeout làm đứng UI.
            self.polling = True

            def task():
                if self.quitting:
                    return
                self.presence(True)
                try:
                    self.bridge.result.emit(
                        asyncio.run(
                            client.call(IPCRequest(request_id=uuid4(), method="status"))
                        ).result,
                        True,
                    )
                except Exception as exc:
                    self.bridge.failed.emit(str(exc), True)

            self.executor.submit(task)

        def received(self, result, from_poll):
            if self.quitting:
                return
            if from_poll:
                self.polling = False
            else:
                self.submitting = False
            if isinstance(result, TrayStatus):
                self.remaining.setText(f"{result.remaining_sec // 60} phút còn lại")
                reason = result.reason or "Quy tắc hiện tại do phụ huynh thiết lập."
                if result.set_by:
                    reason += f"\nNgười đặt luật: {result.set_by}"
                if not self.submitting:
                    self.status.setText(reason)
                warnings = crossed_warnings(
                    self.previous_remaining, result.remaining_sec
                )
                self.previous_remaining = result.remaining_sec
                if warnings:
                    self.tray.showMessage(
                        "Sắp đến giờ nghỉ",
                        f"Còn {min(warnings) // 60} phút theo bộ đếm. Con nhớ lưu bài nhé.",
                    )
                just_locked = (
                    result.agent_state == "locked"
                    and self.previous_agent_state != "locked"
                )
                self.previous_agent_state = result.agent_state
                if just_locked:
                    self.show()
                    self.tray.showMessage(
                        "Vì sao con bị khóa?",
                        result.reason or "Hết thời gian theo quy tắc của phụ huynh.",
                    )
            else:
                self.status.setText("Đã gửi yêu cầu.")
                QMessageBox.information(
                    self,
                    "Đã ghi nhận",
                    "Yêu cầu đang chờ phụ huynh phản hồi."
                    + ("\nĐây là dữ liệu mô phỏng." if demo else ""),
                )

        def failure(self, message, from_poll):
            if self.quitting:
                return
            if from_poll:
                self.polling = False
                self.remaining.setText("Chưa kết nối")
            else:
                self.submitting = False
            if not self.submitting:
                self.status.setText(message)

        def request_reason(self):
            reason, accepted = QInputDialog.getMultiLineText(
                self,
                "Lý do gửi yêu cầu",
                "Con cần thêm thời gian hoặc mở trang này để làm gì?",
            )
            if not accepted:
                return None
            reason = reason.strip()
            if not 1 <= len(reason) <= 500:
                QMessageBox.warning(
                    self, "Nhập lý do", "Con hãy nhập lý do từ 1 đến 500 ký tự."
                )
                return None
            return reason

        def ask_time(self):
            reason = self.request_reason()
            if reason is None:
                return
            self.submit(
                IPCRequest(
                    request_id=uuid4(),
                    method="more_time",
                    child_request=ChildRequestInput(
                        request_id=uuid4(),
                        kind="more_time",
                        requested_sec=900,
                        reason=reason,
                    ),
                )
            )

        def wrong_block(self):
            domain, accepted = QInputDialog.getText(
                self, "Báo chặn nhầm", "Tên miền, ví dụ library.example.com"
            )
            if accepted:
                reason = self.request_reason()
                if reason is None:
                    return
                try:
                    body = ChildRequestInput(
                        request_id=uuid4(),
                        kind="wrong_block",
                        domain=domain.strip().lower(),
                        reason=reason,
                    )
                except ValueError:
                    QMessageBox.warning(
                        self,
                        "Kiểm tra tên miền",
                        "Chỉ nhập tên miền, bỏ https:// và đường dẫn.",
                    )
                    return
                self.submit(
                    IPCRequest(
                        request_id=uuid4(), method="wrong_block", child_request=body
                    )
                )

        def shutdown(self):
            self.quitting = True
            self.timer.stop()
            self.presence(False)
            self.tray.hide()
            self.executor.shutdown(wait=False, cancel_futures=True)
            QApplication.instance().quit()

        def closeEvent(self, event):
            event.ignore()
            self.hide()

    return TrayWindow()


def main():
    parser = argparse.ArgumentParser(description="Tray UI người 3")
    parser.add_argument("--demo", action="store_true")
    parser.add_argument("--preview-url", default="http://127.0.0.1:8765")
    parser.add_argument("--show", action="store_true")
    parser.add_argument("--pipe")
    parser.add_argument("--service-executable", type=Path)
    parser.add_argument("--service-sha256")
    parser.add_argument("--dashboard-url", default="http://127.0.0.1:8765/child")
    args = parser.parse_args()
    if args.demo:
        from dashboard.preview_channel import PreviewAPIChannel

        channel = PreviewAPIChannel(args.preview_url)
    else:
        if not all([args.pipe, args.service_executable, args.service_sha256]):
            parser.error(
                "Cung cấp --demo hoặc đủ --pipe, --service-executable, --service-sha256"
            )
        channel = WindowsPipeChannel(
            args.pipe, args.service_executable, args.service_sha256
        )
    from PySide6.QtWidgets import QApplication, QMessageBox

    app = QApplication(sys.argv[:1])
    app.setQuitOnLastWindowClosed(False)
    window = make_window(
        TrayClient(channel), demo=args.demo, dashboard_url=args.dashboard_url
    )
    try:
        window.start()
    except RuntimeError as exc:
        QMessageBox.critical(None, "Không thể chạy tray", str(exc))
        return 1
    if args.show:
        window.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
