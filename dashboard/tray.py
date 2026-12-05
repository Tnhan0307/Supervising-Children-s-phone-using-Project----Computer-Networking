from shared.models import IPCRequest, IPCResponse


class TrayClient:
    async def call(self, request: IPCRequest) -> IPCResponse:
        raise NotImplementedError("N3: named-pipe client xác thực service; PySide6 ở user session")

    def run(self) -> None:
        raise NotImplementedError("N3: tray visible, hiện cảnh báo, ui_presence và màn hình minh bạch")
