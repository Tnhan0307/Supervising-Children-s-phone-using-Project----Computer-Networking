from shared.models import IPCRequest, IPCResponse


class NamedPipeServer:
    async def serve_authenticated_session(self) -> None:
        raise NotImplementedError("N2: DACL, OS peer SID/session, framing và timeout")

    def dispatch(self, request: IPCRequest) -> IPCResponse:
        raise NotImplementedError("N2: dispatch sau khi xác thực pipe, kiểm tra quyền từng method")
