"""N1. Mục thưởng HTTP/HTTPS path proxy, tắt mặc định. Xem PROXY_EXTENSION.md."""
from shared.models import ProxyConfig, ProxyDecision


class OptionalPathProxy:
    def __init__(self, config: ProxyConfig):
        self.config = config

    def decide(self, host: str, path: str) -> ProxyDecision:
        raise NotImplementedError("N1: luật đường dẫn; host/path chỉ dùng tạm trong RAM")

    def start(self) -> None:
        raise NotImplementedError("N1/N2: proxy lifecycle, TLS lab và cleanup chưa hiện thực")

    def stop(self) -> None:
        raise NotImplementedError("N1/N2: hoàn nguyên cấu hình proxy và chứng chỉ lab")
