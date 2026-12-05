"""Test-only. Không mô phỏng hay chứng minh kiểm soát bảo mật/Windows."""
from collections import deque


class FakeClock:
    def __init__(self):
        self.seconds = 0.0

    def monotonic_sec(self):
        return self.seconds

    def advance(self, seconds: float):
        if seconds < 0:
            raise ValueError("Fake monotonic clock không đi lùi")
        self.seconds += seconds


class FakeTransport:
    def __init__(self, policies=(), receipts=()):
        self.policies = deque(policies)
        self.receipts = deque(receipts)
        self.sent_batches = []

    async def fetch_policy(self, device_id):
        return self.policies.popleft()

    async def send_events(self, device_id, batch):
        self.sent_batches.append((device_id, batch))
        return self.receipts.popleft()


class FakeEnforcer:
    def __init__(self, acknowledgements=()):
        self.calls = []
        self.acknowledgements = deque(acknowledgements)

    def apply_policy(self, policy):
        self.calls.append(("policy", policy))

    def apply_command_once(self, command):
        # Không tự giả lập exactly-once. Test phải chuẩn bị ACK dự kiến.
        self.calls.append(("command", command))
        return self.acknowledgements.popleft()

    def stop_when_ui_unavailable(self):
        self.calls.append(("stop", None))
