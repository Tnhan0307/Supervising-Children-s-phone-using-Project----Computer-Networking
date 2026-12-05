from shared.models import Command, CommandAck, Policy
from shared.protocols import Clock, DeviceTransport


class AgentRuntime:
    def __init__(self, clock: Clock, transport: DeviceTransport):
        self.clock = clock
        self.transport = transport

    def apply_policy(self, policy: Policy) -> None:
        raise NotImplementedError("N2: xác minh policy, version và áp luật")

    def apply_command_once(self, command: Command) -> CommandAck:
        raise NotImplementedError("N2: durable command ledger và phục hồi sau crash")

    def tick(self) -> None:
        raise NotImplementedError("N2: quota, idle, monotonic, lịch và ân hạn")

    def stop_when_ui_unavailable(self) -> None:
        raise NotImplementedError("N2: dừng agent và hoàn nguyên network adapter an toàn")
