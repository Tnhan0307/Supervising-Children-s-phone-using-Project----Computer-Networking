import asyncio
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
from pathlib import Path
import sys
import threading
from types import SimpleNamespace

import pytest

from agent.config import AgentConfig, PipePeerIdentity, ProcessSnapshot
from agent.crypto import LocalSecretBox
from agent.windows import (
    LocalDnsProxyController,
    WindowsAclManager,
    WindowsDPAPIProtector,
    WindowsDnsConfigManager,
    WindowsDnsGuard,
    WindowsNamedPipeListener,
    WindowsPipeSecurity,
    WindowsProcessInspector,
    WindowsSessionMonitor,
    WindowsWorkstationLocker,
    _pipe_client_access_mask,
)


def test_passive_import_loads_no_os_modules():
    for mod_name in ("win32crypt", "win32security", "win32pipe", "win32gui", "win32process", "win32service", "win32serviceutil", "psutil"):
        assert mod_name not in sys.modules


def test_dpapi_protector_roundtrip_and_local_secret_box_integration():
    calls: list[tuple[str, int]] = []

    class _FakeDPAPI:
        def protect(self, data: bytes, description: str, entropy, flags: int) -> bytes:
            calls.append(("protect", flags))
            assert description == "OpenGuardKids"
            return b"DPAPI:" + bytes(b ^ 0x3C for b in data)

        def unprotect(self, blob: bytes, entropy, flags: int) -> bytes:
            calls.append(("unprotect", flags))
            assert blob.startswith(b"DPAPI:")
            return bytes(b ^ 0x3C for b in blob[6:])

    protector = WindowsDPAPIProtector(dpapi_backend=_FakeDPAPI())
    assert protector.local_machine is False
    box = LocalSecretBox(protector)
    sealed = box.seal_text("top-secret-token")
    assert b"top-secret-token" not in sealed
    assert box.open_text(sealed) == "top-secret-token"
    assert calls == [("protect", 0x01), ("unprotect", 0x01)]

    calls.clear()
    machine_protector = WindowsDPAPIProtector(local_machine=True, dpapi_backend=_FakeDPAPI())
    machine_protector.protect(b"abc")
    assert calls == [("protect", 0x05)]

    with pytest.raises(ValueError):
        protector.unprotect(b"")


def test_acl_manager_enforces_system_admin_only_and_public_read_file(tmp_path):
    recorded: list[tuple[Path, tuple, bool]] = []

    class _FakeSec:
        def apply_protected_dacl(self, target: Path, entries: tuple, inherit: bool) -> None:
            recorded.append((target, entries, inherit))

    mgr = WindowsAclManager(security_backend=_FakeSec())
    data_dir = tmp_path / "progdata"
    mgr.ensure_programdata_acl(data_dir)
    assert data_dir.is_dir()
    assert recorded[0] == (data_dir, (("S-1-5-18", "full"), ("S-1-5-32-544", "full")), True)

    pub_file = data_dir / "device_public.json"
    pub_file.write_text('{"device_id":"abc"}\n', encoding="utf-8")
    mgr.allow_public_file_read(pub_file)
    assert recorded[1] == (
        pub_file,
        (("S-1-5-18", "full"), ("S-1-5-32-544", "full"), ("S-1-5-32-545", "read")),
        False,
    )


def test_pipe_security_validates_sid_and_always_reverts_to_self_on_error():
    events: list[tuple] = []

    class _FakePipeSec:
        def __init__(self, fail_read: bool = False) -> None:
            self.fail_read = fail_read

        def build_pipe_security_attributes(self, child_sid: str, allowed: tuple, flags: int):
            events.append(("sa", child_sid, allowed, flags))
            return {"allowed": allowed, "flags": flags}

        def impersonate_named_pipe_client(self, handle) -> None:
            events.append(("impersonate", handle))

        def read_thread_token_identity(self):
            events.append(("read_token",))
            if self.fail_read:
                raise PermissionError("token denied")
            return "S-1-5-21-100-1001", 2, False

        def revert_to_self(self) -> None:
            events.append(("revert",))

    sec = WindowsPipeSecurity(security_backend=_FakePipeSec(fail_read=False))
    with pytest.raises(ValueError):
        sec.create_pipe_security_attributes("not-a-sid")
    sa = sec.create_pipe_security_attributes("S-1-5-21-100-1001")
    assert sa == {
        "allowed": ("S-1-5-18", "S-1-5-32-544", "S-1-5-21-100-1001"),
        "flags": 0x00000008,
    }
    assert (_pipe_client_access_mask(0x00120089, 0x00120116) & 0x0004) == 0
    sa_dup = sec.create_pipe_security_attributes("S-1-5-18")
    assert sa_dup["allowed"] == ("S-1-5-18", "S-1-5-32-544")
    peer = sec.authenticate_peer(object())
    assert isinstance(peer, PipePeerIdentity)
    assert (peer.sid, peer.session_id, peer.is_admin) == ("S-1-5-21-100-1001", 2, False)
    assert events[-1] == ("revert",)

    events.clear()
    sec_err = WindowsPipeSecurity(security_backend=_FakePipeSec(fail_read=True))
    with pytest.raises(PermissionError):
        sec_err.authenticate_peer(object())
    assert [e[0] for e in events] == ["impersonate", "read_token", "revert"]


def test_process_inspector_session_monitor_wraparound_and_workstation_locker():
    killed: list[int] = []
    fg_snap = ProcessSnapshot(pid=1234, process_name="notepad.exe", executable_path=Path(r"C:\Windows\notepad.exe"))

    class _FakeProcBackend:
        def get_foreground_process(self):
            return fg_snap

        def list_running_processes(self):
            return [fg_snap]

        def terminate_process(self, pid: int) -> None:
            killed.append(pid)

    inspector = WindowsProcessInspector(inspector_backend=_FakeProcBackend())
    with pytest.raises(ValueError):
        WindowsProcessInspector(terminate_timeout_sec=False)
    with pytest.raises(ValueError):
        WindowsProcessInspector(terminate_timeout_sec=0)
    assert inspector.get_foreground_process() is fg_snap
    assert inspector.list_running_processes() == [fg_snap]
    inspector.terminate_process(1234)
    assert killed == [1234]
    with pytest.raises(ValueError):
        inspector.terminate_process(False)
    with pytest.raises(ValueError):
        inspector.terminate_process(0)

    class _FakeSessionBackend:
        def __init__(self, cur_tick, last_tick, session_id, locked):
            self.cur_tick = cur_tick
            self.last_tick = last_tick
            self.session_id = session_id
            self.locked = locked

        def get_last_input_ticks(self):
            return self.cur_tick, self.last_tick

        def get_active_console_session_id(self):
            return self.session_id

        def is_session_locked(self):
            return self.locked

    mon = WindowsSessionMonitor(session_backend=_FakeSessionBackend(0x00000100, 0xFFFFFF00, 0xFFFFFFFF, True))
    assert mon.get_idle_seconds() == pytest.approx(0.512)
    assert mon.get_active_console_session_id() is None
    assert mon.is_session_locked() is True

    class _FakeLocker:
        def __init__(self, ok: bool) -> None:
            self.ok = ok
            self.calls = 0

        def lock_workstation(self) -> bool:
            self.calls += 1
            return self.ok

    ok_locker = _FakeLocker(True)
    WindowsWorkstationLocker(locker_backend=ok_locker).lock_workstation()
    assert ok_locker.calls == 1
    with pytest.raises(OSError):
        WindowsWorkstationLocker(locker_backend=_FakeLocker(False)).lock_workstation()


def test_dns_config_manager_snapshot_no_overwrite_apply_flush_and_idempotent_rollback(tmp_path):
    backup_path = tmp_path / "dns_backup.json"
    commands: list[list[str]] = []
    state = {
        "query_json": json.dumps([
            {"interface_index": 7, "alias": "Wi-Fi", "mode": "dhcp", "servers": ["192.168.1.1"]},
            {"interface_index": 12, "alias": "Ethernet", "mode": "static", "servers": ["8.8.8.8", "1.1.1.1"]},
        ]),
        "fail_idx_12_set": False,
        "fail_idx_12_rollback": False,
        "fail_flush": False,
    }

    def fake_runner(args: list[str]) -> str:
        commands.append(args)
        joined = " ".join(args)
        if "ConvertTo-Json" in joined:
            return state["query_json"]
        if state["fail_flush"] and args == ["ipconfig", "/flushdns"]:
            raise RuntimeError("dnscache stopped")
        if state["fail_idx_12_set"] and "-InterfaceIndex 12 -ServerAddresses ('127.0.0.1')" in joined:
            raise RuntimeError("adapter busy")
        if state["fail_idx_12_rollback"] and "-InterfaceIndex 12 -ServerAddresses ('8.8.8.8','1.1.1.1')" in joined:
            raise RuntimeError("rollback failed")
        return ""

    mgr = WindowsDnsConfigManager(backup_path, command_runner=fake_runner)
    mgr.snapshot_dns_config()
    saved = json.loads(backup_path.read_text(encoding="utf-8"))
    assert len(saved["adapters"]) == 2

    # Gọi lại snapshot không được ghi đè backup gốc bằng 127.0.0.1.
    state["query_json"] = json.dumps({"interface_index": 7, "alias": "Wi-Fi", "mode": "static", "servers": ["127.0.0.1"]})
    mgr.snapshot_dns_config()
    saved_again = json.loads(backup_path.read_text(encoding="utf-8"))
    assert saved_again == saved

    with pytest.raises(ValueError):
        mgr.apply_local_dns("not-an-ip")

    commands.clear()
    mgr.apply_local_dns("127.0.0.1")
    joined_cmds = [" ".join(c) for c in commands]
    assert any("-InterfaceIndex 7 -ServerAddresses ('127.0.0.1')" in c for c in joined_cmds)
    assert any("-InterfaceIndex 12 -ServerAddresses ('127.0.0.1')" in c for c in joined_cmds)
    assert commands[-1] == ["ipconfig", "/flushdns"]

    commands.clear()
    mgr.rollback_dns_config()
    joined_rb = [" ".join(c) for c in commands]
    assert any("Get-NetAdapter -InterfaceIndex 7 -ErrorAction SilentlyContinue" in c and "-ResetServerAddresses" in c for c in joined_rb)
    assert any("Get-NetAdapter -InterfaceIndex 12 -ErrorAction SilentlyContinue" in c and "-ServerAddresses ('8.8.8.8','1.1.1.1')" in c for c in joined_rb)
    assert commands[-1] == ["ipconfig", "/flushdns"]
    assert not backup_path.exists()
    commands.clear()
    mgr.rollback_dns_config()
    assert commands == []

    state["query_json"] = ""
    mgr.snapshot_dns_config()
    assert not backup_path.exists()
    state["query_json"] = json.dumps({"interface_index": 7, "alias": "Wi-Fi", "mode": "static", "servers": ["127.0.0.1"]})
    mgr.snapshot_dns_config()
    saved_norm = json.loads(backup_path.read_text(encoding="utf-8"))["adapters"][0]
    assert saved_norm["mode"] == "dhcp" and saved_norm["servers"] == []
    mgr.rollback_dns_config()

    state["query_json"] = json.dumps({"interface_index": 7, "alias": "Wi-Fi", "mode": "static", "servers": "8.8.8.8"})
    mgr.snapshot_dns_config()
    saved_single = json.loads(backup_path.read_text(encoding="utf-8"))["adapters"][0]
    assert saved_single["interface_index"] == 7 and saved_single["servers"] == ["8.8.8.8"]
    state["fail_flush"] = True
    commands.clear()
    mgr.apply_local_dns("127.0.0.1")
    assert not any("-ResetServerAddresses" in " ".join(c) or "8.8.8.8" in " ".join(c) for c in commands)
    state["fail_flush"] = False
    mgr.rollback_dns_config()

    state["query_json"] = json.dumps([
        {"interface_index": 7, "alias": "Wi-Fi", "mode": "dhcp", "servers": ["192.168.1.1"]},
        {"interface_index": 12, "alias": "Ethernet", "mode": "static", "servers": ["8.8.8.8", "1.1.1.1"]},
    ])
    state["fail_idx_12_set"] = True
    state["fail_idx_12_rollback"] = True
    with pytest.raises(RuntimeError):
        mgr.apply_local_dns("127.0.0.1")
    assert backup_path.exists()


def test_session0_wts_idle_lock_states_and_disconnect_locker():
    class _FakeSession0:
        current_session_id = 0

        def __init__(self, cur_time, last_input, state, flags, fallback_locked=False):
            self._times = (cur_time, last_input)
            self._ex = (state, flags)
            self._fallback_locked = fallback_locked

        def get_wts_input_times(self):
            return self._times

        def get_active_console_session_id(self):
            return 1

        def get_wts_session_ex(self):
            return self._ex

        def open_input_desktop_locked(self):
            return self._fallback_locked

    mon_idle = WindowsSessionMonitor(session_backend=_FakeSession0(100_000_000, 75_000_000, 0, 1))
    assert mon_idle.get_idle_seconds() == pytest.approx(2.5)
    assert mon_idle.is_session_locked() is False

    console_backend = _FakeSession0(100_000_000, 0, 0, 1)
    console_backend.winstation_name = "Console"
    console_backend.get_wts_input_times = lambda: (100_000_000_000, 1)
    assert WindowsSessionMonitor(session_backend=console_backend).get_idle_seconds() == 0.0

    mon_zero = WindowsSessionMonitor(session_backend=_FakeSession0(100_000_000, 0, 4, 1))
    assert mon_zero.get_idle_seconds() == 0.0
    assert mon_zero.is_session_locked() is True

    assert WindowsSessionMonitor(session_backend=_FakeSession0(0, 0, 0, 0)).is_session_locked() is True
    assert WindowsSessionMonitor(session_backend=_FakeSession0(0, 0, 0, -1, fallback_locked=True)).is_session_locked() is False
    assert WindowsSessionMonitor(session_backend=_FakeSession0(0, 0, 0, -1, fallback_locked=False)).is_session_locked() is False
    interactive_unknown = _FakeSession0(0, 0, 0, -1, fallback_locked=True)
    interactive_unknown.current_session_id = 1
    assert WindowsSessionMonitor(session_backend=interactive_unknown).is_session_locked() is True

    disconnected: list[int] = []

    class _FakeLocker0:
        current_session_id = 0

        def disconnect_session(self, sid: int) -> bool:
            disconnected.append(sid)
            return True

        def lock_workstation(self) -> bool:
            raise AssertionError("Không được gọi LockWorkStation từ Session 0")

    WindowsWorkstationLocker(locker_backend=_FakeLocker0(), session_monitor=mon_idle).lock_workstation()
    assert disconnected == [1]


def test_dns_guard_firewall_detection_and_lifo_rollback(tmp_path):
    calls: list[list[str]] = []
    fail_tcp = {"armed": False}

    def guard_runner(args: list[str]) -> str:
        calls.append(args)
        if fail_tcp["armed"] and "add" in args and "protocol=TCP" in args:
            raise RuntimeError("firewall add failed")
        return ""

    guard = WindowsDnsGuard(allowed_remote_ips=("1.1.1.1",), command_runner=guard_runner)
    guard.enable_outbound_dns_guard()
    add_cmds = [c for c in calls if "add" in c]
    assert len(add_cmds) == 2
    assert any("name=OGK_DNS_Guard_UDP_53" in c and "protocol=UDP" in c for c in add_cmds)
    assert any("name=OGK_DNS_Guard_TCP_53" in c and "protocol=TCP" in c for c in add_cmds)
    remote_arg = next(a for a in add_cmds[0] if a.startswith("remoteip="))
    blocked = [ipaddress.IPv4Network(cidr) for cidr in remote_arg.split("=", 1)[1].split(",")]
    assert not any(ipaddress.IPv4Address("127.0.0.1") in n or ipaddress.IPv4Address("1.1.1.1") in n for n in blocked)
    assert any(ipaddress.IPv4Address("8.8.8.8") in n for n in blocked)

    calls.clear()
    fail_tcp["armed"] = True
    with pytest.raises(RuntimeError, match="firewall add failed"):
        guard.enable_outbound_dns_guard()
    assert any("delete" in c and "name=OGK_DNS_Guard_UDP_53" in c for c in calls[-2:])

    payload = json.dumps([
        {"interface_index": 7, "alias": "Wi-Fi", "servers": ["127.0.0.1"]},
        {"interface_index": 12, "alias": "Ethernet", "servers": "8.8.8.8"},
    ])
    assert WindowsDnsGuard(command_runner=lambda _: payload).detect_manual_dns_change("127.0.0.1") == [
        {"interface_index": 12, "alias": "Ethernet", "servers": ["8.8.8.8"]}
    ]

    events: list[str] = []
    backup_path = tmp_path / "dns_backup.json"
    fake_guard = SimpleNamespace(
        enable_outbound_dns_guard=lambda: events.append("guard.enable"),
        disable_outbound_dns_guard=lambda: events.append("guard.disable"),
    )

    def ps_runner(args: list[str]) -> str:
        if "ConvertTo-Json" in " ".join(args):
            return json.dumps({"interface_index": 7, "alias": "Wi-Fi", "mode": "dhcp", "servers": ["192.168.1.1"]})
        events.append("ps")
        return ""

    mgr = WindowsDnsConfigManager(backup_path, command_runner=ps_runner, dns_guard=fake_guard)
    mgr.apply_local_dns("127.0.0.1")
    assert "guard.enable" in events
    drift_guard = SimpleNamespace(
        enable_outbound_dns_guard=lambda: None,
        disable_outbound_dns_guard=lambda: None,
        detect_manual_dns_change=lambda _h: [{"interface_index": 7, "alias": "Wi-Fi", "servers": ["8.8.8.8"]}],
    )
    mgr.dns_guard = drift_guard
    events.clear()
    healed = mgr.reconcile_dns_if_changed("127.0.0.1")
    assert [h["interface_index"] for h in healed] == [7] and "ps" in events
    mgr.dns_guard = fake_guard
    events.clear()
    mgr.rollback_dns_config()
    assert events[0] == "guard.disable" and not backup_path.exists()
    events.clear()
    mgr.rollback_dns_config()
    assert events == ["guard.disable"]


def test_pipe_listener_defaults_max_instances_4_and_cleans_executor():
    stopped = threading.Event()

    class _FakeBackend:
        def accept_once(self, pipe_name, child_sid, reject_flag, max_instances, is_first):
            stopped.wait(timeout=1.0)
            return None

        def close(self):
            stopped.set()

    listener = WindowsNamedPipeListener(r"\\.\pipe\ogk-test", SimpleNamespace(), listener_backend=_FakeBackend())
    assert listener.max_instances == 4

    async def scenario():
        await listener.start()
        ex = listener._executor
        assert isinstance(ex, ThreadPoolExecutor)
        await asyncio.sleep(0.02)
        await listener.stop()
        assert listener._executor is None and ex._shutdown is True

    asyncio.run(scenario())

    closed: list[str] = []
    closed_evt = threading.Event()

    class _FakeSession:
        def __init__(self, tag: str) -> None:
            self.tag = tag
            self._executor = None

        def close(self) -> None:
            closed.append(self.tag)
            if self.tag == "late":
                closed_evt.set()

    entered = threading.Event()
    release = threading.Event()

    class _LateBackend:
        def accept_once(self, pipe_name, child_sid, reject_flag, max_instances, is_first):
            entered.set()
            release.wait(timeout=1.0)
            return _FakeSession("late")

        def close(self):
            release.set()

    late_listener = WindowsNamedPipeListener(r"\\.\pipe\ogk-late", SimpleNamespace(), listener_backend=_LateBackend())

    async def late_scenario():
        await late_listener.start()
        assert await asyncio.to_thread(entered.wait, 1.0)
        await late_listener.stop()
        assert await asyncio.to_thread(closed_evt.wait, 1.0)

    asyncio.run(late_scenario())
    assert "late" in closed

    class _OneShotBackend:
        def __init__(self) -> None:
            self.sent = False

        def accept_once(self, pipe_name, child_sid, reject_flag, max_instances, is_first):
            if not self.sent:
                self.sent = True
                return _FakeSession("queued")
            return None

    async def queued_scenario():
        async def _noop(_s):
            await asyncio.sleep(1.0)
        q_listener = WindowsNamedPipeListener(
            r"\\.\pipe\ogk-q", SimpleNamespace(serve_authenticated_session=_noop),
            listener_backend=_OneShotBackend(),
        )
        await q_listener.start()
        for _ in range(20):
            if q_listener._client_tasks:
                break
            await asyncio.sleep(0.005)
        assert len(q_listener._sessions) == 1
        await q_listener.stop()

    asyncio.run(queued_scenario())
    assert "queued" in closed


def test_local_dns_proxy_controller_udp_tcp_passthrough_and_safe_resolver(monkeypatch):
    import socket
    import struct

    import dns.message
    import dns.rcode
    import dns.rdataclass
    import dns.rdatatype
    import dns.resolver
    import dns.rrset

    from agent.dns import FilteringDNS
    from shared.models import Policy
    from tests.fixtures.examples import EXAMPLES

    policy = Policy.model_validate({**EXAMPLES["Policy"], "safesearch": False})
    events: list[tuple] = []
    forwarded: list[tuple[str, bool]] = []

    def fake_resolver(qname: str, qtype: str):
        return (["192.0.2.10"], 120) if qtype == "A" else ([], 30)

    def fake_forward(raw_query: bytes, *, tcp: bool = False) -> bytes:
        msg = dns.message.from_wire(raw_query)
        q = msg.question[0]
        forwarded.append((str(q.name).rstrip(".").lower(), tcp))
        resp = dns.message.make_response(msg)
        resp.set_rcode(dns.rcode.NOERROR)
        if q.rdtype == dns.rdatatype.TXT:
            resp.answer.append(dns.rrset.from_text(q.name, 60, "IN", "TXT", '"ok"'))
        else:
            resp.answer.append(dns.rrset.from_text(q.name, 60, "IN", "A", "198.51.100.5"))
        return resp.to_wire()

    core = FilteringDNS(exempt_domains={"panel.example.test"}, resolver=fake_resolver)
    ctrl = LocalDnsProxyController(
        core, bind_host="127.0.0.1", bind_port=0,
        exempt_domains={"panel.example.test"},
        raw_forwarder=fake_forward,
        on_dns_event=lambda a, d, r, p: events.append((a, d, r, p.policy_id)),
    )
    ctrl.update_policy(policy)
    ctrl.start()
    try:
        def _udp_ask(name: str, qtype: str):
            q = dns.message.make_query(name, qtype).to_wire()
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(2.0)
                s.sendto(q, ("127.0.0.1", ctrl.udp_port))
                data, _ = s.recvfrom(4096)
            return dns.message.from_wire(data)

        def _tcp_ask(name: str, qtype: str):
            q = dns.message.make_query(name, qtype).to_wire()
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.settimeout(2.0)
                s.connect(("127.0.0.1", ctrl.tcp_port))
                s.sendall(struct.pack("!H", len(q)) + q)
                size = struct.unpack("!H", s.recv(2))[0]
                buf = bytearray()
                while len(buf) < size:
                    buf.extend(s.recv(size - len(buf)))
            return dns.message.from_wire(bytes(buf))

        r_block = _udp_ask("www.example.com", "A")
        assert r_block.rcode() == dns.rcode.NXDOMAIN
        r_allow = _tcp_ask("allowed.test", "A")
        assert r_allow.rcode() == dns.rcode.NOERROR
        assert r_allow.answer[0][0].to_text() == "192.0.2.10"
        r_txt = _udp_ask("allowed.test", "TXT")
        assert r_txt.rcode() == dns.rcode.NOERROR
        r_https = _udp_ask("www.example.com", "HTTPS")
        assert r_https.rcode() == dns.rcode.NXDOMAIN
        r_exempt = _tcp_ask("panel.example.test", "A")
        assert r_exempt.answer[0][0].to_text() == "198.51.100.5"
    finally:
        ctrl.stop()
        ctrl.stop()

    assert events[0][:2] == ("block", "example.com")
    assert events[1][:2] == ("allow", "allowed.test")
    assert ("allowed.test", False) in forwarded
    assert ("panel.example.test", True) in forwarded

    class _FakeResolver:
        def __init__(self, configure=False):
            self.nameservers = []

        def resolve(self, qname, qtype, search=False, lifetime=2.0):
            if qname == "missing.test":
                raise dns.resolver.NXDOMAIN()
            raise dns.resolver.NoAnswer()

    monkeypatch.setattr(dns.resolver, "Resolver", _FakeResolver)
    cfg = AgentConfig(public_origin="https://panel.example.test:8443", upstream_dns=("1.1.1.1",))
    from_cfg = LocalDnsProxyController.from_config(cfg)
    assert "panel.example.test" in from_cfg.exempt_domains
    assert from_cfg.dns_core.resolver("missing.test", "A") == ([], 30)
    assert from_cfg.dns_core.resolver("ipv4only.test", "AAAA") == ([], 30)

    def _boom_flush(_args):
        raise RuntimeError("dnscache down")

    WindowsDnsConfigManager(Path("unused.json"), command_runner=_boom_flush).flush_dns_cache()
