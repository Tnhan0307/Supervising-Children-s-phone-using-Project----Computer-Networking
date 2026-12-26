import asyncio
from concurrent.futures import ThreadPoolExecutor
import copy
import ipaddress
import json
import math
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import threading
from urllib.parse import urlsplit

from agent.config import (
    AgentConfig, DnsAdapterManager, PipePeerAuthenticator, PipePeerIdentity,
    ProcessInspector, ProcessSnapshot, SecretProtector, SessionMonitor, WorkstationLocker,
)
from agent.ipc import MAX_FRAME_BYTES, NamedPipeServer
from agent.orchestrator import DnsProxyController

def _validate_sid(sid: str) -> str:
    cleaned = sid.strip() if isinstance(sid, str) else ""
    if not cleaned.startswith("S-1-") or any(ch.isspace() for ch in cleaned):
        raise ValueError("SID Windows không hợp lệ")
    return cleaned

def _apply_real_protected_dacl(target: Path, entries: tuple[tuple[str, str], ...], inherit: bool) -> None:
    import ntsecuritycon
    import win32security

    dacl = win32security.ACL()
    flags = (win32security.OBJECT_INHERIT_ACE | win32security.CONTAINER_INHERIT_ACE) if inherit else 0
    for sid_str, access_kind in entries:
        sid = win32security.ConvertStringSidToSid(sid_str)
        if access_kind == "full":
            mask = ntsecuritycon.FILE_ALL_ACCESS
        elif access_kind == "read":
            mask = ntsecuritycon.FILE_GENERIC_READ
        else:
            mask = ntsecuritycon.FILE_GENERIC_READ | ntsecuritycon.FILE_GENERIC_WRITE
        dacl.AddAccessAllowedAceEx(win32security.ACL_REVISION, flags, mask, sid)
    win32security.SetNamedSecurityInfo(
        str(target),
        win32security.SE_FILE_OBJECT,
        win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
        None, None, dacl, None,
    )

def _read_real_thread_identity() -> tuple[str, int, bool]:
    import win32api
    import win32security

    token = win32security.OpenThreadToken(win32api.GetCurrentThread(), win32security.TOKEN_QUERY, True)
    try:
        user_sid, _ = win32security.GetTokenInformation(token, win32security.TokenUser)
        sid_str = win32security.ConvertSidToStringSid(user_sid)
        session_id = int(win32security.GetTokenInformation(token, win32security.TokenSessionId))
        groups = win32security.GetTokenInformation(token, win32security.TokenGroups)
        is_admin = any(
            win32security.ConvertSidToStringSid(g_sid) == "S-1-5-32-544" and bool(attrs & 0x00000004)
            for g_sid, attrs in groups
        )
        return sid_str, session_id, is_admin
    finally:
        win32api.CloseHandle(token)

def _elapsed_ms_32bit(current_tick: int, last_input_tick: int) -> int:
    return (int(current_tick) - int(last_input_tick)) & 0xFFFFFFFF

def _validate_ipv4(raw: str) -> str:
    return str(ipaddress.IPv4Address(raw.strip()))

def _pipe_client_access_mask(generic_read: int, generic_write: int) -> int:
    return (generic_read | generic_write) & ~0x0004

def _get_current_process_session_id() -> int | None:
    import ctypes
    from ctypes import wintypes

    k32 = ctypes.windll.kernel32
    k32.GetCurrentProcessId.argtypes = []
    k32.GetCurrentProcessId.restype = wintypes.DWORD
    k32.ProcessIdToSessionId.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    k32.ProcessIdToSessionId.restype = wintypes.BOOL
    sid = wintypes.DWORD(0)
    if not k32.ProcessIdToSessionId(k32.GetCurrentProcessId(), ctypes.byref(sid)):
        return None
    return int(sid.value)

def _parse_wts_lock_state(session_state: int, session_flags: int, *, in_session0: bool = False) -> bool | None:
    if session_state in {4, 6, 7} or session_flags == 0:
        return True
    if session_flags == 1:
        return False
    if in_session0 and session_state == 0 and session_flags == -1:
        return False
    return None

class WindowsDPAPIProtector(SecretProtector):
    def __init__(self, description: str = "OpenGuardKids", entropy: bytes | None = None,
                 local_machine: bool = False, dpapi_backend=None) -> None:
        self.description = description
        self.entropy = entropy
        self.local_machine = bool(local_machine)
        self._backend = dpapi_backend

    def protect(self, plaintext: bytes) -> bytes:
        if not isinstance(plaintext, (bytes, bytearray)):
            raise ValueError("plaintext phải là bytes")
        data = bytes(plaintext)
        flags = 0x01 | (0x04 if self.local_machine else 0)
        if self._backend is not None:
            return bytes(self._backend.protect(data, self.description, self.entropy, flags))
        import win32crypt
        return bytes(win32crypt.CryptProtectData(data, self.description, self.entropy, None, None, flags))

    def unprotect(self, ciphertext: bytes) -> bytes:
        if not isinstance(ciphertext, (bytes, bytearray)) or not ciphertext:
            raise ValueError("ciphertext phải là bytes không rỗng")
        blob = bytes(ciphertext)
        if self._backend is not None:
            return bytes(self._backend.unprotect(blob, self.entropy, 0x01))
        import win32crypt
        _, raw = win32crypt.CryptUnprotectData(blob, self.entropy, None, None, 0x01)
        return bytes(raw)

class WindowsAclManager:
    def __init__(self, security_backend=None) -> None:
        self._backend = security_backend

    def ensure_programdata_acl(self, data_dir: Path) -> None:
        target = Path(data_dir)
        target.mkdir(parents=True, exist_ok=True)
        entries = (("S-1-5-18", "full"), ("S-1-5-32-544", "full"))
        if self._backend is not None:
            self._backend.apply_protected_dacl(target, entries, inherit=True)
            return
        _apply_real_protected_dacl(target, entries, inherit=True)

    def allow_public_file_read(self, file_path: Path) -> None:
        target = Path(file_path)
        entries = (("S-1-5-18", "full"), ("S-1-5-32-544", "full"), ("S-1-5-32-545", "read"))
        if self._backend is not None:
            self._backend.apply_protected_dacl(target, entries, inherit=False)
            return
        _apply_real_protected_dacl(target, entries, inherit=False)

class WindowsPipeSecurity(PipePeerAuthenticator):
    def __init__(self, security_backend=None) -> None:
        self._backend = security_backend

    def create_pipe_security_attributes(self, child_sid: str) -> object:
        clean_sid = _validate_sid(child_sid)
        allowed = tuple(dict.fromkeys(("S-1-5-18", "S-1-5-32-544", clean_sid)))
        if self._backend is not None:
            return self._backend.build_pipe_security_attributes(clean_sid, allowed, 0x00000008)
        import ntsecuritycon
        import win32security

        sa = win32security.SECURITY_ATTRIBUTES()
        sd = win32security.SECURITY_DESCRIPTOR()
        dacl = win32security.ACL()
        for sid_str in allowed:
            sid = win32security.ConvertStringSidToSid(sid_str)
            mask = (
                ntsecuritycon.FILE_ALL_ACCESS
                if sid_str in {"S-1-5-18", "S-1-5-32-544"}
                else _pipe_client_access_mask(ntsecuritycon.FILE_GENERIC_READ, ntsecuritycon.FILE_GENERIC_WRITE)
            )
            dacl.AddAccessAllowedAce(win32security.ACL_REVISION, mask, sid)
        sd.SetSecurityDescriptorDacl(1, dacl, 0)
        sa.SECURITY_DESCRIPTOR = sd
        return sa

    def authenticate_peer(self, pipe_handle: object) -> PipePeerIdentity:
        if pipe_handle is None:
            raise ValueError("pipe_handle không được rỗng")
        if self._backend is not None:
            self._backend.impersonate_named_pipe_client(pipe_handle)
            try:
                sid, session_id, is_admin = self._backend.read_thread_token_identity()
                return PipePeerIdentity(sid=sid, session_id=int(session_id), is_admin=bool(is_admin))
            finally:
                self._backend.revert_to_self()

        import win32pipe
        import win32security

        win32pipe.ImpersonateNamedPipeClient(pipe_handle)
        try:
            sid, session_id, is_admin = _read_real_thread_identity()
            return PipePeerIdentity(sid=sid, session_id=session_id, is_admin=is_admin)
        finally:
            win32security.RevertToSelf()

class WindowsProcessInspector(ProcessInspector):
    def __init__(self, inspector_backend=None, terminate_timeout_sec: float = 2.0) -> None:
        if isinstance(terminate_timeout_sec, bool) or not isinstance(terminate_timeout_sec, (int, float)) or not math.isfinite(terminate_timeout_sec) or terminate_timeout_sec <= 0:
            raise ValueError("terminate_timeout_sec phải lớn hơn 0")
        self._backend = inspector_backend
        self.terminate_timeout_sec = float(terminate_timeout_sec)

    def get_foreground_process(self) -> ProcessSnapshot | None:
        if self._backend is not None:
            return self._backend.get_foreground_process()
        import psutil
        import win32gui
        import win32process

        hwnd = win32gui.GetForegroundWindow()
        if not hwnd:
            return None
        _, pid = win32process.GetWindowThreadProcessId(hwnd)
        if not pid or pid <= 0:
            return None
        try:
            proc = psutil.Process(pid)
            name = proc.name()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            return None
        try:
            exe_raw = proc.exe()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
            exe_raw = None
        return ProcessSnapshot(
            pid=int(pid),
            process_name=name,
            executable_path=Path(exe_raw) if exe_raw else None,
        )

    def list_running_processes(self) -> list[ProcessSnapshot]:
        if self._backend is not None:
            return list(self._backend.list_running_processes())
        import psutil

        result: list[ProcessSnapshot] = []
        for proc in psutil.process_iter(["pid", "name", "exe"]):
            try:
                info = proc.info
                pid = info.get("pid")
                name = info.get("name")
                if not pid or pid <= 0 or not name:
                    continue
                exe_raw = info.get("exe")
                result.append(ProcessSnapshot(
                    pid=int(pid),
                    process_name=str(name),
                    executable_path=Path(exe_raw) if exe_raw else None,
                ))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                continue
        return result

    def terminate_process(self, pid: int) -> None:
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            raise ValueError("pid phải là số nguyên > 0")
        if self._backend is not None:
            self._backend.terminate_process(pid)
            return
        import psutil

        try:
            proc = psutil.Process(pid)
            proc.terminate()
            try:
                proc.wait(timeout=self.terminate_timeout_sec)
            except psutil.TimeoutExpired:
                proc.kill()
        except psutil.NoSuchProcess:
            return
        except psutil.AccessDenied as exc:
            raise PermissionError(str(exc)) from exc

class WindowsSessionMonitor(SessionMonitor):
    def __init__(self, session_backend=None) -> None:
        self._backend = session_backend

    def get_idle_seconds(self) -> float:
        if self._backend is not None:
            if getattr(self._backend, "current_session_id", None) == 0 and hasattr(self._backend, "get_wts_input_times"):
                winstation = getattr(self._backend, "winstation_name", None)
                if winstation is not None and str(winstation).strip().lower() == "console":
                    return 0.0
                cur_time, last_input = self._backend.get_wts_input_times()
                if last_input <= 0 or cur_time < last_input:
                    return 0.0
                return (cur_time - last_input) / 10_000_000.0
            if hasattr(self._backend, "get_last_input_ticks"):
                cur_tick, last_tick = self._backend.get_last_input_ticks()
                return _elapsed_ms_32bit(cur_tick, last_tick) / 1000.0
            return max(0.0, float(self._backend.get_idle_seconds()))

        import ctypes
        from ctypes import wintypes

        if _get_current_process_session_id() == 0:
            session_id = self.get_active_console_session_id()
            if session_id is None:
                return 0.0

            class _WTSInfoW(ctypes.Structure):
                _fields_ = [
                    ("State", ctypes.c_int),
                    ("SessionId", wintypes.DWORD),
                    ("IncomingBytes", wintypes.DWORD),
                    ("OutgoingBytes", wintypes.DWORD),
                    ("IncomingFrames", wintypes.DWORD),
                    ("OutgoingFrames", wintypes.DWORD),
                    ("IncomingCompressedBytes", wintypes.DWORD),
                    ("OutgoingCompressedBytes", wintypes.DWORD),
                    ("WinStationName", wintypes.WCHAR * 32),
                    ("Domain", wintypes.WCHAR * 17),
                    ("UserName", wintypes.WCHAR * 21),
                    ("ConnectTime", ctypes.c_int64),
                    ("DisconnectTime", ctypes.c_int64),
                    ("LastInputTime", ctypes.c_int64),
                    ("LogonTime", ctypes.c_int64),
                    ("CurrentTime", ctypes.c_int64),
                ]

            wts = ctypes.windll.wtsapi32
            wts.WTSQuerySessionInformationW.argtypes = [
                wintypes.HANDLE, wintypes.DWORD, ctypes.c_int,
                ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.DWORD),
            ]
            wts.WTSQuerySessionInformationW.restype = wintypes.BOOL
            wts.WTSFreeMemory.argtypes = [ctypes.c_void_p]
            wts.WTSFreeMemory.restype = None

            buf = ctypes.c_void_p()
            size = wintypes.DWORD(0)
            if not wts.WTSQuerySessionInformationW(None, session_id, 24, ctypes.byref(buf), ctypes.byref(size)):
                return 0.0
            try:
                if not buf.value or size.value < ctypes.sizeof(_WTSInfoW):
                    return 0.0
                info = _WTSInfoW.from_address(buf.value)
                # WTSINFOW.LastInputTime không cập nhật trên phiên Console cục bộ.
                if str(info.WinStationName).strip().lower() == "console":
                    return 0.0
                if info.LastInputTime <= 0 or info.CurrentTime < info.LastInputTime:
                    return 0.0
                return (info.CurrentTime - info.LastInputTime) / 10_000_000.0
            finally:
                if buf.value:
                    wts.WTSFreeMemory(buf)

        class _LastInputInfo(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]

        user32 = ctypes.windll.user32
        k32 = ctypes.windll.kernel32
        user32.GetLastInputInfo.argtypes = [ctypes.POINTER(_LastInputInfo)]
        user32.GetLastInputInfo.restype = wintypes.BOOL
        k32.GetTickCount.argtypes = []
        k32.GetTickCount.restype = wintypes.DWORD

        lii = _LastInputInfo()
        lii.cbSize = ctypes.sizeof(_LastInputInfo)
        if not user32.GetLastInputInfo(ctypes.byref(lii)):
            return 0.0
        now_tick = k32.GetTickCount()
        return _elapsed_ms_32bit(now_tick, lii.dwTime) / 1000.0

    def get_active_console_session_id(self) -> int | None:
        if self._backend is not None:
            sid = self._backend.get_active_console_session_id()
            if sid is None or int(sid) == 0xFFFFFFFF:
                return None
            return int(sid)
        import ctypes
        from ctypes import wintypes

        k32 = ctypes.windll.kernel32
        k32.WTSGetActiveConsoleSessionId.argtypes = []
        k32.WTSGetActiveConsoleSessionId.restype = wintypes.DWORD
        sid = int(k32.WTSGetActiveConsoleSessionId())
        return None if sid == 0xFFFFFFFF else sid

    def is_session_locked(self) -> bool:
        if self._backend is not None:
            if hasattr(self._backend, "get_wts_session_ex"):
                in_session0 = getattr(self._backend, "current_session_id", None) == 0
                state, flags = self._backend.get_wts_session_ex()
                parsed = _parse_wts_lock_state(state, flags, in_session0=in_session0)
                if parsed is not None:
                    return parsed
                if in_session0:
                    return state != 0
                if hasattr(self._backend, "open_input_desktop_locked"):
                    return bool(self._backend.open_input_desktop_locked())
            return bool(self._backend.is_session_locked())
        import ctypes
        from ctypes import wintypes

        session_id = self.get_active_console_session_id()
        if session_id is None:
            return True

        class _WTSInfoExLevel1W(ctypes.Structure):
            _fields_ = [
                ("SessionId", wintypes.ULONG),
                ("SessionState", ctypes.c_int),
                ("SessionFlags", ctypes.c_long),
                ("WinStationName", wintypes.WCHAR * 33),
                ("UserName", wintypes.WCHAR * 21),
                ("DomainName", wintypes.WCHAR * 18),
                ("LogonTime", ctypes.c_int64),
                ("ConnectTime", ctypes.c_int64),
                ("DisconnectTime", ctypes.c_int64),
                ("LastInputTime", ctypes.c_int64),
                ("CurrentTime", ctypes.c_int64),
            ]

        class _WTSInfoExW(ctypes.Structure):
            _fields_ = [("Level", wintypes.DWORD), ("Data", _WTSInfoExLevel1W)]

        wts = ctypes.windll.wtsapi32
        wts.WTSQuerySessionInformationW.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, ctypes.c_int,
            ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.DWORD),
        ]
        wts.WTSQuerySessionInformationW.restype = wintypes.BOOL
        wts.WTSFreeMemory.argtypes = [ctypes.c_void_p]
        wts.WTSFreeMemory.restype = None

        in_session0 = _get_current_process_session_id() == 0
        buf = ctypes.c_void_p()
        size = wintypes.DWORD(0)
        if wts.WTSQuerySessionInformationW(None, session_id, 25, ctypes.byref(buf), ctypes.byref(size)):
            try:
                if buf.value and size.value >= ctypes.sizeof(_WTSInfoExW):
                    info_ex = _WTSInfoExW.from_address(buf.value)
                    if info_ex.Level == 1:
                        parsed = _parse_wts_lock_state(info_ex.Data.SessionState, info_ex.Data.SessionFlags, in_session0=in_session0)
                        if parsed is not None:
                            return parsed
            finally:
                if buf.value:
                    wts.WTSFreeMemory(buf)
        if in_session0:
            return False

        user32 = ctypes.windll.user32
        user32.OpenInputDesktop.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        user32.OpenInputDesktop.restype = wintypes.HANDLE
        user32.CloseDesktop.argtypes = [wintypes.HANDLE]
        user32.CloseDesktop.restype = wintypes.BOOL
        hdesk = user32.OpenInputDesktop(0, False, 0x0100)
        if not hdesk:
            return True
        user32.CloseDesktop(hdesk)
        return False

class WindowsWorkstationLocker(WorkstationLocker):
    def __init__(self, locker_backend=None, session_monitor: SessionMonitor | None = None) -> None:
        self._backend = locker_backend
        self._session_monitor = session_monitor or WindowsSessionMonitor()

    def lock_workstation(self) -> None:
        if self._backend is not None:
            if getattr(self._backend, "current_session_id", None) == 0 and hasattr(self._backend, "disconnect_session"):
                active_sid = self._session_monitor.get_active_console_session_id()
                if active_sid is None:
                    return
                ok = self._backend.disconnect_session(active_sid)
                if ok is False:
                    raise OSError("WTSDisconnectSession thất bại")
                return
            ok = self._backend.lock_workstation()
            if ok is False:
                raise OSError("LockWorkStation thất bại")
            return
        import ctypes
        from ctypes import wintypes

        if _get_current_process_session_id() == 0:
            active_sid = self._session_monitor.get_active_console_session_id()
            if active_sid is None:
                return
            wts = ctypes.windll.wtsapi32
            wts.WTSDisconnectSession.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL]
            wts.WTSDisconnectSession.restype = wintypes.BOOL
            if not wts.WTSDisconnectSession(None, active_sid, False):
                raise OSError("WTSDisconnectSession thất bại")
            return

        user32 = ctypes.windll.user32
        user32.LockWorkStation.argtypes = []
        user32.LockWorkStation.restype = wintypes.BOOL
        if not user32.LockWorkStation():
            raise OSError("LockWorkStation thất bại")

def _filter_ipv4(ips: tuple[str, ...]) -> tuple[str, ...]:
    result: list[str] = []
    for raw_ip in ips:
        parsed = ipaddress.ip_address(raw_ip.strip())
        if isinstance(parsed, ipaddress.IPv4Address):
            result.append(str(parsed))
    return tuple(result)

def _build_blocked_ipv4_ranges(allowed_remote_ips: tuple[str, ...] = ()) -> str:
    remaining = [ipaddress.IPv4Network("0.0.0.0/0")]
    exclusions = [ipaddress.IPv4Network("0.0.0.0/8"), ipaddress.IPv4Network("127.0.0.0/8")]
    for ip_str in _filter_ipv4(allowed_remote_ips):
        exclusions.append(ipaddress.IPv4Network(f"{ip_str}/32"))
    for excl in exclusions:
        next_remaining: list[ipaddress.IPv4Network] = []
        for net in remaining:
            if excl.subnet_of(net):
                if net != excl:
                    next_remaining.extend(net.address_exclude(excl))
            elif not net.subnet_of(excl):
                next_remaining.append(net)
        remaining = next_remaining
    return ",".join(str(net) for net in ipaddress.collapse_addresses(remaining))

class WindowsDnsGuard:
    def __init__(self, allowed_remote_ips: tuple[str, ...] = (), command_runner=None, rule_prefix: str = "OGK_DNS_Guard") -> None:
        self.allowed_remote_ips = _filter_ipv4(allowed_remote_ips)
        self._runner = command_runner
        self.rule_prefix = rule_prefix

    def _run_cmd(self, args: list[str]) -> str:
        if self._runner is not None:
            return str(self._runner(args) or "")
        completed = subprocess.run(args, capture_output=True, text=True, check=True, timeout=15)
        return completed.stdout

    def enable_outbound_dns_guard(self, allowed_remote_ips: tuple[str, ...] | None = None) -> None:
        allowed = self.allowed_remote_ips if allowed_remote_ips is None else allowed_remote_ips
        remote_ips = _build_blocked_ipv4_ranges(allowed)
        self.disable_outbound_dns_guard()
        try:
            for proto in ("UDP", "TCP"):
                self._run_cmd([
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name={self.rule_prefix}_{proto}_53",
                    "dir=out", "action=block", f"protocol={proto}",
                    "remoteport=53", f"remoteip={remote_ips}", "profile=any",
                ])
        except Exception:
            self.disable_outbound_dns_guard()
            raise

    def disable_outbound_dns_guard(self) -> None:
        for proto in ("UDP", "TCP"):
            try:
                self._run_cmd([
                    "netsh", "advfirewall", "firewall", "delete", "rule",
                    f"name={self.rule_prefix}_{proto}_53",
                ])
            except Exception:
                pass

    def detect_manual_dns_change(self, expected_host: str = "127.0.0.1") -> list[dict]:
        expected = _validate_ipv4(expected_host)
        script = (
            "$res = @(); "
            "foreach ($a in Get-NetAdapter | Where-Object { $_.Status -eq 'Up' }) { "
            "$svrs = @(Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 "
            "-ErrorAction SilentlyContinue | Select-Object -ExpandProperty ServerAddresses); "
            "$res += [pscustomobject]@{ interface_index = [int]$a.ifIndex; alias = [string]$a.Name; "
            "servers = $svrs } }; "
            "$res | ConvertTo-Json -Compress"
        )
        raw = self._run_cmd(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script]).strip()
        if not raw:
            return []
        parsed = json.loads(raw)
        if not parsed:
            return []
        items = parsed if isinstance(parsed, list) else [parsed]
        drifted: list[dict] = []
        for item in items:
            raw_svrs = item.get("servers") or []
            if isinstance(raw_svrs, str):
                raw_svrs = [raw_svrs]
            servers = [_validate_ipv4(s) for s in raw_svrs if s]
            if servers != [expected]:
                drifted.append({
                    "interface_index": int(item["interface_index"]),
                    "alias": str(item.get("alias", "")),
                    "servers": servers,
                })
        return drifted

class WindowsDnsConfigManager(DnsAdapterManager):
    def __init__(self, snapshot_path: Path, command_runner=None, dns_guard: WindowsDnsGuard | None = None) -> None:
        self.snapshot_path = Path(snapshot_path)
        self._runner = command_runner
        self.dns_guard = dns_guard
        self._lock = threading.RLock()

    def _run_cmd(self, args: list[str]) -> str:
        if self._runner is not None:
            return str(self._runner(args) or "")
        completed = subprocess.run(args, capture_output=True, text=True, check=True, timeout=15)
        return completed.stdout

    def _ps(self, script: str) -> str:
        return self._run_cmd(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script])

    def _query_active_adapters(self) -> list[dict]:
        script = (
            "$res = @(); "
            "foreach ($a in Get-NetAdapter | Where-Object { $_.Status -eq 'Up' }) { "
            "$reg = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\' + $a.InterfaceGuid; "
            "$ns = (Get-ItemProperty -Path $reg -Name NameServer -ErrorAction SilentlyContinue).NameServer; "
            "$mode = if ([string]::IsNullOrWhiteSpace($ns)) { 'dhcp' } else { 'static' }; "
            "$svrs = @(Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 "
            "-ErrorAction SilentlyContinue | Select-Object -ExpandProperty ServerAddresses); "
            "$res += [pscustomobject]@{ interface_index = [int]$a.ifIndex; alias = [string]$a.Name; "
            "mode = $mode; servers = $svrs } }; "
            "$res | ConvertTo-Json -Compress"
        )
        raw = self._ps(script).strip()
        if not raw:
            return []
        parsed = json.loads(raw)
        if not parsed:
            return []
        items = parsed if isinstance(parsed, list) else [parsed]
        adapters: list[dict] = []
        for item in items:
            idx = int(item["interface_index"])
            mode = str(item.get("mode", "dhcp")).lower()
            if mode not in {"dhcp", "static"}:
                mode = "dhcp"
            raw_svrs = item.get("servers") or []
            if isinstance(raw_svrs, str):
                raw_svrs = [raw_svrs]
            servers = [_validate_ipv4(s) for s in raw_svrs if s]
            if mode == "static" and (not servers or all(ipaddress.IPv4Address(s).is_loopback for s in servers)):
                mode = "dhcp"
                servers = []
            adapters.append({
                "interface_index": idx,
                "alias": str(item.get("alias", "")),
                "mode": mode,
                "servers": servers,
            })
        return adapters

    def _load_snapshot(self) -> list[dict] | None:
        if not self.snapshot_path.exists():
            return None
        try:
            data = json.loads(self.snapshot_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        adapters = data.get("adapters") if isinstance(data, dict) else None
        if not isinstance(adapters, list) or not adapters:
            return None
        return adapters

    def snapshot_dns_config(self) -> None:
        with self._lock:
            if self._load_snapshot() is not None:
                return
            adapters = self._query_active_adapters()
            if not adapters:
                return
            self.snapshot_path.parent.mkdir(parents=True, exist_ok=True)
            payload = json.dumps({"schema_version": "1.0", "adapters": adapters}, indent=2)
            tmp_path = self.snapshot_path.with_name(self.snapshot_path.name + ".tmp")
            tmp_path.write_text(payload + "\n", encoding="utf-8")
            os.replace(tmp_path, self.snapshot_path)

    def apply_local_dns(self, host: str = "127.0.0.1") -> None:
        target_ip = _validate_ipv4(host)
        with self._lock:
            if self._load_snapshot() is None:
                self.snapshot_dns_config()
            adapters = self._load_snapshot() or []
            try:
                for ad in adapters:
                    idx = int(ad["interface_index"])
                    self._ps(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses ('{target_ip}')")
                if adapters and self.dns_guard is not None:
                    self.dns_guard.enable_outbound_dns_guard()
            except Exception:
                self.rollback_dns_config()
                raise
            try:
                self._run_cmd(["ipconfig", "/flushdns"])
            except Exception:
                pass

    def flush_dns_cache(self) -> None:
        try:
            self._run_cmd(["ipconfig", "/flushdns"])
        except Exception:
            pass

    def rollback_dns_config(self) -> None:
        errors: list[Exception] = []
        with self._lock:
            if self.dns_guard is not None:
                self.dns_guard.disable_outbound_dns_guard()
            adapters = self._load_snapshot()
            if adapters is None:
                return
            for ad in adapters:
                try:
                    idx = int(ad["interface_index"])
                    guard = f"if (Get-NetAdapter -InterfaceIndex {idx} -ErrorAction SilentlyContinue)"
                    if ad.get("mode") == "static" and ad.get("servers"):
                        ips = ",".join(f"'{_validate_ipv4(s)}'" for s in ad["servers"])
                        self._ps(f"{guard} {{ Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses ({ips}) }}")
                    else:
                        self._ps(f"{guard} {{ Set-DnsClientServerAddress -InterfaceIndex {idx} -ResetServerAddresses }}")
                except Exception as exc:
                    errors.append(exc)
            try:
                self._run_cmd(["ipconfig", "/flushdns"])
            except Exception:
                pass
            if errors:
                raise errors[0]
            try:
                self.snapshot_path.unlink(missing_ok=True)
            except OSError:
                pass

    def reconcile_dns_if_changed(self, expected_host: str = "127.0.0.1") -> list[dict]:
        with self._lock:
            snapshot = self._load_snapshot()
            if self.dns_guard is None or snapshot is None:
                return []
            expected = _validate_ipv4(expected_host)
            tracked = {int(ad["interface_index"]) for ad in snapshot}
            drifted = [
                ad for ad in self.dns_guard.detect_manual_dns_change(expected)
                if int(ad["interface_index"]) in tracked
            ]
            if not drifted:
                return []
            for ad in drifted:
                idx = int(ad["interface_index"])
                self._ps(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses ('{expected}')")
            try:
                self._run_cmd(["ipconfig", "/flushdns"])
            except Exception:
                pass
            return drifted

def resolve_session_user_sid(session_id: int) -> str:
    try:
        import win32api
        import win32security
        import win32ts

        token = win32ts.WTSQueryUserToken(session_id)
        try:
            user_sid, _ = win32security.GetTokenInformation(token, win32security.TokenUser)
            return win32security.ConvertSidToStringSid(user_sid)
        finally:
            win32api.CloseHandle(token)
    except Exception:
        return "S-1-5-32-545"

def _cancel_pipe_io(pipe_handle: object) -> None:
    try:
        import ctypes
        from ctypes import wintypes

        k32 = ctypes.windll.kernel32
        k32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        k32.CancelIoEx.restype = wintypes.BOOL
        raw_handle = int(getattr(pipe_handle, "handle", pipe_handle))
        k32.CancelIoEx(raw_handle, None)
    except Exception:
        pass

class WindowsPipeSession:
    """Phiên đọc/ghi khung Named Pipe 4-byte LE, chặn vượt trần 64 KiB trước khi đọc payload."""
    def __init__(self, pipe_handle: object, max_frame_bytes: int = MAX_FRAME_BYTES, pipe_backend=None,
                 executor: ThreadPoolExecutor | None = None) -> None:
        if isinstance(max_frame_bytes, bool) or max_frame_bytes < 1:
            raise ValueError("max_frame_bytes phải >= 1")
        self.pipe_handle = pipe_handle
        self.max_frame_bytes = int(max_frame_bytes)
        self._backend = pipe_backend
        self._executor = executor
        self._closed = False

    def _read_chunk(self, size: int) -> bytes:
        if self._backend is not None:
            return bytes(self._backend.read(self.pipe_handle, size))
        import win32file

        try:
            _, data = win32file.ReadFile(self.pipe_handle, size)
            return bytes(data)
        except Exception as exc:
            if getattr(exc, "winerror", None) in {109, 232, 233, 995}:
                raise BrokenPipeError("Named Pipe đã đóng") from exc
            raise

    def _read_exact(self, size: int) -> bytes:
        buf = bytearray()
        while len(buf) < size:
            chunk = self._read_chunk(size - len(buf))
            if not chunk:
                raise EOFError("Named Pipe đã đóng giữa chừng")
            buf.extend(chunk)
        return bytes(buf)

    def _read_frame_sync(self) -> bytes:
        header = self._read_exact(4)
        length = struct.unpack("<I", header)[0]
        if not 1 <= length <= self.max_frame_bytes:
            raise ValueError(f"Độ dài frame Named Pipe không hợp lệ: {length}")
        payload = self._read_exact(length)
        return header + payload

    def _write_frame_sync(self, raw: bytes) -> None:
        if not isinstance(raw, (bytes, bytearray)) or len(raw) > 4 + self.max_frame_bytes:
            raise ValueError("Frame phản hồi vượt quá giới hạn 64 KiB")
        data = bytes(raw)
        if self._backend is not None:
            self._backend.write(self.pipe_handle, data)
            return
        import win32file

        try:
            sent = 0
            while sent < len(data):
                _, written = win32file.WriteFile(self.pipe_handle, data if sent == 0 else data[sent:])
                if written <= 0:
                    raise BrokenPipeError("Named Pipe đã đóng")
                sent += int(written)
        except Exception as exc:
            if getattr(exc, "winerror", None) in {109, 232, 233, 995}:
                raise BrokenPipeError("Named Pipe đã đóng") from exc
            raise

    async def read_frame(self) -> bytes:
        if self._executor is not None:
            return await asyncio.get_running_loop().run_in_executor(self._executor, self._read_frame_sync)
        return await asyncio.to_thread(self._read_frame_sync)

    async def write_frame(self, raw: bytes) -> None:
        if self._executor is not None:
            await asyncio.get_running_loop().run_in_executor(self._executor, self._write_frame_sync, raw)
            return
        await asyncio.to_thread(self._write_frame_sync, raw)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._backend is not None:
            cancel_fn = getattr(self._backend, "cancel_io", None)
            if cancel_fn is not None:
                cancel_fn(self.pipe_handle)
            self._backend.close(self.pipe_handle)
            return
        import win32file
        import win32pipe

        _cancel_pipe_io(self.pipe_handle)
        try:
            win32pipe.DisconnectNamedPipe(self.pipe_handle)
        except Exception:
            pass
        try:
            win32file.CloseHandle(self.pipe_handle)
        except Exception:
            pass


class WindowsNamedPipeListener:
    """Lắng nghe Named Pipe cục bộ (chặn mạng LAN) và giao phiên cho NamedPipeServer."""
    def __init__(self, pipe_name: str, ipc_server: NamedPipeServer,
                 pipe_security: WindowsPipeSecurity | None = None, child_sid: str = "S-1-5-32-545",
                 max_instances: int = 4, listener_backend=None) -> None:
        if isinstance(max_instances, bool) or max_instances < 1:
            raise ValueError("max_instances phải >= 1")
        self.pipe_name = pipe_name
        self.ipc_server = ipc_server
        self.pipe_security = pipe_security or WindowsPipeSecurity()
        self.child_sid = _validate_sid(child_sid)
        self.max_instances = int(max_instances)
        self._backend = listener_backend
        self._stopped = False
        self._first_instance = True
        self._accept_lock = threading.Lock()
        self._pending_accept_handle: object | None = None
        self._executor: ThreadPoolExecutor | None = None
        self._accept_task: asyncio.Task | None = None
        self._client_tasks: set[asyncio.Task] = set()
        self._sessions: set[WindowsPipeSession] = set()

    def _accept_once_sync(self) -> WindowsPipeSession | None:
        is_first = self._first_instance
        if self._backend is not None:
            self._first_instance = False
            session = self._backend.accept_once(self.pipe_name, self.child_sid, 0x00000008, self.max_instances, is_first)
            if session is not None and self._stopped:
                session.close()
                return None
            return session
        import win32file
        import win32pipe

        sa = self.pipe_security.create_pipe_security_attributes(self.child_sid)
        open_mode = win32pipe.PIPE_ACCESS_DUPLEX | (0x00080000 if is_first else 0)
        pipe_mode = win32pipe.PIPE_TYPE_BYTE | win32pipe.PIPE_READMODE_BYTE | win32pipe.PIPE_WAIT | 0x00000008
        buf_size = MAX_FRAME_BYTES + 4
        handle = win32pipe.CreateNamedPipe(
            self.pipe_name, open_mode, pipe_mode,
            self.max_instances, buf_size, buf_size, 0, sa,
        )
        self._first_instance = False
        with self._accept_lock:
            if self._stopped:
                try:
                    win32file.CloseHandle(handle)
                except Exception:
                    pass
                return None
            self._pending_accept_handle = handle
        try:
            win32pipe.ConnectNamedPipe(handle, None)
        except Exception as exc:
            winerr = getattr(exc, "winerror", None)
            if winerr != 535:
                with self._accept_lock:
                    self._pending_accept_handle = None
                    stopped = self._stopped
                try:
                    win32file.CloseHandle(handle)
                except Exception:
                    pass
                if stopped or winerr == 995:
                    return None
                raise
        with self._accept_lock:
            self._pending_accept_handle = None
            stopped = self._stopped
            executor = self._executor
        if stopped:
            try:
                win32pipe.DisconnectNamedPipe(handle)
            except Exception:
                pass
            try:
                win32file.CloseHandle(handle)
            except Exception:
                pass
            return None
        return WindowsPipeSession(handle, executor=executor)

    async def _handle_session(self, session: WindowsPipeSession) -> None:
        self._sessions.add(session)
        try:
            await self.ipc_server.serve_authenticated_session(session)
        except Exception:
            pass
        finally:
            self._sessions.discard(session)
            session.close()

    async def _accept_loop(self) -> None:
        loop = asyncio.get_running_loop()

        def _close_late(done_fut) -> None:
            if done_fut.cancelled():
                return
            try:
                late = done_fut.result()
            except Exception:
                return
            if late is not None and self._stopped:
                late.close()

        while not self._stopped:
            try:
                if self._executor is not None:
                    fut = loop.run_in_executor(self._executor, self._accept_once_sync)
                else:
                    fut = asyncio.ensure_future(asyncio.to_thread(self._accept_once_sync))
                fut.add_done_callback(_close_late)
                session = await fut
            except asyncio.CancelledError:
                raise
            except Exception:
                if self._stopped:
                    return
                await asyncio.sleep(0.05)
                continue
            if session is None or self._stopped:
                if session is not None:
                    session.close()
                return
            if isinstance(session, WindowsPipeSession) and session._executor is None and self._executor is not None:
                session._executor = self._executor
            self._sessions.add(session)
            task = asyncio.create_task(self._handle_session(session))
            self._client_tasks.add(task)
            task.add_done_callback(self._client_tasks.discard)

    def _wake_accept_loop(self) -> None:
        if self._backend is not None:
            wake = getattr(self._backend, "close", None)
            if wake is not None:
                wake()
            return
        with self._accept_lock:
            pending = self._pending_accept_handle
            if pending is not None:
                _cancel_pipe_io(pending)
        import ntsecuritycon
        import win32file

        access = _pipe_client_access_mask(ntsecuritycon.FILE_GENERIC_READ, ntsecuritycon.FILE_GENERIC_WRITE)
        try:
            handle = win32file.CreateFile(
                self.pipe_name, access,
                0, None, win32file.OPEN_EXISTING, 0, None,
            )
            win32file.CloseHandle(handle)
        except Exception:
            pass

    async def start(self) -> None:
        if self._accept_task is not None and not self._accept_task.done():
            return
        with self._accept_lock:
            self._stopped = False
            self._first_instance = True
            if self._executor is None:
                self._executor = ThreadPoolExecutor(
                    max_workers=self.max_instances + 2,
                    thread_name_prefix="ogk-pipe",
                )
        self._accept_task = asyncio.create_task(self._accept_loop())

    async def stop(self) -> None:
        with self._accept_lock:
            self._stopped = True
        self._wake_accept_loop()
        for session in list(self._sessions):
            session.close()
        tasks = [t for t in ([self._accept_task] if self._accept_task else []) if not t.done()]
        tasks.extend(t for t in list(self._client_tasks) if not t.done())
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._accept_task = None
        with self._accept_lock:
            executor = self._executor
            self._executor = None
        if executor is not None:
            executor.shutdown(wait=False, cancel_futures=True)


class WindowsScmBackend:
    def install_service(self, service_class: str, name: str, display_name: str, description: str) -> None:
        import win32service
        import win32serviceutil

        win32serviceutil.InstallService(
            service_class, name, display_name,
            startType=win32service.SERVICE_AUTO_START, description=description,
        )

    def start_service(self, name: str) -> None:
        import win32serviceutil
        win32serviceutil.StartService(name)

    def stop_service(self, name: str, wait_sec: int = 15) -> None:
        import win32service
        import win32serviceutil

        win32serviceutil.StopService(name)
        win32serviceutil.WaitForServiceStatus(name, win32service.SERVICE_STOPPED, waitSecs=wait_sec)

    def remove_service(self, name: str) -> None:
        import win32serviceutil
        try:
            win32serviceutil.RemoveService(name)
        except Exception as exc:
            if getattr(exc, "winerror", None) != 1060:
                raise

def _recv_exact_bytes(conn: socket.socket, size: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < size:
        part = conn.recv(size - len(chunks))
        if not part:
            break
        chunks.extend(part)
    return bytes(chunks)


def _filter_non_loopback_ips(ips: tuple[str, ...] | list[str]) -> tuple[str, ...]:
    cleaned: list[str] = []
    for raw in ips:
        if not isinstance(raw, str):
            continue
        text = raw.strip()
        if not text:
            continue
        try:
            addr = ipaddress.ip_address(text)
        except ValueError:
            continue
        if not addr.is_loopback and text not in cleaned:
            cleaned.append(text)
    return tuple(cleaned)


class LocalDnsProxyController(DnsProxyController):
    """Mở listener DNS cục bộ UDP/TCP, chuyển tiếp passthrough và phát sự kiện lọc web."""

    def __init__(self, dns_core, *, bind_host: str = "127.0.0.1", bind_port: int = 53,
                 upstream_dns: tuple[str, ...] = ("1.1.1.1", "8.8.8.8"),
                 exempt_domains: set[str] | tuple[str, ...] | list[str] | None = None,
                 raw_forwarder=None, on_dns_event=None, socket_timeout_sec: float = 0.5) -> None:
        if isinstance(bind_port, bool) or not isinstance(bind_port, int) or not (0 <= bind_port <= 65535):
            raise ValueError("bind_port không hợp lệ")
        if isinstance(socket_timeout_sec, bool) or not isinstance(socket_timeout_sec, (int, float)) or not math.isfinite(socket_timeout_sec) or socket_timeout_sec <= 0:
            raise ValueError("socket_timeout_sec phải lớn hơn 0")
        self.dns_core = dns_core
        self.bind_host = bind_host
        self.bind_port = bind_port
        self.upstream_dns = _filter_non_loopback_ips(upstream_dns)
        self.exempt_domains = {
            str(d).strip().rstrip(".").lower()
            for d in (exempt_domains or ())
            if isinstance(d, str) and d.strip().rstrip(".")
        }
        self._raw_forwarder = raw_forwarder
        self._on_dns_event = on_dns_event
        self.socket_timeout_sec = float(socket_timeout_sec)
        self._lock = threading.RLock()
        self._policy = None
        self._stopped = True
        self._udp_sock: socket.socket | None = None
        self._tcp_sock: socket.socket | None = None
        self._udp_thread: threading.Thread | None = None
        self._tcp_thread: threading.Thread | None = None
        self.udp_port: int | None = None
        self.tcp_port: int | None = None

    @classmethod
    def from_config(cls, config: AgentConfig, *, categories_path: Path | None = None) -> "LocalDnsProxyController":
        import agent.dns as dns_mod
        import dns.exception
        import dns.resolver

        exempt: set[str] = set()
        host = (urlsplit(config.public_origin).hostname or "").strip().rstrip(".").lower()
        if host:
            try:
                ipaddress.ip_address(host)
            except ValueError:
                exempt.add(host)

        upstreams = _filter_non_loopback_ips(config.upstream_dns)
        cat_file = categories_path or (Path(__file__).resolve().parents[1] / "data" / "classification.json")
        categories = {}
        loader = getattr(dns_mod, "load_categories_from_json", None)
        if callable(loader) and cat_file.exists():
            try:
                categories = loader(cat_file, require_reviewed=True)
            except (OSError, ValueError):
                categories = {}

        def _safe_resolve(lookup_name: str, qtype_name: str) -> tuple[list[str], int]:
            saw_timeout = False
            last_exc: Exception | None = None
            for server_ip in upstreams:
                resolver = dns.resolver.Resolver(configure=False)
                resolver.nameservers = [server_ip]
                try:
                    answer = resolver.resolve(lookup_name, qtype_name, search=False, lifetime=2.0)
                    answers = [record.to_text() for record in answer]
                    ttl = int(answer.rrset.ttl) if answer.rrset is not None else 30
                    return answers, ttl
                except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                    return [], 30
                except dns.resolver.LifetimeTimeout as exc:
                    saw_timeout = True
                    last_exc = exc
                except (dns.resolver.NoNameservers, dns.exception.DNSException, OSError) as exc:
                    last_exc = exc
            if saw_timeout:
                raise TimeoutError("DNS upstream timeout") from last_exc
            if last_exc is not None:
                raise last_exc
            return [], 30

        dns_core = dns_mod.FilteringDNS(
            exempt_domains=exempt,
            categories=categories,
            resolver=_safe_resolve if upstreams else None,
        )
        return cls(
            dns_core,
            bind_host=config.dns_bind_host,
            bind_port=config.dns_bind_port,
            upstream_dns=config.upstream_dns,
            exempt_domains=exempt,
        )

    def set_event_callback(self, callback) -> None:
        with self._lock:
            self._on_dns_event = callback

    def update_policy(self, policy) -> None:
        with self._lock:
            self._policy = policy

    def _emit_event(self, callback, action: str, report_domain: str | None,
                    reason: str | None, policy) -> None:
        if callback is None or action not in {"allow", "block", "safesearch"} or not report_domain:
            return
        try:
            callback(action, report_domain, reason, policy)
        except Exception:
            pass

    def _forward_raw_wire(self, raw_query: bytes, *, tcp: bool = False) -> bytes | None:
        if self._raw_forwarder is not None:
            return self._raw_forwarder(raw_query, tcp=tcp)
        for server_ip in self.upstream_dns:
            try:
                family = socket.AF_INET6 if ":" in server_ip else socket.AF_INET
                if tcp:
                    with socket.socket(family, socket.SOCK_STREAM) as sock:
                        sock.settimeout(2.0)
                        sock.connect((server_ip, 53))
                        sock.sendall(struct.pack("!H", len(raw_query)) + raw_query)
                        hdr = _recv_exact_bytes(sock, 2)
                        if len(hdr) != 2:
                            continue
                        (length,) = struct.unpack("!H", hdr)
                        if not (0 < length <= 65535):
                            continue
                        body = _recv_exact_bytes(sock, length)
                        if len(body) == length:
                            return body
                else:
                    with socket.socket(family, socket.SOCK_DGRAM) as sock:
                        sock.settimeout(2.0)
                        sock.sendto(raw_query, (server_ip, 53))
                        data, _ = sock.recvfrom(4096)
                        if data:
                            return data
            except OSError:
                continue
        return None

    def _build_dns_response(self, query_msg, qname_obj, qtype, result) -> bytes:
        import dns.exception
        import dns.message
        import dns.rcode
        import dns.rdataclass
        import dns.rrset

        resp = dns.message.make_response(query_msg)
        if result.action == "block":
            resp.set_rcode(dns.rcode.NXDOMAIN)
            return resp.to_wire()
        if result.action == "error":
            resp.set_rcode(dns.rcode.SERVFAIL)
            return resp.to_wire()
        resp.set_rcode(dns.rcode.NOERROR)
        if result.answers:
            try:
                rrset = dns.rrset.from_text_list(
                    qname_obj, int(result.ttl_sec), dns.rdataclass.IN, qtype, list(result.answers),
                )
                resp.answer.append(rrset)
            except (dns.exception.DNSException, ValueError):
                resp.set_rcode(dns.rcode.SERVFAIL)
        return resp.to_wire()

    def handle_wire_query(self, raw_query: bytes, *, tcp: bool = False) -> bytes | None:
        import dns.exception
        import dns.message
        import dns.rcode
        import dns.rdatatype
        from pydantic import ValidationError
        from shared.models import DNSQuery

        try:
            query_msg = dns.message.from_wire(raw_query)
        except dns.exception.DNSException:
            return None
        if not query_msg.question:
            return None
        question = query_msg.question[0]
        raw_qname = str(question.name).rstrip(".").lower()
        qtype_name = dns.rdatatype.to_text(question.rdtype)

        with self._lock:
            policy = self._policy
            callback = self._on_dns_event

        if (
            policy is None
            or "." not in raw_qname
            or raw_qname in self.exempt_domains
        ):
            return self._forward_raw_wire(raw_query, tcp=tcp)
        try:
            supported = qtype_name in {"A", "AAAA", "CNAME"}
            dns_query = DNSQuery(qname=raw_qname, qtype=qtype_name if supported else 'A')
        except (ValidationError, ValueError):
            return self._forward_raw_wire(raw_query, tcp=tcp)

        try:
            if supported:
                result = self.dns_core.resolve(dns_query, policy)
            else:
                core = copy.copy(self.dns_core)
                core.resolver = lambda name, qtype: ([], 30)
                result = core.resolve(dns_query, policy)
                if result.action != 'block':
                    return self._forward_raw_wire(raw_query, tcp=tcp)
        except Exception:
            resp = dns.message.make_response(query_msg)
            resp.set_rcode(dns.rcode.SERVFAIL)
            return resp.to_wire()

        self._emit_event(callback, result.action, result.report_domain, result.reason, policy)
        return self._build_dns_response(query_msg, question.name, question.rdtype, result)

    def _udp_loop(self, sock: socket.socket) -> None:
        while True:
            with self._lock:
                if self._stopped:
                    return
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            reply = self.handle_wire_query(data, tcp=False)
            if reply:
                try:
                    sock.sendto(reply, addr)
                except OSError:
                    if self._stopped:
                        return

    def _handle_tcp_client(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(2.0)
            hdr = _recv_exact_bytes(conn, 2)
            if len(hdr) != 2:
                return
            (length,) = struct.unpack("!H", hdr)
            if not (0 < length <= 65535):
                return
            body = _recv_exact_bytes(conn, length)
            if len(body) != length:
                return
            reply = self.handle_wire_query(body, tcp=True)
            if reply:
                conn.sendall(struct.pack("!H", len(reply)) + reply)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _tcp_loop(self, sock: socket.socket) -> None:
        while True:
            with self._lock:
                if self._stopped:
                    return
            try:
                conn, _ = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            threading.Thread(target=self._handle_tcp_client, args=(conn,), daemon=True).start()

    def start(self) -> None:
        with self._lock:
            if not self._stopped:
                return
            family = socket.AF_INET6 if ":" in self.bind_host else socket.AF_INET
            udp_sock = socket.socket(family, socket.SOCK_DGRAM)
            tcp_sock = None
            try:
                udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                udp_sock.settimeout(self.socket_timeout_sec)
                udp_sock.bind((self.bind_host, self.bind_port))

                tcp_sock = socket.socket(family, socket.SOCK_STREAM)
                tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                tcp_sock.settimeout(self.socket_timeout_sec)
                tcp_sock.bind((self.bind_host, self.bind_port))
                tcp_sock.listen(32)
            except Exception:
                for sock in (tcp_sock, udp_sock):
                    if sock is not None:
                        try:
                            sock.close()
                        except OSError:
                            pass
                raise

            self._udp_sock = udp_sock
            self._tcp_sock = tcp_sock
            self.udp_port = udp_sock.getsockname()[1]
            self.tcp_port = tcp_sock.getsockname()[1]
            self._stopped = False
            self._udp_thread = threading.Thread(target=self._udp_loop, args=(udp_sock,), daemon=True)
            self._tcp_thread = threading.Thread(target=self._tcp_loop, args=(tcp_sock,), daemon=True)
            self._udp_thread.start()
            self._tcp_thread.start()

    def stop(self) -> None:
        with self._lock:
            self._stopped = True
            udp_sock = self._udp_sock
            tcp_sock = self._tcp_sock
            udp_thread = self._udp_thread
            tcp_thread = self._tcp_thread
            self._udp_sock = None
            self._tcp_sock = None
            self._udp_thread = None
            self._tcp_thread = None
            self.udp_port = None
            self.tcp_port = None
        for sock in (udp_sock, tcp_sock):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        for thread in (udp_thread, tcp_thread):
            if thread is not None and thread is not threading.current_thread():
                thread.join(timeout=2.0)


def is_process_admin() -> bool:
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False

def install_service(config=None, acl_manager=None, scm_backend=None, runner=None) -> None:
    from agent.service import install_service as _install
    _install(config=config, acl_manager=acl_manager, scm_backend=scm_backend, runner=runner)

def start_service(service_name: str = "OpenGuardKidsAgent", scm_backend=None) -> None:
    from agent.service import start_service as _start
    _start(service_name=service_name, scm_backend=scm_backend)

def uninstall_service(config=None, dns_manager=None, scm_backend=None, dns_guard=None) -> None:
    from agent.service import uninstall_service as _uninstall
    _uninstall(config=config, dns_manager=dns_manager, scm_backend=scm_backend, dns_guard=dns_guard)

def authorized_uninstall(config=None, **kwargs) -> dict:
    from agent.service import authorized_uninstall as _auth_uninstall
    return _auth_uninstall(config=config, **kwargs)

_WIN32_SERVICE_CLASS = None

def __getattr__(name: str):
    global _WIN32_SERVICE_CLASS
    if name != "Win32OpenGuardKidsService":
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    if _WIN32_SERVICE_CLASS is not None:
        return _WIN32_SERVICE_CLASS
    import win32service
    import win32serviceutil
    from agent.service import OpenGuardKidsService, SERVICE_DISPLAY_NAME, SERVICE_NAME

    class _Win32Backend:
        def __init__(self, framework) -> None:
            self._fw = framework

        def report_status(self, state: str, exit_code: int = 0) -> None:
            if state == "STOPPED" and exit_code == 0:
                return
            if state == "STOPPED" and exit_code != 0:
                self._fw.ReportServiceStatus(win32service.SERVICE_STOPPED, win32ExitCode=int(exit_code))
                return
            status_map = {
                "RUNNING": win32service.SERVICE_RUNNING,
                "STOP_PENDING": win32service.SERVICE_STOP_PENDING,
            }
            self._fw.ReportServiceStatus(status_map[state])

    class Win32OpenGuardKidsService(win32serviceutil.ServiceFramework):
        _svc_name_ = SERVICE_NAME
        _svc_display_name_ = SERVICE_DISPLAY_NAME
        _svc_description_ = "OpenGuard Kids transparent supervision agent (LocalSystem)"

        def __init__(self, args) -> None:
            super().__init__(args)
            self._delegate = OpenGuardKidsService(service_backend=_Win32Backend(self))

        def SvcDoRun(self) -> None:
            self._delegate.SvcDoRun()

        def SvcStop(self) -> None:
            self._delegate.SvcStop()

        def SvcShutdown(self) -> None:
            self._delegate.SvcShutdown()

    _WIN32_SERVICE_CLASS = Win32OpenGuardKidsService
    return _WIN32_SERVICE_CLASS


if __name__ == "__main__":
    from agent.service import main
    raise SystemExit(main(sys.argv[1:]))
