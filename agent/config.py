from collections.abc import Mapping
import ipaddress
import json
import os
from pathlib import Path
import re
from urllib.parse import urlsplit

DEFAULT_DATA_DIR = Path(r"C:\ProgramData\OpenGuardKids")
DEFAULT_PUBLIC_ORIGIN = "https://localhost:8443"
DEFAULT_OFFLINE_EXPIRY_DAYS = 7
DEFAULT_DNS_BIND_HOST = "127.0.0.1"
DEFAULT_DNS_BIND_PORT = 53
DEFAULT_UPSTREAM_DNS = ("1.1.1.1", "8.8.8.8")
DEFAULT_POLICY_KEY_VERSION = "lab-v1"

class ConfigError(ValueError):
    pass

class ProcessSnapshot:
    def __init__(self, pid: int, process_name: str, executable_path: Path | None,
                 executable_sha256: str | None = None, session_id: int | None = None) -> None:
        self.pid = pid
        self.process_name = process_name
        self.executable_path = executable_path
        self.executable_sha256 = executable_sha256
        self.session_id = session_id

class PipePeerIdentity:
    def __init__(self, sid: str, session_id: int, is_admin: bool = False) -> None:
        self.sid = sid
        self.session_id = session_id
        self.is_admin = is_admin

class SecretProtector:
    def protect(self, plaintext: bytes) -> bytes:
        raise NotImplementedError

    def unprotect(self, ciphertext: bytes) -> bytes:
        raise NotImplementedError

class ProcessInspector:
    def get_foreground_process(self) -> ProcessSnapshot | None:
        raise NotImplementedError

    def list_running_processes(self) -> list[ProcessSnapshot]:
        raise NotImplementedError

    def terminate_process(self, pid: int) -> None:
        raise NotImplementedError

class SessionMonitor:
    def get_idle_seconds(self) -> float:
        raise NotImplementedError

    def is_session_locked(self) -> bool:
        raise NotImplementedError

    def get_active_console_session_id(self) -> int | None:
        raise NotImplementedError

class WorkstationLocker:
    def lock_workstation(self) -> None:
        raise NotImplementedError

class DnsAdapterManager:
    def snapshot_dns_config(self) -> None:
        raise NotImplementedError

    def apply_local_dns(self, host: str = "127.0.0.1") -> None:
        raise NotImplementedError

    def rollback_dns_config(self) -> None:
        raise NotImplementedError

class PipePeerAuthenticator:
    def authenticate_peer(self, pipe_handle: object) -> PipePeerIdentity:
        raise NotImplementedError

def _parse_bool(raw: str, name: str) -> bool:
    norm = raw.strip().lower()
    if norm in {"true", "1", "yes"}:
        return True
    if norm in {"false", "0", "no"}:
        return False
    raise ConfigError(f"{name} phải là boolean hợp lệ")

def _parse_int(raw: str, name: str) -> int:
    try:
        return int(raw.strip())
    except ValueError as exc:
        raise ConfigError(f"{name} phải là số nguyên hợp lệ") from exc

class AgentConfig:
    """Cấu hình runtime, kiểm tra pin TLS và chống vòng lặp DNS."""
    def __init__(
        self,
        public_origin: str = DEFAULT_PUBLIC_ORIGIN,
        server_cert_sha256: str | None = None,
        offline_expiry_days: int = DEFAULT_OFFLINE_EXPIRY_DAYS,
        enable_path_proxy: bool = False,
        policy_key_version: str = DEFAULT_POLICY_KEY_VERSION,
        policy_hmac_key_hex: str | None = None,
        data_dir: Path = DEFAULT_DATA_DIR,
        dns_bind_host: str = DEFAULT_DNS_BIND_HOST,
        dns_bind_port: int = DEFAULT_DNS_BIND_PORT,
        upstream_dns: tuple[str, ...] = DEFAULT_UPSTREAM_DNS,
    ) -> None:
        self.public_origin = public_origin.strip()
        self.server_cert_sha256 = server_cert_sha256.strip().lower() if server_cert_sha256 is not None else None
        self.offline_expiry_days = offline_expiry_days
        self.enable_path_proxy = enable_path_proxy
        self.policy_key_version = policy_key_version.strip() if isinstance(policy_key_version, str) else policy_key_version
        self.policy_hmac_key_hex = policy_hmac_key_hex.strip().lower() if policy_hmac_key_hex is not None else None
        self.data_dir = data_dir
        self.dns_bind_host = dns_bind_host
        self.dns_bind_port = dns_bind_port
        self.upstream_dns = upstream_dns
        self.validate_safe_paths()

    def __repr__(self) -> str:
        return (
            f"AgentConfig(public_origin={self.public_origin!r}, "
            f"offline_expiry_days={self.offline_expiry_days!r}, "
            f"enable_path_proxy={self.enable_path_proxy!r}, "
            f"data_dir={self.data_dir!r}, "
            f"dns_bind_host={self.dns_bind_host!r}, "
            f"dns_bind_port={self.dns_bind_port!r})"
        )

    @property
    def db_path(self) -> Path:
        return self.data_dir / "agent_state.db"

    @property
    def device_public_path(self) -> Path:
        return self.data_dir / "device_public.json"

    @property
    def dns_snapshot_path(self) -> Path:
        return self.data_dir / "dns_backup.json"

    def validate_safe_paths(self, *, require_pin: bool = False) -> None:
        if (
            not isinstance(self.public_origin, str)
            or any(ch.isspace() or ord(ch) < 32 for ch in self.public_origin)
            or "?" in self.public_origin
            or "#" in self.public_origin
        ):
            raise ConfigError("OGK_PUBLIC_ORIGIN phải là origin HTTPS hợp lệ")
        try:
            parsed = urlsplit(self.public_origin)
            port = parsed.port
        except ValueError as exc:
            raise ConfigError("OGK_PUBLIC_ORIGIN phải là origin HTTPS hợp lệ") from exc
        if (
            parsed.scheme != "https"
            or not parsed.netloc
            or parsed.username is not None
            or parsed.password is not None
            or not parsed.hostname
            or port == 0
            or parsed.path not in {"", "/"}
        ):
            raise ConfigError("OGK_PUBLIC_ORIGIN phải là origin HTTPS hợp lệ")
        if self.public_origin.endswith("/"):
            self.public_origin = self.public_origin[:-1]

        if self.server_cert_sha256 is None:
            if require_pin:
                raise ConfigError("Thiếu OGK_SERVER_CERT_SHA256 để ghim chứng chỉ TLS")
        elif not re.fullmatch(r"[0-9a-f]{64}", self.server_cert_sha256):
            raise ConfigError("OGK_SERVER_CERT_SHA256 phải là SHA-256 hex thường 64 ký tự")

        if isinstance(self.offline_expiry_days, bool) or not isinstance(self.offline_expiry_days, int) or not 1 <= self.offline_expiry_days <= 30:
            raise ConfigError("OGK_OFFLINE_EXPIRY_DAYS phải trong khoảng 1..30")
        if not isinstance(self.enable_path_proxy, bool):
            raise ConfigError("OGK_ENABLE_PATH_PROXY phải là bool")
        if not (1 <= len(self.policy_key_version) <= 40) or not self.policy_key_version.strip():
            raise ConfigError("OGK_POLICY_KEY_VERSION không hợp lệ")

        if self.policy_hmac_key_hex is not None and (
            len(self.policy_hmac_key_hex) < 64
            or len(self.policy_hmac_key_hex) % 2 != 0
            or not re.fullmatch(r"[0-9a-f]+", self.policy_hmac_key_hex)
        ):
            raise ConfigError("OGK_POLICY_HMAC_KEY phải là chuỗi hex >= 64 ký tự")

        if not isinstance(self.data_dir, Path):
            raise ConfigError("data_dir phải là Path")
        raw_dir = str(self.data_dir)
        if not raw_dir.strip() or "\x00" in raw_dir or ".." in self.data_dir.parts:
            raise ConfigError("data_dir chứa đường dẫn không an toàn")

        try:
            bind_ip = ipaddress.ip_address(self.dns_bind_host)
        except ValueError as exc:
            raise ConfigError("dns_bind_host không hợp lệ") from exc
        if isinstance(self.dns_bind_port, bool) or not isinstance(self.dns_bind_port, int) or not 0 <= self.dns_bind_port <= 65535:
            raise ConfigError("dns_bind_port phải trong khoảng 0..65535")
        if not self.upstream_dns:
            raise ConfigError("upstream_dns không được rỗng")

        for upstream in self.upstream_dns:
            try:
                ip = ipaddress.ip_address(upstream)
            except ValueError as exc:
                raise ConfigError(f"upstream DNS không hợp lệ: {upstream}") from exc

            if ip.is_loopback or ip.is_unspecified or ip == bind_ip:
                raise ConfigError(f"upstream DNS không được trỏ loopback/listener: {upstream}")

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None, *, require_pin: bool = False) -> "AgentConfig":
        """Nạp AgentConfig từ biến môi trường và kiểm tra an toàn."""
        env = os.environ if environ is None else environ
        if environ is None:
            path = Path(env.get('OGK_AGENT_DATA_DIR', str(DEFAULT_DATA_DIR))) / 'connection.json'
            try:
                saved = json.loads(path.read_text(encoding='utf-8')) if path.exists() else {}
                allowed = {'OGK_PUBLIC_ORIGIN', 'OGK_SERVER_CERT_SHA256', 'OGK_POLICY_KEY_VERSION',
                           'OGK_UPSTREAM_DNS', 'OGK_DNS_BIND_HOST', 'OGK_DNS_BIND_PORT'}
                if not isinstance(saved, dict) or any(k not in allowed or not isinstance(v, str) for k, v in saved.items()):
                    raise ValueError
                env = {**env, **saved}
            except (OSError, ValueError) as error:
                raise ConfigError('Khong doc duoc connection.json cua Agent') from error

        def val(key: str) -> str | None:
            raw = env.get(key)
            return raw.strip() if raw and raw.strip() else None

        pin = val("OGK_SERVER_CERT_SHA256")
        hmac_key = val("OGK_POLICY_HMAC_KEY")
        raw_expiry = val("OGK_OFFLINE_EXPIRY_DAYS")
        raw_proxy = val("OGK_ENABLE_PATH_PROXY")
        raw_dir = val("OGK_AGENT_DATA_DIR")
        raw_port = val("OGK_DNS_BIND_PORT")
        upstream = (
            tuple(p.strip() for p in env["OGK_UPSTREAM_DNS"].split(",") if p.strip())
            if "OGK_UPSTREAM_DNS" in env
            else DEFAULT_UPSTREAM_DNS
        )

        cfg = cls(
            public_origin=val("OGK_PUBLIC_ORIGIN") or DEFAULT_PUBLIC_ORIGIN,
            server_cert_sha256=pin.lower() if pin else None,
            offline_expiry_days=_parse_int(raw_expiry, "OGK_OFFLINE_EXPIRY_DAYS") if raw_expiry else DEFAULT_OFFLINE_EXPIRY_DAYS,
            enable_path_proxy=_parse_bool(raw_proxy, "OGK_ENABLE_PATH_PROXY") if raw_proxy else False,
            policy_key_version=val("OGK_POLICY_KEY_VERSION") or DEFAULT_POLICY_KEY_VERSION,
            policy_hmac_key_hex=hmac_key.lower() if hmac_key else None,
            data_dir=Path(raw_dir) if raw_dir else DEFAULT_DATA_DIR,
            dns_bind_host=val("OGK_DNS_BIND_HOST") or DEFAULT_DNS_BIND_HOST,
            dns_bind_port=_parse_int(raw_port, "OGK_DNS_BIND_PORT") if raw_port else DEFAULT_DNS_BIND_PORT,
            upstream_dns=upstream,
        )
        cfg.validate_safe_paths(require_pin=require_pin)
        return cfg
