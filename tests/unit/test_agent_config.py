import importlib
import json
from pathlib import Path
import sys

import pytest

from agent.config import (
    DEFAULT_OFFLINE_EXPIRY_DAYS,
    DEFAULT_PUBLIC_ORIGIN,
    AgentConfig,
    ConfigError,
    PipePeerIdentity,
    ProcessSnapshot,
    SecretProtector,
)

def test_from_env_defaults_and_lazy_paths(tmp_path):
    target_dir = tmp_path / "not_created"
    cfg = AgentConfig.from_env({"OGK_AGENT_DATA_DIR": str(target_dir)})

    assert cfg.public_origin == DEFAULT_PUBLIC_ORIGIN
    assert cfg.server_cert_sha256 is None
    assert cfg.offline_expiry_days == DEFAULT_OFFLINE_EXPIRY_DAYS == 7
    assert cfg.enable_path_proxy is False
    assert cfg.dns_bind_host == "127.0.0.1"
    assert cfg.dns_bind_port == 53
    assert cfg.upstream_dns == ("1.1.1.1", "8.8.8.8")
    assert cfg.db_path == target_dir / "agent_state.db"
    assert cfg.device_public_path == target_dir / "device_public.json"
    assert cfg.dns_snapshot_path == target_dir / "dns_backup.json"
    assert not target_dir.exists()

def test_from_env_custom_values_and_secret_masking(tmp_path):
    pin, hmac_key = "A1" * 32, "0B" * 32
    cfg = AgentConfig.from_env(
        {
            "OGK_PUBLIC_ORIGIN": "https://192.168.1.10:8443",
            "OGK_SERVER_CERT_SHA256": pin,
            "OGK_OFFLINE_EXPIRY_DAYS": "5",
            "OGK_ENABLE_PATH_PROXY": "false",
            "OGK_POLICY_KEY_VERSION": "lab-v2",
            "OGK_POLICY_HMAC_KEY": hmac_key,
            "OGK_AGENT_DATA_DIR": str(tmp_path),
            "OGK_DNS_BIND_PORT": "5353",
            "OGK_UPSTREAM_DNS": "9.9.9.9, 1.0.0.1",
        },
        require_pin=True,
    )

    assert cfg.server_cert_sha256 == pin.lower()
    assert cfg.offline_expiry_days == 5
    assert cfg.policy_hmac_key_hex == hmac_key.lower()
    assert cfg.dns_bind_port == 5353
    assert cfg.upstream_dns == ("9.9.9.9", "1.0.0.1")
    assert hmac_key.lower() not in repr(cfg)

@pytest.mark.parametrize("env", [{}, {"OGK_SERVER_CERT_SHA256": ""}, {"OGK_SERVER_CERT_SHA256": "  "}])
def test_require_pin_rejects_missing_cert(env):
    with pytest.raises(ConfigError):
        AgentConfig.from_env(env, require_pin=True)

@pytest.mark.parametrize("pin", ["abc", "z" * 64, "0" * 63, "0" * 65])
def test_rejects_malformed_cert_pin(pin):
    with pytest.raises(ConfigError):
        AgentConfig.from_env({"OGK_SERVER_CERT_SHA256": pin})

@pytest.mark.parametrize(
    "origin",
    ["http://localhost:8443", "https://", "localhost:8443", "https://localhost:8443/api", "https://localhost:8443?x=1"],
)
def test_rejects_invalid_public_origin(origin):
    with pytest.raises(ConfigError):
        AgentConfig.from_env({"OGK_PUBLIC_ORIGIN": origin})

@pytest.mark.parametrize("upstream", ["127.0.0.1", "127.0.0.53", "::1", "0.0.0.0", "1.1.1.1, 127.0.0.1", "", "bad"])
def test_rejects_loopback_empty_or_bad_upstream_dns(upstream):
    with pytest.raises(ConfigError):
        AgentConfig.from_env({"OGK_UPSTREAM_DNS": upstream})

def test_rejects_upstream_matching_bind_host():
    with pytest.raises(ConfigError):
        AgentConfig(dns_bind_host="10.0.0.5", upstream_dns=("10.0.0.5",))

@pytest.mark.parametrize(
    "env",
    [
        {"OGK_OFFLINE_EXPIRY_DAYS": "0"},
        {"OGK_OFFLINE_EXPIRY_DAYS": "31"},
        {"OGK_OFFLINE_EXPIRY_DAYS": "seven"},
        {"OGK_ENABLE_PATH_PROXY": "maybe"},
        {"OGK_DNS_BIND_PORT": "70000"},
        {"OGK_DNS_BIND_HOST": "not-ip"},
        {"OGK_POLICY_HMAC_KEY": "0b" * 16},
        {"OGK_POLICY_HMAC_KEY": "zz" * 32},
        {"OGK_POLICY_HMAC_KEY": "0" * 65},
        {"OGK_AGENT_DATA_DIR": r"C:\ProgramData\..\Windows"},
    ],
)
def test_rejects_invalid_limits_flags_keys_and_traversal(env):
    with pytest.raises(ConfigError):
        AgentConfig.from_env(env)

def test_passive_import_has_no_win32_or_psutil():
    importlib.import_module("agent.config")
    for mod in ("win32api", "win32serviceutil", "win32crypt", "psutil"):
        assert mod not in sys.modules

    snap = ProcessSnapshot(pid=1234, process_name="notepad.exe", executable_path=Path("notepad.exe"))
    peer = PipePeerIdentity(sid="S-1-5-21-1001", session_id=1)
    assert (snap.pid, peer.is_admin) == (1234, False)
    with pytest.raises(NotImplementedError):
        SecretProtector().protect(b"x")

def test_direct_init_normalizes_origin_and_hex_fields():
    pin, hmac_key = "A1" * 32, "0B" * 32
    cfg = AgentConfig(
        public_origin=" https://localhost:8443/ ",
        server_cert_sha256=f" {pin} ",
        policy_hmac_key_hex=f" {hmac_key} ",
    )
    assert cfg.public_origin == "https://localhost:8443"
    assert cfg.server_cert_sha256 == pin.lower()
    assert cfg.policy_hmac_key_hex == hmac_key.lower()
    with pytest.raises(ConfigError):
        AgentConfig(public_origin="https://localhost:8443//")
    for bad_origin in (
        "https://user:pass@localhost:8443",
        "https://local\r\nhost:8443",
        "https://localhost:0",
        "https://localhost:99999",
        "https://[::1",
        "https://localhost:8443?",
    ):
        with pytest.raises(ConfigError):
            AgentConfig(public_origin=bad_origin)
    with pytest.raises(ConfigError):
        AgentConfig(offline_expiry_days=7.5)
    with pytest.raises(ConfigError):
        AgentConfig(dns_bind_port=53.5)


def test_service_reads_saved_connection_without_reboot(tmp_path, monkeypatch):
    monkeypatch.setenv("OGK_AGENT_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("OGK_PUBLIC_ORIGIN", "https://old.invalid:8443")
    saved = {
        "OGK_PUBLIC_ORIGIN": "https://127.0.0.1:8443",
        "OGK_SERVER_CERT_SHA256": "ab" * 32,
        "OGK_POLICY_KEY_VERSION": "v1",
    }
    path = tmp_path / "connection.json"
    path.write_text(json.dumps(saved), encoding="utf-8")
    config = AgentConfig.from_env(require_pin=True)
    assert config.public_origin == saved["OGK_PUBLIC_ORIGIN"]
    assert config.policy_key_version == "v1"
    path.write_text('{"OGK_SERVER_CERT_SHA256": 123}', encoding="utf-8")
    with pytest.raises(ConfigError):
        AgentConfig.from_env()
