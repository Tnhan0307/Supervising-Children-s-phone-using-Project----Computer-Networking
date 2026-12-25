from datetime import datetime, timezone
import hashlib
import hmac
import re
from uuid import UUID

from agent.config import AgentConfig, SecretProtector
from shared.models import Policy, SignedPolicy
from shared.signing import canonical_policy_bytes


class PolicyVerificationError(ValueError):
    """Lỗi khi chữ ký, phiên bản, thiết bị hoặc hạn dùng policy không hợp lệ."""

class PolicyKeyRing:
    """Quản lý khóa HMAC-SHA256 theo key_version cho phép giữ khóa cũ và khóa mới."""

    def __init__(self, keys: dict[str, bytes] | None = None) -> None:
        self._keys: dict[str, bytes] = dict(keys) if keys else {}

    def set_key(self, key_version: str, key_hex: str) -> None:
        version = key_version.strip()
        cleaned = key_hex.strip()
        if not version:
            raise PolicyVerificationError("key_version không được rỗng")
        if len(cleaned) < 64 or len(cleaned) % 2 != 0 or not re.fullmatch(r"[0-9a-fA-F]+", cleaned):
            raise PolicyVerificationError("Khóa HMAC phải là chuỗi hex chẵn >= 64 ký tự")
        self._keys[version] = bytes.fromhex(cleaned)

    def get_key(self, key_version: str) -> bytes:
        key = self._keys.get(key_version)
        if key is None:
            raise PolicyVerificationError(f"Không tìm thấy khóa cho key_version: {key_version}")
        return key

    @classmethod
    def from_config(cls, config: AgentConfig) -> "PolicyKeyRing":
        ring = cls()
        if config.policy_hmac_key_hex is not None:
            ring.set_key(config.policy_key_version, config.policy_hmac_key_hex)
        return ring

class PolicyVerifier:
    """Xác thực toàn vẹn, danh tính thiết bị, hạn dùng và chống hạ phiên bản SignedPolicy."""

    def __init__(self, keyring: PolicyKeyRing) -> None:
        self.keyring = keyring

    def verify(self, signed_policy: SignedPolicy, expected_device_id: UUID, expected_child_id: UUID,
               current_policy: Policy | None = None, now_utc: datetime | None = None,
               check_time: bool = True) -> Policy:
        if now_utc is None:
            now = datetime.now(timezone.utc)
        elif now_utc.tzinfo is None:
            raise PolicyVerificationError("now_utc phải có timezone UTC")
        else:
            now = now_utc.astimezone(timezone.utc)

        payload = signed_policy.payload
        key = self.keyring.get_key(payload.key_version)
        canonical = canonical_policy_bytes(payload)
        expected_sig = hmac.new(key, canonical, hashlib.sha256).hexdigest()

        if not hmac.compare_digest(expected_sig, signed_policy.signature):
            raise PolicyVerificationError("Chữ ký policy không hợp lệ")
        if payload.device_id != expected_device_id or payload.child_id != expected_child_id:
            raise PolicyVerificationError("Policy không khớp device_id hoặc child_id")
        if check_time and (now < payload.effective_at or now >= payload.expires_at):
            raise PolicyVerificationError("Policy chưa có hiệu lực hoặc đã hết hạn")

        if current_policy is not None:
            if payload.version < current_policy.version:
                raise PolicyVerificationError("Từ chối hạ phiên bản policy (downgrade)")
            if payload.version == current_policy.version and canonical != canonical_policy_bytes(current_policy):
                raise PolicyVerificationError("Từ chối policy trùng version nhưng khác nội dung")

        return payload

class LocalSecretBox:
    """Bọc chuỗi nhạy cảm qua SecretProtector (DPAPI trên Windows thật)."""

    def __init__(self, protector: SecretProtector) -> None:
        self.protector = protector

    def seal_text(self, secret: str) -> bytes:
        if not secret:
            raise ValueError("secret không được rỗng")
        return self.protector.protect(secret.encode("utf-8"))

    def open_text(self, blob: bytes) -> str:
        if not isinstance(blob, (bytes, bytearray)) or not blob:
            raise ValueError("Dữ liệu mã hóa không hợp lệ")
        raw = self.protector.unprotect(bytes(blob))
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("Dữ liệu giải mã không phải UTF-8 hợp lệ") from exc
