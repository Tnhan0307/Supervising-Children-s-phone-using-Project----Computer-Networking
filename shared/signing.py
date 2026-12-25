import hmac
import rfc8785
from shared.models import Policy, SignedPolicy

_MIN_KEY_BYTES = 32
def canonical_policy_bytes(policy: Policy) -> bytes:
    return rfc8785.dumps(policy.model_dump(mode="json"))


def _policy_mac(policy: Policy, key: bytes) -> str:
    if len(key) < _MIN_KEY_BYTES:
        raise ValueError("Khóa HMAC của policy phải có ít nhất 32 byte.")
    return hmac.digest(key, canonical_policy_bytes(policy), "sha256").hex()


def sign_policy(policy: Policy, key: bytes) -> SignedPolicy:
    payload = policy.model_copy(deep=True)
    return SignedPolicy(payload=payload, signature=_policy_mac(payload, key))


def verify_signed_policy(signed_policy: SignedPolicy, key: bytes) -> bool:
    """Kiểm tra HMAC bằng khóa tin cậy do lớp gọi chọn.

    Lớp gọi chịu trách nhiệm kiểm tra thiết bị, thời hạn và phiên bản policy.
    Khóa ngắn hơn yêu cầu là lỗi cấu hình và gây ra ValueError.
    """
    try:
        expected_signature = _policy_mac(signed_policy.payload, key)
    except rfc8785.CanonicalizationError:
        return False

    return hmac.compare_digest(expected_signature, signed_policy.signature)
