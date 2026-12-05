"""Chỉ chuẩn hóa bytes cho hợp đồng chữ ký, chưa quản lý khóa hay xác minh policy."""
import rfc8785

from shared.models import Policy


def canonical_policy_bytes(policy: Policy) -> bytes:
    """JCS/RFC8785 của payload Policy đầy đủ, UTF-8, không gồm signature ngoài."""
    return rfc8785.dumps(policy.model_dump(mode="json"))
