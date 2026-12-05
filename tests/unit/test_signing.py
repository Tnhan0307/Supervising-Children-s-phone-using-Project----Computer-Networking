import hashlib
import hmac
import json
from pathlib import Path

from shared.models import Policy
from shared.signing import canonical_policy_bytes

VECTOR = json.loads((Path(__file__).parents[1] / "fixtures/policy_signature.json").read_text(encoding="utf-8"))


def test_canonical_bytes_and_hmac_match_fixed_vector():
    payload = Policy.model_validate(VECTOR["payload"])
    canonical = canonical_policy_bytes(payload)
    assert canonical == VECTOR["canonical_utf8"].encode("utf-8")
    assert hmac.new(bytes.fromhex(VECTOR["key_hex"]), canonical, hashlib.sha256).hexdigest() == VECTOR["hmac_sha256"]


def test_canonical_order_is_stable_and_modified_policy_changes_signature():
    reversed_payload = dict(reversed(list(VECTOR["payload"].items())))
    original = canonical_policy_bytes(Policy.model_validate(reversed_payload))
    assert original == VECTOR["canonical_utf8"].encode("utf-8")
    reversed_payload["version"] = 2
    altered = canonical_policy_bytes(Policy.model_validate(reversed_payload))
    assert hmac.new(bytes.fromhex(VECTOR["key_hex"]), altered, hashlib.sha256).hexdigest() != VECTOR["hmac_sha256"]
