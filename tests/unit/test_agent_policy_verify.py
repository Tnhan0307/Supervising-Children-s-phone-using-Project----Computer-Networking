from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import hmac
import json
from pathlib import Path
from uuid import UUID, uuid4

import pytest

from agent.config import AgentConfig, SecretProtector
from agent.crypto import LocalSecretBox, PolicyKeyRing, PolicyVerificationError, PolicyVerifier
from shared.models import Policy, SignedPolicy
from shared.signing import canonical_policy_bytes

VECTOR = json.loads((Path(__file__).parents[1] / "fixtures/policy_signature.json").read_text(encoding="utf-8"))
FIXTURE_TIME = datetime(2026, 12, 6, 0, 0, 0, tzinfo=timezone.utc)


class _FakeSecretProtector(SecretProtector):
    def protect(self, plaintext: bytes) -> bytes:
        tag = hashlib.sha256(plaintext).digest()[:8]
        masked = bytes(b ^ 0x5A for b in plaintext)
        return b"FAKE1:" + tag + masked

    def unprotect(self, ciphertext: bytes) -> bytes:
        if not ciphertext.startswith(b"FAKE1:") or len(ciphertext) < 14:
            raise ValueError("Ciphertext giả bị hỏng định dạng")
        tag = ciphertext[6:14]
        plaintext = bytes(b ^ 0x5A for b in ciphertext[14:])
        if not hmac.compare_digest(hashlib.sha256(plaintext).digest()[:8], tag):
            raise ValueError("Ciphertext giả bị sửa đổi")
        return plaintext


def _sign(payload_dict: dict, key_hex: str) -> SignedPolicy:
    policy = Policy.model_validate(payload_dict)
    sig = hmac.new(bytes.fromhex(key_hex), canonical_policy_bytes(policy), hashlib.sha256).hexdigest()
    return SignedPolicy(payload=policy, signature=sig)


def _make_verifier() -> PolicyVerifier:
    ring = PolicyKeyRing()
    ring.set_key(VECTOR["payload"]["key_version"], VECTOR["key_hex"])
    return PolicyVerifier(ring)


def test_verify_matches_fixed_vector_and_rejects_field_tamper():
    verifier = _make_verifier()
    signed = SignedPolicy(payload=Policy.model_validate(VECTOR["payload"]), signature=VECTOR["hmac_sha256"])
    dev_id = UUID(VECTOR["payload"]["device_id"])
    child_id = UUID(VECTOR["payload"]["child_id"])

    verified = verifier.verify(signed, dev_id, child_id, now_utc=FIXTURE_TIME)
    assert verified.policy_id == signed.payload.policy_id

    tampered = deepcopy(VECTOR["payload"])
    tampered["quota"]["weekday_sec"] = 9999
    with pytest.raises(PolicyVerificationError):
        verifier.verify(SignedPolicy(payload=Policy.model_validate(tampered), signature=VECTOR["hmac_sha256"]), dev_id, child_id, now_utc=FIXTURE_TIME)

    tampered2 = deepcopy(VECTOR["payload"])
    tampered2["safesearch"] = False
    with pytest.raises(PolicyVerificationError):
        verifier.verify(SignedPolicy(payload=Policy.model_validate(tampered2), signature=VECTOR["hmac_sha256"]), dev_id, child_id, now_utc=FIXTURE_TIME)


def test_verify_rejects_unknown_key_version_and_wrong_ids():
    verifier = _make_verifier()
    payload = deepcopy(VECTOR["payload"])
    dev_id = UUID(payload["device_id"])
    child_id = UUID(payload["child_id"])

    with pytest.raises(PolicyVerificationError):
        verifier.verify(_sign(payload, VECTOR["key_hex"]), uuid4(), child_id, now_utc=FIXTURE_TIME)
    with pytest.raises(PolicyVerificationError):
        verifier.verify(_sign(payload, VECTOR["key_hex"]), dev_id, uuid4(), now_utc=FIXTURE_TIME)

    payload["key_version"] = "unknown-v99"
    with pytest.raises(PolicyVerificationError):
        verifier.verify(_sign(payload, VECTOR["key_hex"]), dev_id, child_id, now_utc=FIXTURE_TIME)


def test_verify_blocks_downgrade_and_same_version_digest_conflict():
    verifier = _make_verifier()
    v2_dict = deepcopy(VECTOR["payload"])
    v2_dict["version"] = 2
    v2_signed = _sign(v2_dict, VECTOR["key_hex"])
    dev_id = UUID(v2_dict["device_id"])
    child_id = UUID(v2_dict["child_id"])

    assert verifier.verify(v2_signed, dev_id, child_id, current_policy=v2_signed.payload, now_utc=FIXTURE_TIME) == v2_signed.payload

    v1_signed = SignedPolicy(payload=Policy.model_validate(VECTOR["payload"]), signature=VECTOR["hmac_sha256"])
    with pytest.raises(PolicyVerificationError):
        verifier.verify(v1_signed, dev_id, child_id, current_policy=v2_signed.payload, now_utc=FIXTURE_TIME)

    conflict_v2 = deepcopy(v2_dict)
    conflict_v2["quota"]["weekend_sec"] = 1200
    with pytest.raises(PolicyVerificationError):
        verifier.verify(_sign(conflict_v2, VECTOR["key_hex"]), dev_id, child_id, current_policy=v2_signed.payload, now_utc=FIXTURE_TIME)


def test_verify_rejects_expired_not_yet_effective_or_naive_time():
    verifier = _make_verifier()
    signed = SignedPolicy(payload=Policy.model_validate(VECTOR["payload"]), signature=VECTOR["hmac_sha256"])
    dev_id = UUID(VECTOR["payload"]["device_id"])
    child_id = UUID(VECTOR["payload"]["child_id"])

    with pytest.raises(PolicyVerificationError):
        verifier.verify(signed, dev_id, child_id, now_utc=datetime(2026, 12, 4, 23, 59, 59, tzinfo=timezone.utc))
    with pytest.raises(PolicyVerificationError):
        verifier.verify(signed, dev_id, child_id, now_utc=datetime(2026, 12, 12, 0, 0, 0, tzinfo=timezone.utc))
    with pytest.raises(PolicyVerificationError):
        verifier.verify(signed, dev_id, child_id, now_utc=datetime(2026, 12, 6, 0, 0, 0))

def test_policy_keyring_from_config_and_multiple_versions():
    empty_ring = PolicyKeyRing.from_config(AgentConfig())
    with pytest.raises(PolicyVerificationError):
        empty_ring.get_key("lab-v1")

    key1 = "aa" * 32
    key2 = "bb" * 32
    cfg = AgentConfig(policy_key_version="lab-v1", policy_hmac_key_hex=key1)
    ring = PolicyKeyRing.from_config(cfg)
    ring.set_key("lab-v2", key2)
    assert ring.get_key("lab-v1") == bytes.fromhex(key1)
    assert ring.get_key("lab-v2") == bytes.fromhex(key2)

    with pytest.raises(PolicyVerificationError):
        ring.set_key("lab-v3", "00" * 16)
    with pytest.raises(PolicyVerificationError):
        ring.set_key("", key1)

def test_local_secret_box_protects_and_detects_tamper():
    box = LocalSecretBox(_FakeSecretProtector())
    blob = box.seal_text("device-refresh-secret-token")
    assert b"device-refresh-secret-token" not in blob
    assert box.open_text(blob) == "device-refresh-secret-token"

    tampered = blob[:-1] + bytes([blob[-1] ^ 0xFF])
    with pytest.raises(ValueError):
        box.open_text(tampered)
    with pytest.raises(ValueError):
        box.seal_text("")
    with pytest.raises(ValueError):
        box.open_text(b"")
