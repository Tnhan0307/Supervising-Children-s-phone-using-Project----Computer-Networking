import json
from pathlib import Path

import pytest
import rfc8785

from shared.models import Policy, SignedPolicy
from shared.signing import canonical_policy_bytes, sign_policy, verify_signed_policy


VECTOR = json.loads(
    (Path(__file__).parents[1] / "fixtures/policy_signature.json").read_text(encoding="utf-8")
)
KEY = bytes.fromhex(VECTOR["key_hex"])


@pytest.fixture
def policy():
    return Policy.model_validate(VECTOR["payload"])


def test_canonical_bytes_and_hmac_match_fixed_vector(policy):
    assert canonical_policy_bytes(policy) == VECTOR["canonical_utf8"].encode("utf-8")

    signed = sign_policy(policy, KEY)
    assert signed.signature == VECTOR["hmac_sha256"]
    received = SignedPolicy.model_validate_json(signed.model_dump_json())

    assert verify_signed_policy(received, KEY)


def test_signature_is_independent_of_json_key_order(policy):
    reordered_fields = dict(reversed(list(VECTOR["payload"].items())))
    reordered = Policy.model_validate(reordered_fields)

    assert sign_policy(reordered, KEY).signature == sign_policy(policy, KEY).signature


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("version", 2),
        ("key_version", "fixture-v2"),
        ("device_id", "00000000-0000-4000-8000-000000000002"),
    ],
)
def test_changed_payload_is_rejected(policy, field, value):
    signed = sign_policy(policy, KEY)
    received = signed.model_dump(mode="json")
    received["payload"][field] = value

    assert not verify_signed_policy(SignedPolicy.model_validate(received), KEY)


def test_signed_policy_keeps_snapshot_of_nested_data(policy):
    original_quota = policy.quota.weekday_sec
    signed = sign_policy(policy, KEY)
    policy.quota.weekday_sec += 60

    assert signed.payload.quota.weekday_sec == original_quota
    assert verify_signed_policy(signed, KEY)

    signed.payload.quota.weekday_sec += 60
    assert not verify_signed_policy(signed, KEY)


def test_wrong_key_is_rejected(policy):
    signed = sign_policy(policy, KEY)

    assert not verify_signed_policy(signed, b"\x0c" * 32)


def test_changed_signature_is_rejected(policy):
    signed = sign_policy(policy, KEY)
    received = SignedPolicy(payload=signed.payload, signature="0" * 64)

    assert not verify_signed_policy(received, KEY)


def test_short_key_is_a_configuration_error(policy):
    short_key = KEY[:-1]

    with pytest.raises(ValueError, match="32 byte"):
        sign_policy(policy, short_key)

    with pytest.raises(ValueError, match="32 byte"):
        verify_signed_policy(sign_policy(policy, KEY), short_key)


def test_noncanonicalizable_policy_is_rejected(policy):
    signed = sign_policy(policy, KEY)
    invalid_policy = policy.model_copy(update={"version": 2**53})
    received = SignedPolicy(payload=invalid_policy, signature=signed.signature)

    with pytest.raises(rfc8785.CanonicalizationError):
        sign_policy(invalid_policy, KEY)

    assert not verify_signed_policy(received, KEY)
