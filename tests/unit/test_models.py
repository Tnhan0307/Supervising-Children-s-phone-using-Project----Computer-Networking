from copy import deepcopy

import pytest
from pydantic import ValidationError

from shared import models as m
from tests.fixtures.examples import EVENT, EXAMPLES, ID, POLICY_INPUT


def test_activity_has_exact_pdf_fields_and_enum():
    assert set(m.ActivityEvent.model_fields) == {"ts", "device_id", "child_id", "type", "subject", "duration_sec", "policy_id"}
    assert {item.value for item in m.EventType} == {"app_start", "app_stop", "domain_query", "blocked_app", "blocked_domain", "quota_warning", "locked", "unlock_request", "override_granted"}


@pytest.mark.parametrize("extra", ["event_id", "url", "window_title", "screenshot", "keystrokes"])
def test_activity_rejects_extra_telemetry(extra):
    with pytest.raises(ValidationError):
        m.ActivityEvent.model_validate(dict(EVENT, **{extra: "forbidden"}))


@pytest.mark.parametrize("value", ["https://example.com/a", "example.com/a", "example.com?x=1", "EXAMPLE.COM"])
def test_domain_event_rejects_urls_and_unnormalized_names(value):
    with pytest.raises(ValidationError):
        m.ActivityEvent.model_validate(dict(EVENT, type="domain_query", subject=value, duration_sec=0))


@pytest.mark.parametrize("value", [-1, True, 1.5])
def test_duration_is_nonnegative_strict_seconds(value):
    with pytest.raises(ValidationError):
        m.ActivityEvent.model_validate(dict(EVENT, duration_sec=value))


def test_activity_requires_utc_and_only_stop_contributes_duration():
    with pytest.raises(ValidationError):
        m.ActivityEvent.model_validate(dict(EVENT, ts="2026-12-05T00:00:00"))
    with pytest.raises(ValidationError):
        m.ActivityEvent.model_validate(dict(EVENT, type="app_start", duration_sec=60))


def test_schedule_requires_exact_matrix_and_strict_bools():
    value = deepcopy(POLICY_INPUT["schedule"])
    value["allowed"][0].pop()
    with pytest.raises(ValidationError):
        m.Schedule.model_validate(value)
    value = deepcopy(POLICY_INPUT["schedule"])
    value["allowed"][0][0] = 1
    with pytest.raises(ValidationError):
        m.Schedule.model_validate(value)


def test_policy_requires_unique_six_categories_and_ordered_dates():
    value = deepcopy(POLICY_INPUT)
    value["category_rules"][0] = value["category_rules"][1]
    with pytest.raises(ValidationError):
        m.PolicyInput.model_validate(value)
    value = deepcopy(EXAMPLES["Policy"])
    value["expires_at"] = value["effective_at"]
    with pytest.raises(ValidationError):
        m.Policy.model_validate(value)


def test_batch_has_separate_ids_and_rejects_duplicate_ids():
    batch = m.EventBatch.model_validate(EXAMPLES["EventBatch"])
    assert "event_id" not in m.ActivityEvent.model_fields
    value = deepcopy(EXAMPLES["EventBatch"])
    value["items"].append(value["items"][0])
    with pytest.raises(ValidationError):
        m.EventBatch.model_validate(value)


def test_command_has_kind_specific_payload_and_ack_proves_time():
    with pytest.raises(ValidationError):
        m.CommandInput(kind="lock", additional_sec=900)
    with pytest.raises(ValidationError):
        m.CommandInput(kind="add_time")
    with pytest.raises(ValidationError):
        m.CommandAck(command_id=ID, status="applied")


def test_ipc_cannot_request_unlock_or_forge_peer_identity():
    with pytest.raises(ValidationError):
        m.IPCRequest(request_id=ID, method="unlock")
    with pytest.raises(ValidationError):
        m.IPCRequest(request_id=ID, method="status", sid="fake-admin")


def test_ipc_checks_payload_and_exactly_one_outcome():
    with pytest.raises(ValidationError):
        m.IPCRequest(request_id=ID, method="more_time")
    with pytest.raises(ValidationError):
        m.IPCResponse(request_id=ID)
    with pytest.raises(ValidationError):
        m.IPCResponse(request_id=ID, result=EXAMPLES["TrayStatus"], error={"code":"X","message":"X"})


def test_child_request_has_kind_specific_fields():
    with pytest.raises(ValidationError):
        m.ChildRequestInput(request_id=ID, kind="wrong_block", requested_sec=900)


def test_proxy_is_disabled_and_rejects_query_in_path_rule():
    assert m.ProxyConfig().enabled is False
    with pytest.raises(ValidationError):
        m.PathRule(domain="example.com", path_prefix="/a?private=x", action="block", reason="lab")


@pytest.mark.parametrize("end", ["2026-12-04", "2027-01-05"])
def test_report_range_rejects_reverse_and_over_31_days(end):
    with pytest.raises(ValidationError):
        m.ReportRange(start_day="2026-12-05", end_day=end)
