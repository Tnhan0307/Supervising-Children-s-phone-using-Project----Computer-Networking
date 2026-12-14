"""Ví dụ hợp đồng, chỉ dữ liệu trung tính và token giả có nhãn fixture."""
from copy import deepcopy
import json
from pathlib import Path

ID = "00000000-0000-4000-8000-000000000001"
TS = "2026-12-05T00:00:00Z"
LATER = "2026-12-12T00:00:00Z"
PRINCIPAL = {"actor_id": ID, "parent_id": ID, "role": "parent", "child_ids": [ID]}
POLICY_INPUT = {
    "schema_version": "1.0",
    "quota": {"weekday_sec": 5400, "weekend_sec": 7200},
    "schedule": {"timezone": "UTC", "allowed": [[True] * 48 for _ in range(7)]},
    "app_rules": [{"process_name": "notepad.exe", "executable_sha256": "0" * 64,
                   "action": "block", "reason": "Luật mẫu trong lab", "set_by": ID}],
    "domain_rules": [{"domain": "example.com", "include_subdomains": True,
                      "action": "block", "reason": "Miền thử nghiệm trung tính", "set_by": ID}],
    "category_rules": [{"category": category, "action": "allow"} for category in
                       ["education", "entertainment", "social", "games", "age_inappropriate", "unclassified"]],
    "safesearch": True,
}
POLICY = dict(deepcopy(POLICY_INPUT), policy_id=ID, child_id=ID, device_id=ID,
              version=1, effective_at=TS, expires_at=LATER, key_version="fixture-v1")
COMMAND = {"schema_version": "1.0", "kind": "add_time", "additional_sec": 900,
           "command_id": ID, "device_id": ID, "issued_at": TS,
           "expires_at": "2026-12-05T00:05:00Z", "purge_generation": 0}
EVENT = {"ts": TS, "device_id": ID, "child_id": ID, "type": "app_stop",
         "subject": "notepad.exe", "duration_sec": 60, "policy_id": ID}
REQUEST = {"schema_version": "1.0", "request_id": ID, "kind": "more_time", "requested_sec": 900, "domain": None, "reason": "Con cần hoàn thành bài tập Toán."}
REPORT = {"schema_version": "1.0", "child_id": ID, "timezone": "UTC",
          "days": [{"day": "2026-12-05", "active_sec": 60, "blocked_count": 1}],
          "top_apps": [{"subject": "notepad.exe", "duration_sec": 60, "query_count": 0}],
          "top_domains": [{"subject": "example.com", "duration_sec": 0, "query_count": 1}]}
AUDIT = {"audit_id": ID, "actor_id": ID, "child_id": ID, "ts": TS,
         "source_ip": "192.0.2.1", "policy_before": None, "policy_after": POLICY_INPUT}
TRAY = {"schema_version": "1.0", "remaining_sec": 900, "agent_state": "ready",
        "policy_id": ID, "reason": None, "set_by": None}
EXAMPLES = {
    "LoginInput": {"username": "fixture-parent", "password": "fixture-only-password"},
    "ParentSession": {"principal": PRINCIPAL, "expires_at": "2026-12-05T12:00:00Z", "csrf_token": "fixture-" + "0" * 32},
    "Principal": PRINCIPAL,
    "Done": {"completed": True},
    "ErrorResponse": {"error": {"code": "NOT_IMPLEMENTED", "message": "Fixture minh họa", "owner": "N1"}},
    "ChildInput": {"display_name": "Biệt danh lab"},
    "Child": {"display_name": "Biệt danh lab", "child_id": ID, "parent_id": ID},
    "Device": {"device_id": ID, "child_id": ID, "display_name": "Máy lab", "revoked": False, "policy_version": 1, "purge_generation": 0},
    "EnrollmentCode": {"code": "ABCD1234", "expires_at": "2026-12-05T00:10:00Z"},
    "EnrollmentInput": {"code": "ABCD1234", "fingerprint_sha256": "0" * 64, "display_name": "Máy lab"},
    "ChildSessionInput": {"code": "VIEW1234"},
    "DeviceCredentials": {"device_id": ID, "child_id": ID, "access_token": "fixture-access-only", "refresh_token": "fixture-refresh-only", "expires_in_sec": 900, "purge_generation": 0},
    "RefreshInput": {"device_id": ID, "refresh_token": "fixture-refresh-only"},
    "PolicyInput": POLICY_INPUT,
    "Policy": POLICY,
    "SignedPolicy": {"payload": POLICY, "signature": "0" * 64},
    "CommandInput": {"kind": "add_time", "additional_sec": 900},
    "Command": COMMAND,
    "CommandAck": {"command_id": ID, "status": "applied", "applied_at": TS, "error_code": None},
    "HeartbeatInput": {"policy_version": 1, "used_today_sec": 60, "purge_generation": 0, "agent_state": "ready", "tray_visible": True},
    "HeartbeatOutput": {"server_time": TS, "policy_version": 1, "purge_generation": 0, "commands": [COMMAND]},
    "ActivityEvent": EVENT,
    "EventBatch": {"batch_id": ID, "purge_generation": 0, "items": [{"event_id": ID, "event": EVENT}]},
    "BatchReceipt": {"batch_id": ID, "items": [{"event_id": ID, "status": "accepted", "error_code": None}]},
    "ChildRequestInput": REQUEST,
    "ChildRequest": dict(REQUEST, child_id=ID, device_id=ID, status="pending", response_reason=None),
    "RequestDecision": {"decision": "approved", "reason": "Hoàn thành bài học"},
    "AuditEntry": AUDIT,
    "AuditPage": {"items": [AUDIT], "next_cursor": None},
    "ActivityReport": REPORT,
    "DeletionJob": {"deletion_id": ID, "child_id": ID, "purge_generation": 1, "status": "pending_agent", "pending_device_ids": [ID]},
    "DeletionAck": {"deletion_id": ID, "purge_generation": 1},
    "TrayStatus": TRAY,
    "IPCRequest": {"request_id": ID, "method": "status"},
    "IPCResponse": {"request_id": ID, "result": TRAY, "error": None},
    "DNSQuery": {"qname": "www.example.com", "qtype": "A"},
    "DNSResult": {"action": "block", "answers": [], "ttl_sec": 30, "report_domain": "example.com", "reason": "Miền lab", "error_code": None},
    "DomainRecord": {"domain": "example.com", "category": "unclassified", "source": "fixture only", "reviewed": False},
    "ProxyConfig": {"enabled": False, "rules": [{"domain": "example.com", "path_prefix": "/games", "action": "block", "reason": "Luật lab"}]},
    "ProxyDecision": {"action": "block", "reason": "Luật lab", "error_code": None},
}
EXAMPLES["ChildList"] = {"items": [EXAMPLES["Child"]]}
EXAMPLES["DeviceList"] = {"items": [EXAMPLES["Device"]]}
EXAMPLES["RequestList"] = {"items": [EXAMPLES["ChildRequest"]]}
EXAMPLES["PolicyView"] = {"child_id": ID, "version": 1, "policy": POLICY_INPUT}
EXAMPLES["WebChildRequest"] = dict(REQUEST, device_id=ID)
EXAMPLES["SignedPolicy"]["signature"] = json.loads(
    Path(__file__).with_name("policy_signature.json").read_text(encoding="utf-8")
)["hmac_sha256"]
