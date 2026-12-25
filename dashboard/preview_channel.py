"""IPC giả lập qua API loopback để tray và web dùng cùng một preview store."""

from datetime import date
import struct
from urllib.parse import urlsplit

from shared.models import (
    ActivityReport,
    AuditPage,
    ChildRequest,
    Done,
    IPCRequest,
    IPCResponse,
    TrayStatus,
)


class PreviewAPIChannel:
    def __init__(self, base_url="http://127.0.0.1:8765", *, client=None):
        url = urlsplit(base_url)
        if (
            url.scheme != "http"
            or url.hostname != "127.0.0.1"
            or url.username
            or url.password
        ):
            raise ValueError("Preview chỉ dùng HTTP loopback 127.0.0.1")
        if client is None:
            import httpx

            client = httpx.Client(base_url=base_url, timeout=3)
        self.client = client
        self.csrf = None

    def get(self, path, **kwargs):
        response = self.client.get("/api/v1" + path, **kwargs)
        response.raise_for_status()
        return response.json()

    def exchange(self, frame):
        request = IPCRequest.model_validate_json(frame[4:])
        if self.csrf is None:
            self.login()
        child_id = self.child_id
        base = f"/children/{child_id}"
        if request.method == "ui_presence":
            result = Done(completed=True)
        elif request.method == "status":
            context = self.get("/preview/context")
            today = context["today"]
            report = self.get(
                base + "/reports", params={"start_day": today, "end_day": today}
            )
            policy = self.get(base + "/policy")["policy"]
            key = (
                "weekend_sec"
                if date.fromisoformat(today).weekday() >= 5
                else "weekday_sec"
            )
            quota = policy["quota"][key] + context["bonuses"].get(child_id, 0)
            result = TrayStatus(
                remaining_sec=max(0, quota - report["days"][0]["active_sec"]),
                agent_state="ready",
                policy_id=None,
                reason="Dữ liệu mô phỏng, chưa điều khiển máy thật",
                set_by=None,
            )
        elif request.method == "report":
            today = self.get("/preview/context")["today"]
            period = request.report_range
            params = {
                "start_day": str(period.start_day) if period else today,
                "end_day": str(period.end_day) if period else today,
            }
            result = ActivityReport.model_validate(
                self.get(base + "/reports", params=params)
            )
        elif request.method == "audit":
            params = {"limit": request.audit_limit}
            if request.audit_cursor:
                params["cursor"] = request.audit_cursor
            data = self.get(base + "/audit", params=params)
            for row in data["items"]:
                row["source_ip"] = "[redacted]"
            result = AuditPage.model_validate(data)
        else:
            device = self.get(base + "/devices")["items"][0]["device_id"]
            response = self.client.post(
                "/api/v1" + base + "/requests",
                json={**request.child_request.model_dump(mode="json"), "device_id": device},
                headers={
                    "X-CSRF-Token": self.csrf,
                    "Idempotency-Key": str(request.request_id),
                },
            )
            response.raise_for_status()
            result = ChildRequest.model_validate(response.json())
        payload = (
            IPCResponse(request_id=request.request_id, result=result)
            .model_dump_json()
            .encode("utf-8")
        )
        return struct.pack("<I", len(payload)) + payload

    def login(self):
        response = self.client.post(
            "/api/v1/auth/login",
            json={"username": "con", "password": "OpenGuardChild"},
        )
        response.raise_for_status()
        session = response.json()
        self.csrf = session["csrf_token"]
        self.child_id = session["principal"]["child_ids"][0]
