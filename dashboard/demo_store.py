"""Dữ liệu mô phỏng riêng cho preview. Không import module này trong server thật."""

from copy import deepcopy
from datetime import UTC, date, datetime, time, timedelta
import json
from pathlib import Path
from threading import RLock
from uuid import UUID, uuid4
from zoneinfo import ZoneInfo

from fastapi import HTTPException
from shared.models import EventItem, Principal, ReportSource

PARENT_ID = UUID(int=1)
CHILD_IDS = [UUID(int=11), UUID(int=12)]
DEVICE_IDS = [UUID(int=21), UUID(int=22)]
TODAY = date(2026, 12, 10)


def default_policy():
    return {
        "schema_version": "1.0",
        "quota": {"weekday_sec": 7200, "weekend_sec": 9000},
        "schedule": {
            "timezone": "Asia/Ho_Chi_Minh",
            "allowed": [[7 <= slot // 2 < 21 for slot in range(48)] for _ in range(7)],
        },
        "app_rules": [],
        "domain_rules": [
            {
                "domain": "games.example.test",
                "include_subdomains": True,
                "action": "block",
                "reason": "Dành thời gian hoàn thành bài học",
                "set_by": str(PARENT_ID),
            },
        ],
        "category_rules": [
            {
                "category": category,
                "action": "allow"
                if category in {"education", "entertainment"}
                else "block",
            }
            for category in [
                "education",
                "entertainment",
                "social",
                "games",
                "age_inappropriate",
                "unclassified",
            ]
        ],
        "safesearch": True,
    }


def seed_data():
    children, devices, policies, events, requests = [], [], {}, [], []
    tz = ZoneInfo("Asia/Ho_Chi_Minh")
    for index, child_id in enumerate(CHILD_IDS):
        device_id = DEVICE_IDS[index]
        children.append(
            {
                "schema_version": "1.0",
                "child_id": str(child_id),
                "parent_id": str(PARENT_ID),
                "display_name": ["An", "Bình"][index],
            }
        )
        devices.append(
            {
                "schema_version": "1.0",
                "device_id": str(device_id),
                "child_id": str(child_id),
                "display_name": ["Laptop học tập", "Máy tính ở nhà"][index],
                "revoked": False,
                "policy_version": 3,
                "purge_generation": 0,
            }
        )
        policies[str(child_id)] = {
            "schema_version": "1.0",
            "child_id": str(child_id),
            "version": 3,
            "policy": default_policy(),
        }
        for offset in range(31):
            day = TODAY - timedelta(days=offset)
            cursor = datetime.combine(day, time(15, 0), tz).astimezone(UTC)
            minutes = (
                [35, 18, 12, 9]
                if offset == 0
                else [
                    24 + (offset * 7 + index * 3) % 32,
                    15 + offset % 18,
                    12 + offset % 10,
                    8 + offset % 13,
                ]
            )
            for app, duration in zip(
                ["chrome.exe", "code.exe", "powerpnt.exe", "notepad.exe"], minutes
            ):
                cursor += timedelta(minutes=duration)
                event = {
                    "ts": cursor.isoformat(),
                    "device_id": str(device_id),
                    "child_id": str(child_id),
                    "type": "app_stop",
                    "subject": app,
                    "duration_sec": duration * 60,
                    "policy_id": str(UUID(int=31 + index)),
                }
                events.append({"event_id": str(uuid4()), "event": event})
                cursor += timedelta(minutes=4)
            for domain, count in [
                ("wikipedia.org", 5 + offset % 7),
                ("khanacademy.org", 4 + offset % 5),
                ("example.com", 2 + offset % 5),
                ("hcmus.edu.vn", 2),
            ]:
                for _ in range(count):
                    events.append(
                        {
                            "event_id": str(uuid4()),
                            "event": dict(
                                event,
                                type="domain_query",
                                subject=domain,
                                duration_sec=0,
                            ),
                        }
                    )
            for _ in range(1 + offset % 3):
                events.append(
                    {
                        "event_id": str(uuid4()),
                        "event": dict(
                            event,
                            type="blocked_domain",
                            subject="example.test",
                            duration_sec=0,
                        ),
                    }
                )
        requests.extend(
            [
                {
                    "schema_version": "1.0",
                    "request_id": str(UUID(int=41 + index * 3)),
                    "child_id": str(child_id),
                    "device_id": str(device_id),
                    "kind": "more_time",
                    "reason": "Con cần hoàn thành bài tập Toán.",
                    "requested_sec": 900,
                    "domain": None,
                    "status": "pending",
                    "response_reason": None,
                },
                {
                    "schema_version": "1.0",
                    "request_id": str(UUID(int=42 + index * 3)),
                    "child_id": str(child_id),
                    "device_id": str(device_id),
                    "kind": "wrong_block",
                    "reason": "Con muốn vào thư viện để tìm tài liệu học.",
                    "requested_sec": None,
                    "domain": "library.example.test",
                    "status": "pending",
                    "response_reason": None,
                },
            ]
        )
    return {
        "children": children,
        "devices": devices,
        "policies": policies,
        "events": events,
        "requests": requests,
        "audit": [],
        "commands": [],
        "deletions": [],
        "idempotency": {},
        "bonuses": {},
    }


class DemoStore:
    def __init__(self, path: Path):
        self.path = path
        self.lock = RLock()
        self.data = (
            json.loads(path.read_text(encoding="utf-8"))
            if path.exists()
            else seed_data()
        )

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(
            json.dumps(self.data, ensure_ascii=False), encoding="utf-8"
        )
        temporary.replace(self.path)

    def authorize(self, principal: Principal, child_id: UUID):
        child = next(
            (row for row in self.data["children"] if row["child_id"] == str(child_id)),
            None,
        )
        if child is None or principal.role == "admin":
            raise HTTPException(404)
        if principal.role == "parent" and child["parent_id"] != str(
            principal.parent_id
        ):
            raise HTTPException(404)
        if principal.role == "child-view" and child_id not in principal.child_ids:
            raise HTTPException(404)
        return child

    def read_activity(self, principal, child_id, start_day, end_day):
        with self.lock:
            self.authorize(principal, child_id)
            return ReportSource(
                child_id=child_id,
                timezone="Asia/Ho_Chi_Minh",
                events=[
                    EventItem.model_validate(row)
                    for row in self.data["events"]
                    if row["event"]["child_id"] == str(child_id)
                ],
            )

    def mutate_once(self, operation, key, payload, callback):
        """Chỉ preview một process. Backend thật N1 cần transaction/unique DB."""
        with self.lock:
            compound = f"{operation}:{key}"
            digest = json.dumps(payload, sort_keys=True, ensure_ascii=False)
            previous = self.data["idempotency"].get(compound)
            if previous:
                if previous["body"] != digest:
                    raise HTTPException(409)
                return deepcopy(previous["response"])
            response = callback()
            self.data["idempotency"][compound] = {"body": digest, "response": response}
            self.save()
            return deepcopy(response)

    def add_audit(self, child_id, before, after):
        self.data["audit"].insert(
            0,
            {
                "audit_id": str(uuid4()),
                "actor_id": str(PARENT_ID),
                "child_id": str(child_id),
                "ts": datetime.now(UTC).replace(microsecond=0).isoformat(),
                "source_ip": "127.0.0.1",
                "policy_before": before,
                "policy_after": deepcopy(after),
            },
        )
