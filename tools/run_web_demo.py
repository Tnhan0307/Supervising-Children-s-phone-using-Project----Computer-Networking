"""Run the live web application with a disposable local demo database."""

from datetime import timedelta
import os
from pathlib import Path
from secrets import token_bytes, token_urlsafe
import socket
from tempfile import TemporaryDirectory
from uuid import uuid4

from sqlalchemy import select
import uvicorn

from dashboard.demo_store import default_policy
from server.app import create_app
from server.auth import AuthConfig
from server.database import (
    ChildRow,
    DeviceRow,
    PolicyRevisionRow,
    StorageCipher,
    create_database,
    next_policy_version,
    store_event,
    utc_now,
)
from server.migrations import run_migrations
from server.seed.__main__ import seed_demo
from shared.models import ActivityEvent, EventItem, EventType, PolicyInput


def seed_activity(session_factory):
    now = utc_now()
    with session_factory.begin() as session:
        for child in session.scalars(select(ChildRow)).all():
            device = session.scalars(
                select(DeviceRow).where(DeviceRow.child_id == child.child_id)
                .order_by(DeviceRow.device_id)
            ).first()
            template = default_policy()
            for rule in template["domain_rules"] + template["app_rules"]:
                rule["set_by"] = str(child.parent_id)
            policy = PolicyInput.model_validate(template)
            revision = PolicyRevisionRow(
                child_id=child.child_id,
                version=next_policy_version(session, child.child_id),
                timezone=policy.schedule.timezone,
                template=policy.model_dump(mode="json"),
                created_by=child.parent_id,
                effective_at=now - timedelta(days=7),
                expires_at=now + timedelta(days=1),
            )
            session.add(revision)
            session.flush()
            batch_id = uuid4()
            for days_ago in range(7):
                event = ActivityEvent(
                    ts=now - timedelta(days=days_ago),
                    device_id=device.device_id,
                    child_id=child.child_id,
                    type=EventType.APP_STOP,
                    subject="notepad.exe",
                    duration_sec=1200 + (days_ago % 3) * 600,
                    policy_id=revision.policy_id,
                )
                item = EventItem(event_id=uuid4(), event=event)
                store_event(session, device.device_id, batch_id, child.purge_generation, item)


def main():
    host = "127.0.0.1"
    with TemporaryDirectory(prefix="openguard-web-demo-") as directory, socket.socket() as listener:
        database_url = f"sqlite:///{(Path(directory) / 'demo.db').as_posix()}"
        cipher = StorageCipher({"demo": token_bytes(32)}, "demo")
        password = token_urlsafe(12)
        os.environ["OGK_SEED_PASSWORD_A"] = password
        os.environ["OGK_SEED_PASSWORD_B"] = token_urlsafe(12)
        engine, sessions = create_database(database_url, cipher=cipher)
        try:
            run_migrations(engine)
            seed_demo(sessions)
            seed_activity(sessions)
        finally:
            engine.dispose()

        listener.bind((host, 0))
        port = listener.getsockname()[1]
        origin = f"http://{host}:{port}"
        app = create_app(
            database_url,
            cipher=cipher,
            auth_config=AuthConfig(
                digest_key=token_bytes(32),
                cookie_secure=False,
                allowed_origins={origin, f"http://localhost:{port}"},
            ),
        )
        print(
            f"\nOpenGuard Kids - {origin}/login\n"
            f"Tab Phụ huynh\nTên đăng nhập: demo_parent_a\nMật khẩu: {password}\n"
            "Dữ liệu demo được tạo mới mỗi lần mở. Nhấn Ctrl+C để dừng.\n",
            flush=True,
        )
        server = uvicorn.Server(uvicorn.Config(app, host=host, port=port, proxy_headers=False))
        server.run(sockets=[listener])
        return 0 if server.started else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("\nDa dung demo.")
