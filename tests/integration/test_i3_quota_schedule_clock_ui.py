import asyncio
from datetime import datetime, timedelta, timezone
from uuid import UUID

import pytest

from agent.crypto import PolicyKeyRing, PolicyVerifier
from agent.runtime import AgentRuntime
from tests.fakes import FakeClock
from tests.fixtures.examples import ID
from tests.harness.mock_server_and_tray import (
    HarnessProcessInspector,
    HarnessSessionMonitor,
    HarnessWorkstationLocker,
    LocalMockControlServer,
    build_harness_stack,
    generate_self_signed_cert,
    make_signed_policy,
    wait_until,
)


@pytest.fixture(scope="module")
def tls_cert(tmp_path_factory):
    return generate_self_signed_cert(tmp_path_factory.mktemp("i3_certs"))


def _start_server(tls_cert, policy=None, server_time: datetime | None = None):
    cert_path, key_path, pin = tls_cert
    dev_id = UUID(ID)
    child_id = UUID("11111111-1111-1111-1111-111111111111")
    now = server_time or datetime(2026, 12, 7, 2, 0, 0, tzinfo=timezone.utc)
    signed = policy or make_signed_policy(
        dev_id, child_id, version=1, effective_at=now - timedelta(hours=1), expires_at=now + timedelta(days=7),
    )
    return LocalMockControlServer(
        cert_path, key_path, pin, device_id=dev_id, child_id=child_id,
        server_time=now, current_policy=signed,
    )


def test_i3_idle_locked_and_3min_quota(tmp_path, tls_cert):
    dev_id = UUID(ID)
    child_id = UUID("11111111-1111-1111-1111-111111111111")
    now = datetime(2026, 12, 7, 2, 0, 0, tzinfo=timezone.utc)
    policy = make_signed_policy(
        dev_id, child_id, weekday_sec=180, weekend_sec=180,
        effective_at=now - timedelta(hours=1), expires_at=now + timedelta(days=7),
    )
    with _start_server(tls_cert, policy=policy, server_time=now) as server:
        env = build_harness_stack(tmp_path, server)
        runtime, clock, mon, locker, tray = (
            env["runtime"], env["clock"], env["session_monitor"], env["locker"], env["tray"],
        )
        assert tray.send_ui_presence(True).error is None
        asyncio.run(env["orchestrator"].run_heartbeat_once())

        mon.idle_seconds = 350.0
        for _ in range(6):
            clock.advance(10)
            tray.send_ui_presence(True)
            runtime.tick()
        mon.idle_seconds = 0.0
        mon.locked = True
        for _ in range(6):
            clock.advance(10)
            tray.send_ui_presence(True)
            runtime.tick()
        assert runtime.quota_tracker.used_today_sec == 0

        mon.locked = False
        for _ in range(36):
            clock.advance(5)
            tray.send_ui_presence(True)
            res = runtime.tick()
        assert runtime.quota_tracker.used_today_sec == 180
        assert res["quota"]["in_grace"] is True
        assert locker.lock_count == 0

        for _ in range(12):
            clock.advance(5)
            tray.send_ui_presence(True)
            runtime.tick()
        assert locker.lock_count >= 1
        assert runtime.agent_state == "locked"
        status = tray.get_status().result
        assert status.remaining_sec == 0
        assert status.reason is not None

def test_i3_schedule_enforcement_under_5s(tmp_path, tls_cert):
    dev_id = UUID(ID)
    child_id = UUID("11111111-1111-1111-1111-111111111111")
    # 08:29:57 UTC+7 = 01:29:57 UTC (Thứ Hai, slot 17 = 08:30-09:00 bị cấm).
    now = datetime(2026, 12, 7, 1, 29, 57, tzinfo=timezone.utc)
    allowed = [[True] * 48 for _ in range(7)]
    allowed[0][17] = False
    policy = make_signed_policy(
        dev_id, child_id, timezone_name="Asia/Ho_Chi_Minh", allowed_schedule=allowed,
        effective_at=now - timedelta(hours=1), expires_at=now + timedelta(days=7),
    )
    with _start_server(tls_cert, policy=policy, server_time=now) as server:
        env = build_harness_stack(tmp_path, server)
        runtime, clock, locker, tray = env["runtime"], env["clock"], env["locker"], env["tray"]
        assert tray.send_ui_presence(True).error is None
        asyncio.run(env["orchestrator"].run_heartbeat_once())

        runtime.tick()
        assert locker.lock_count == 0
        assert runtime.agent_state == "ready"

        clock.advance(4)
        tray.send_ui_presence(True)
        runtime.tick()
        assert locker.lock_count == 1
        assert runtime.agent_state == "locked"


def test_i3_warnings_10_5_1_and_grace_60s(tmp_path, tls_cert):
    dev_id = UUID(ID)
    child_id = UUID("11111111-1111-1111-1111-111111111111")
    now = datetime(2026, 12, 7, 2, 0, 0, tzinfo=timezone.utc)
    policy = make_signed_policy(
        dev_id, child_id, weekday_sec=900, weekend_sec=900,
        effective_at=now - timedelta(hours=1), expires_at=now + timedelta(days=7),
    )
    with _start_server(tls_cert, policy=policy, server_time=now) as server:
        env = build_harness_stack(tmp_path, server)
        runtime, clock, locker, tray = env["runtime"], env["clock"], env["locker"], env["tray"]
        assert tray.send_ui_presence(True).error is None
        asyncio.run(env["orchestrator"].run_heartbeat_once())
        runtime.tick()

        for _ in range(180):
            clock.advance(5)
            tray.send_ui_presence(True)
            runtime.tick()
        assert locker.lock_count == 0
        grace_status = tray.get_status().result
        assert grace_status.reason is not None and "ân hạn" in grace_status.reason

        for _ in range(12):
            clock.advance(5)
            tray.send_ui_presence(True)
            runtime.tick()
        assert locker.lock_count >= 1

        asyncio.run(env["orchestrator"].flush_outbox_once())
        ev_types = [ev.type.value for ev in server.accepted_events]
        assert ev_types.count("quota_warning") == 3
        assert ev_types.count("locked") == 1
        warn_ts = [ev.ts for ev in server.accepted_events if ev.type.value == "quota_warning"]
        assert warn_ts == [now + timedelta(seconds=300), now + timedelta(seconds=600), now + timedelta(seconds=840)]

def test_i3_clock_rollback_3h_and_reboot_restore(tmp_path, tls_cert):
    dev_id = UUID(ID)
    child_id = UUID("11111111-1111-1111-1111-111111111111")
    now = datetime(2026, 12, 7, 3, 0, 0, tzinfo=timezone.utc)
    with _start_server(tls_cert, server_time=now) as server:
        env = build_harness_stack(tmp_path, server)
        runtime, clock, tray = env["runtime"], env["clock"], env["tray"]
        assert tray.send_ui_presence(True).error is None
        asyncio.run(env["orchestrator"].run_heartbeat_once())
        runtime.tick()

        for _ in range(24):
            clock.advance(5)
            tray.send_ui_presence(True)
            runtime.tick()
        assert runtime.quota_tracker.used_today_sec == 120

        rolled_back_wall = now - timedelta(hours=3)
        runtime.time_tracker._wall_clock_fn = lambda: rolled_back_wall
        runtime.tick()
        assert runtime._last_clock_drift_sec is not None
        assert abs(runtime._last_clock_drift_sec) >= 10000
        assert runtime.quota_tracker.used_today_sec == 120

        before_reboot = runtime.time_tracker.estimated_utc()
        reboot_clock = FakeClock()
        reboot_clock.advance(5.0)
        keyring = PolicyKeyRing()
        keyring.set_key(env["config"].policy_key_version, server.hmac_key_hex)
        restored = AgentRuntime(
            reboot_clock, env["transport"], store=env["store"], verifier=PolicyVerifier(keyring),
            process_inspector=HarnessProcessInspector(), session_monitor=HarnessSessionMonitor(),
            workstation_locker=HarnessWorkstationLocker(), device_id=dev_id, child_id=child_id,
            wall_clock_fn=lambda: rolled_back_wall,
        )
        assert restored.quota_tracker.used_today_sec == 120
        assert restored.time_tracker.estimated_utc() >= before_reboot


def test_i3_tray_crash_stops_agent_and_rolls_back(tmp_path, tls_cert):
    with _start_server(tls_cert) as server:
        env = build_harness_stack(tmp_path, server)
        runner, orch, tray, clock, events = (
            env["runner"], env["orchestrator"], env["tray"], env["clock"], env["events"],
        )

        async def _scenario() -> str:
            task = asyncio.create_task(runner.run_async())
            await wait_until(lambda: orch._loop is not None)
            await asyncio.to_thread(tray.send_ui_presence, True)
            await orch.run_heartbeat_once()
            await wait_until(lambda: env["dns_proxy"].running)
            assert env["dns_adapter"].applied_host == "127.0.0.1"
            # Tray crash: ngừng gửi ui_presence, quá timeout 6s.
            clock.advance(7)
            return await asyncio.wait_for(task, timeout=2.0)

        assert asyncio.run(_scenario()) == "ui_lost"
        assert env["runtime"].agent_state == "stopping"
        assert "dns_adapter.rollback" in events and "dns_proxy.stop" in events
        assert events.index("dns_adapter.rollback") < events.index("dns_proxy.stop")
