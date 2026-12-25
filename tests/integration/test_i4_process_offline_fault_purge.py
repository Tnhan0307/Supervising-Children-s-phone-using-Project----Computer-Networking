import asyncio
from datetime import datetime, timedelta, timezone
import hashlib
import time
from uuid import UUID, uuid4

import pytest

from agent.config import ProcessSnapshot
from agent.crypto import PolicyKeyRing, PolicyVerifier
from agent.offline import StaleGenerationError
from agent.orchestrator import AgentOrchestrator
from agent.runtime import AgentRuntime
from agent.transport import TransportError
from shared.models import (
    ActivityEvent,
    BatchReceipt,
    Command,
    CommandKind,
    EventItem,
    EventReceipt,
    EventType,
)
from tests.fakes import FakeClock
from tests.fixtures.examples import ID
from tests.harness.mock_server_and_tray import (
    FakeDnsAdapter,
    FakeDnsProxyController,
    HarnessProcessInspector,
    HarnessSessionMonitor,
    HarnessWorkstationLocker,
    LocalMockControlServer,
    build_harness_stack,
    generate_self_signed_cert,
    make_signed_policy,
)


@pytest.fixture(scope="module")
def tls_cert(tmp_path_factory):
    return generate_self_signed_cert(tmp_path_factory.mktemp("i4_certs"))


def _start_server(tls_cert, policy=None, server_time: datetime | None = None):
    cert_path, key_path, pin = tls_cert
    dev_id = UUID(ID)
    child_id = UUID("11111111-1111-1111-1111-111111111111")
    now = server_time or datetime(2026, 12, 7, 4, 0, 0, tzinfo=timezone.utc)
    signed = policy or make_signed_policy(
        dev_id, child_id, version=1, effective_at=now - timedelta(hours=1), expires_at=now + timedelta(days=7),
    )
    return LocalMockControlServer(
        cert_path, key_path, pin, device_id=dev_id, child_id=child_id,
        server_time=now, current_policy=signed,
    )


def test_i4_renamed_executable_hash_match_and_reason(tmp_path, tls_cert):
    fake_exe = tmp_path / "hocbai.exe"
    content = b"renamed-game-binary-payload"
    fake_exe.write_bytes(content)
    exe_sha = hashlib.sha256(content).hexdigest()
    dev_id = UUID(ID)
    child_id = UUID("11111111-1111-1111-1111-111111111111")
    parent_id = UUID("22222222-2222-2222-2222-222222222222")
    now = datetime(2026, 12, 7, 4, 0, 0, tzinfo=timezone.utc)
    app_rules = [{
        "process_name": "notepad.exe",
        "executable_sha256": exe_sha,
        "action": "block",
        "reason": "Chặn game trong giờ học",
        "set_by": str(parent_id),
    }]
    policy = make_signed_policy(
        dev_id, child_id, app_rules=app_rules,
        effective_at=now - timedelta(hours=1), expires_at=now + timedelta(days=7),
    )
    snap = ProcessSnapshot(pid=4321, process_name="hocbai.exe", executable_path=fake_exe)
    proc_insp = HarnessProcessInspector(foreground=snap, running=[snap])
    with _start_server(tls_cert, policy=policy, server_time=now) as server:
        env = build_harness_stack(tmp_path, server, process_inspector=proc_insp)
        tray = env["tray"]
        assert tray.send_ui_presence(True).error is None
        asyncio.run(env["orchestrator"].run_heartbeat_once())

        env["runtime"].tick()
        assert proc_insp.terminated_pids == [4321]
        status = tray.get_status().result
        assert status.reason == "Chặn game trong giờ học"
        assert status.set_by == parent_id

        asyncio.run(env["orchestrator"].flush_outbox_once())
        blocked = [ev for ev in server.accepted_events if ev.type == EventType.BLOCKED_APP]
        assert len(blocked) == 1
        assert blocked[0].subject == "hocbai.exe"
        assert blocked[0].duration_sec == 0


def test_i4_offline_cache_outbox_and_partial_receipts(tmp_path, tls_cert):
    with _start_server(tls_cert) as server:
        env = build_harness_stack(tmp_path, server)
        store = env["store"]
        assert env["tray"].send_ui_presence(True).error is None
        asyncio.run(env["orchestrator"].run_heartbeat_once())

        server.server_down = True
        assert store.load_active_policy() is not None
        pol = env["runtime"].policy
        ev_ids = [uuid4() for _ in range(4)]
        items = [
            EventItem(
                event_id=eid,
                event=ActivityEvent(
                    ts=server.server_time, device_id=pol.device_id, child_id=pol.child_id,
                    type=EventType.APP_STOP, subject="study.exe", duration_sec=30, policy_id=pol.policy_id,
                ),
            )
            for eid in ev_ids
        ]
        store.enqueue_events(items)
        with pytest.raises(TransportError):
            asyncio.run(env["orchestrator"].flush_outbox_once())
        assert store.count_outbox() == 4

        attempt_count = 0
        def _partial_hook(batch):
            nonlocal attempt_count
            attempt_count += 1
            if attempt_count == 1:
                statuses = ["accepted", "duplicate", "rejected", "retry"]
                return BatchReceipt(
                    batch_id=batch.batch_id,
                    items=[
                        EventReceipt(
                            event_id=item.event_id,
                            status=statuses[idx],
                            error_code="INVALID" if statuses[idx] == "rejected" else None,
                        )
                        for idx, item in enumerate(batch.items)
                    ],
                )
            return BatchReceipt(
                batch_id=batch.batch_id,
                items=[EventReceipt(event_id=item.event_id, status="accepted") for item in batch.items],
            )

        server.event_receipt_hook = _partial_hook
        server.server_down = False
        asyncio.run(env["orchestrator"].flush_outbox_once())

        remaining = store.dequeue_pending_batch(limit=20)
        assert remaining is not None
        assert [i.event_id for i in remaining.items] == [ev_ids[3]]

        assert [eid for eid, _ in store.list_rejected_errors()] == [ev_ids[2]]

        asyncio.run(env["orchestrator"].flush_outbox_once())
        assert store.dequeue_pending_batch(limit=20) is None
        assert server.event_batches[0].batch_id != server.event_batches[1].batch_id
        assert server.event_batches[1].items[0].event_id == ev_ids[3]

def test_i4_server_down_bounded_reconnect_and_recovery(tmp_path, tls_cert):
    with _start_server(tls_cert) as server:
        env = build_harness_stack(tmp_path, server, backoff_sec=(0.01, 0.02))
        orch = env["orchestrator"]
        assert env["tray"].send_ui_presence(True).error is None
        asyncio.run(orch.run_heartbeat_once())

        pol = env["runtime"].policy
        env["store"].enqueue_events([EventItem(
            event_id=uuid4(),
            event=ActivityEvent(
                ts=server.server_time, device_id=pol.device_id, child_id=pol.child_id,
                type=EventType.APP_STOP, subject="study.exe", duration_sec=15, policy_id=pol.policy_id,
            ),
        )])

        server.server_down = True
        before_hbs = [r for r in server.requests_log if r["path"].endswith("/heartbeat")]
        with pytest.raises(TransportError):
            asyncio.run(orch.run_heartbeat_once())
        after_hbs = [r for r in server.requests_log if r["path"].endswith("/heartbeat")]
        failed_hbs = after_hbs[len(before_hbs):]
        assert len(failed_hbs) == 3
        assert len({r["headers"]["idempotency-key"] for r in failed_hbs}) == 1

        server.current_policy = make_signed_policy(
            pol.device_id, pol.child_id, version=2,
            effective_at=server.server_time - timedelta(hours=1),
            expires_at=server.server_time + timedelta(days=7),
        )
        server.server_down = False
        asyncio.run(orch.run_heartbeat_once())
        asyncio.run(orch.flush_outbox_once())
        assert env["runtime"].policy.version == 2
        assert "dns_proxy.update:2" in env["events"]
        assert len(server.accepted_events) == 1

def test_i4_agent_killed_command_ledger_reconcile(tmp_path, tls_cert):
    with _start_server(tls_cert) as server:
        env = build_harness_stack(tmp_path, server)
        assert env["tray"].send_ui_presence(True).error is None
        asyncio.run(env["orchestrator"].run_heartbeat_once())

        cmd = Command(
            kind=CommandKind.ADD_TIME,
            additional_sec=900,
            command_id=uuid4(),
            device_id=server.device_id,
            issued_at=server.server_time,
            expires_at=server.server_time + timedelta(minutes=10),
            purge_generation=0,
        )
        env["store"].record_command_intent(cmd, desired_state="add_900", local_day=env["runtime"].quota_tracker.local_day)

        keyring = PolicyKeyRing()
        keyring.set_key(env["config"].policy_key_version, server.hmac_key_hex)
        recovered_rt = AgentRuntime(
            FakeClock(), env["transport"], store=env["store"], verifier=PolicyVerifier(keyring),
            process_inspector=HarnessProcessInspector(), session_monitor=HarnessSessionMonitor(),
            workstation_locker=HarnessWorkstationLocker(), device_id=server.device_id, child_id=server.child_id,
            wall_clock_fn=lambda: server.server_time,
        )
        recovered_rt.time_tracker.sync_server_time(server.server_time)
        recovered_orch = AgentOrchestrator(
            recovered_rt, env["transport"], dns_proxy=FakeDnsProxyController(), dns_adapter=FakeDnsAdapter(),
        )

        async def _recover_and_replay() -> None:
            await recovered_orch.start()
            deadline = time.monotonic() + 2.0
            while not server.command_acks and time.monotonic() < deadline:
                await asyncio.sleep(0.01)
            await recovered_orch.stop()

        asyncio.run(_recover_and_replay())
        assert [a.status for a in server.command_acks] == ["applied"]
        assert env["store"].sum_allowance_sec(server.device_id) == 900

        server.pending_commands.append(cmd)
        asyncio.run(recovered_orch.run_heartbeat_once())
        assert [a.status for a in server.command_acks] == ["applied", "already_applied"]
        assert server.command_acks[0].applied_at is not None
        assert server.command_acks[1].applied_at == server.command_acks[0].applied_at
        assert env["store"].sum_allowance_sec(server.device_id) == 900


def test_i4_offline_deletion_ack_and_stale_generation_409(tmp_path, tls_cert):
    with _start_server(tls_cert) as server:
        env = build_harness_stack(tmp_path, server)
        store, orch = env["store"], env["orchestrator"]
        assert env["tray"].send_ui_presence(True).error is None
        asyncio.run(orch.run_heartbeat_once())

        old_pol = env["runtime"].policy
        old_ev_id = uuid4()
        store.enqueue_events([EventItem(
            event_id=old_ev_id,
            event=ActivityEvent(
                ts=server.server_time, device_id=old_pol.device_id, child_id=old_pol.child_id,
                type=EventType.APP_STOP, subject="oldapp.exe", duration_sec=60, policy_id=old_pol.policy_id,
            ),
        )])

        deletion_id = uuid4()
        server.trigger_deletion(deletion_id=deletion_id, new_policy_version=2)
        asyncio.run(orch.flush_outbox_once())
        assert store.get_purge_generation() == 1
        assert len(server.deletion_acks) == 1
        assert server.deletion_acks[0].deletion_id == deletion_id
        assert server.deletion_acks[0].purge_generation == 1
        assert old_ev_id not in server.accepted_event_ids
        assert env["runtime"].policy.version == 2
        assert env["dns_adapter"].rollback_count >= 1
        with pytest.raises(StaleGenerationError):
            store.enqueue_events([EventItem(
                event_id=uuid4(),
                event=ActivityEvent(
                    ts=server.server_time, device_id=old_pol.device_id, child_id=old_pol.child_id,
                    type=EventType.APP_STOP, subject="stale.exe", duration_sec=10, policy_id=old_pol.policy_id,
                ),
            )], purge_generation=0)

        new_pol = env["runtime"].policy
        new_ev_id = uuid4()
        store.enqueue_events([EventItem(
            event_id=new_ev_id,
            event=ActivityEvent(
                ts=server.server_time, device_id=new_pol.device_id, child_id=new_pol.child_id,
                type=EventType.APP_STOP, subject="newapp.exe", duration_sec=45, policy_id=new_pol.policy_id,
            ),
        )])
        asyncio.run(orch.flush_outbox_once())
        assert new_ev_id in server.accepted_event_ids
        assert old_ev_id not in server.accepted_event_ids
