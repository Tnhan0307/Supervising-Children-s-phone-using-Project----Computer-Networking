import asyncio
import inspect
import math
import threading
from uuid import NAMESPACE_URL, UUID, uuid5

from agent.app_monitor import ForegroundUsageTracker
from agent.config import DnsAdapterManager
from agent.crypto import PolicyVerificationError
from agent.ipc import NamedPipeServer
from agent.offline import StaleGenerationError
from agent.runtime import AgentRuntime, QuotaTracker
from agent.transport import DeviceRevokedError, TransportError
from shared.models import (
    ChildRequestInput, Command, CommandAck, CommandKind, Done, Policy, ReportRange,
)

TICK_INTERVAL_SEC = 1.0
HEARTBEAT_INTERVAL_SEC = 60.0
OUTBOX_INTERVAL_SEC = 5.0

class DnsProxyController:
    def start(self) -> None:
        raise NotImplementedError

    def stop(self) -> None:
        raise NotImplementedError

    def update_policy(self, policy: Policy) -> None:
        raise NotImplementedError

class AgentOrchestrator:
    """Điều phối heartbeat, WSS, outbox uploader, purge barrier, DNS proxy và IPC proxy."""
    def __init__(self, runtime: AgentRuntime, transport, ws_client=None,
                 dns_proxy: DnsProxyController | None = None, dns_adapter: DnsAdapterManager | None = None,
                 ipc_server: NamedPipeServer | None = None, dns_bind_host: str = "127.0.0.1",
                 tick_interval_sec: float = TICK_INTERVAL_SEC,
                 heartbeat_interval_sec: float = HEARTBEAT_INTERVAL_SEC,
                 outbox_interval_sec: float = OUTBOX_INTERVAL_SEC) -> None:
        for name, val in (
            ("tick_interval_sec", tick_interval_sec),
            ("heartbeat_interval_sec", heartbeat_interval_sec),
            ("outbox_interval_sec", outbox_interval_sec),
        ):
            if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(val) or val <= 0:
                raise ValueError(f"{name} phải lớn hơn 0")

        self.runtime = runtime
        self.transport = transport
        self.ws_client = ws_client
        self.dns_proxy = dns_proxy
        self.dns_adapter = dns_adapter
        self.ipc_server = ipc_server
        self.dns_bind_host = dns_bind_host
        self.tick_interval_sec = float(tick_interval_sec)
        self.heartbeat_interval_sec = float(heartbeat_interval_sec)
        self.outbox_interval_sec = float(outbox_interval_sec)

        self._sync_lock: asyncio.Lock | None = None
        self._sync_lock_loop: asyncio.AbstractEventLoop | None = None
        self._ack_lock: asyncio.Lock | None = None
        self._ack_lock_loop: asyncio.AbstractEventLoop | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._tasks: list[asyncio.Task] = []
        self._stopped = False
        self._revoked = False
        self._dns_active = False
        self._dns_op_lock = threading.RLock()
        self._dns_epoch = 0
        self._dns_task: asyncio.Task | None = None
        self._last_dns_error: Exception | None = None

        self._prev_on_policy = runtime._on_policy_updated
        self._prev_on_stop = runtime._on_stop_enforcement
        runtime._on_policy_updated = self._on_runtime_policy_updated
        runtime._on_stop_enforcement = self._on_runtime_stop_enforcement

        if dns_proxy is not None and callable(getattr(dns_proxy, "set_event_callback", None)):
            dns_proxy.set_event_callback(self._on_dns_event)

        if ipc_server is not None:
            self.bind_ipc_server(ipc_server)

    def _get_sync_lock(self) -> asyncio.Lock:
        running = asyncio.get_running_loop()
        if self._sync_lock is None or self._sync_lock_loop is not running:
            self._sync_lock = asyncio.Lock()
            self._sync_lock_loop = running
        return self._sync_lock

    def _get_ack_lock(self) -> asyncio.Lock:
        running = asyncio.get_running_loop()
        if self._ack_lock is None or self._ack_lock_loop is not running:
            self._ack_lock = asyncio.Lock()
            self._ack_lock_loop = running
        return self._ack_lock

    def _resolve_device_id(self) -> UUID:
        did = self.runtime.device_id or getattr(self.transport, "device_id", None)
        if did is None and self.runtime.policy is not None:
            did = self.runtime.policy.device_id
        if did is None:
            raise ValueError("Chưa xác định được device_id")
        return did

    def _resolve_child_id(self) -> UUID:
        cid = self.runtime.child_id
        if cid is None and self.runtime.policy is not None:
            cid = self.runtime.policy.child_id
        if cid is None:
            raise ValueError("Chưa xác định được child_id")
        return cid

    def _activate_dns_sync(self, policy: Policy, expected_epoch: int | None = None) -> None:
        with self._dns_op_lock:
            if self._stopped or self._revoked or not self.runtime._enforcement_active:
                return
            if expected_epoch is not None and self._dns_epoch != expected_epoch:
                return
            if not self._dns_active:
                try:
                    if self.dns_proxy is not None:
                        self.dns_proxy.start()
                        self.dns_proxy.update_policy(policy)
                    if self.dns_adapter is not None:
                        self.dns_adapter.snapshot_dns_config()
                        self.dns_adapter.apply_local_dns(self.dns_bind_host)
                except Exception:
                    self._deactivate_dns_sync()
                    raise
                self._dns_active = True
            elif self.dns_proxy is not None:
                self.dns_proxy.update_policy(policy)
                flush = getattr(self.dns_adapter, 'flush_dns_cache', None)
                if flush is not None:
                    flush()

    def _deactivate_dns_sync(self) -> None:
        with self._dns_op_lock:
            self._dns_active = False
            try:
                if self.dns_adapter is not None:
                    self.dns_adapter.rollback_dns_config()
            finally:
                if self.dns_proxy is not None:
                    self.dns_proxy.stop()

    def _managed_running_loop(self) -> asyncio.AbstractEventLoop | None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return None
        if self._loop is not None and loop is self._loop:
            return loop
        return None

    def _same_loop_dns_task(self, loop: asyncio.AbstractEventLoop) -> asyncio.Task | None:
        task = self._dns_task
        if task is None or task.done() or task.get_loop() is not loop:
            return None
        return task

    async def _wait_dns_task(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            task = self._same_loop_dns_task(loop)
            if task is None or task is asyncio.current_task():
                return
            await asyncio.gather(asyncio.shield(task), return_exceptions=True)

    def _schedule_dns_activate(self, policy: Policy, loop: asyncio.AbstractEventLoop) -> asyncio.Task:
        epoch = self._dns_epoch
        prev = self._same_loop_dns_task(loop)

        async def _run() -> None:
            if prev is not None and prev is not asyncio.current_task():
                await asyncio.gather(asyncio.shield(prev), return_exceptions=True)
            try:
                await asyncio.to_thread(self._activate_dns_sync, policy, epoch)
            except Exception as exc:
                self._last_dns_error = exc
            else:
                self._last_dns_error = None

        task = loop.create_task(_run())
        self._dns_task = task
        return task

    def _schedule_dns_deactivate(self, loop: asyncio.AbstractEventLoop) -> asyncio.Task:
        prev = self._same_loop_dns_task(loop)

        async def _run() -> None:
            if prev is not None and prev is not asyncio.current_task():
                await asyncio.gather(asyncio.shield(prev), return_exceptions=True)
            try:
                await asyncio.to_thread(self._deactivate_dns_sync)
            except Exception as exc:
                self._last_dns_error = exc
            else:
                self._last_dns_error = None

        task = loop.create_task(_run())
        self._dns_task = task
        return task

    async def _deactivate_dns_async(self) -> None:
        self._dns_epoch += 1
        loop = asyncio.get_running_loop()
        task = self._schedule_dns_deactivate(loop)
        await asyncio.gather(asyncio.shield(task), return_exceptions=True)

    def _on_runtime_policy_updated(self, policy: Policy) -> None:
        if not self.runtime._enforcement_active:
            return
        loop = self._managed_running_loop()
        if loop is not None:
            self._schedule_dns_activate(policy, loop)
        else:
            self._activate_dns_sync(policy)

        if self._prev_on_policy is not None:
            self._prev_on_policy(policy)

    def _deactivate_dns(self) -> None:
        self._dns_epoch += 1
        loop = self._managed_running_loop()
        if loop is not None:
            self._schedule_dns_deactivate(loop)
        else:
            self._deactivate_dns_sync()

    def _on_runtime_stop_enforcement(self) -> None:
        self._deactivate_dns()
        if self.runtime.agent_state == "stopping":
            self._stopped = True
            if self.ws_client is not None:
                self.ws_client.stop()
        if self._prev_on_stop is not None:
            self._prev_on_stop()

    def _handle_revoked(self) -> None:
        self._revoked = True
        self._stopped = True
        if self.ws_client is not None:
            self.ws_client.stop()
        self.runtime._enforcement_active = False
        self.runtime.agent_state = "stopping"
        self._deactivate_dns()

    async def _handle_revoked_async(self) -> None:
        self._revoked = True
        self._stopped = True
        if self.ws_client is not None:
            self.ws_client.stop()
        self.runtime._enforcement_active = False
        self.runtime.agent_state = "stopping"
        await self._deactivate_dns_async()
        current = asyncio.current_task()
        for task in list(self._tasks):
            if task is not current and not task.done():
                task.cancel()

    def _reset_runtime_after_purge(self) -> None:
        self.runtime.policy = None
        self.runtime._manual_locked = False
        if self.runtime.agent_state == "locked":
            self.runtime.agent_state = "ready"
        self.runtime._last_reason = None
        self.runtime._last_set_by = None
        self.runtime.quota_tracker = QuotaTracker()
        self.runtime.group_budget_tracker.reset()
        self.runtime.usage_tracker = ForegroundUsageTracker()

    async def _send_command_ack(self, ack: CommandAck) -> bool:
        device_id = self._resolve_device_id()
        store = self.runtime.store
        async with self._get_ack_lock():
            if store is not None and ack.status != "already_applied":
                existing = store.get_command_record(device_id, ack.command_id)
                if existing is not None and existing["acked"]:
                    return True
            try:
                if "idempotency_key" in inspect.signature(self.transport.ack_command).parameters:
                    idem_key = str(uuid5(NAMESPACE_URL, f"ogk:cmd-ack:{device_id}:{ack.command_id}:{ack.status}"))
                    await self.transport.ack_command(device_id, ack.command_id, ack, idempotency_key=idem_key)
                else:
                    await self.transport.ack_command(device_id, ack.command_id, ack)
            except DeviceRevokedError:
                await self._handle_revoked_async()
                raise
            except TransportError:
                return False

            if store is not None:
                rec = store.get_command_record(device_id, ack.command_id)
                status_matches = rec is not None and (
                    (rec["status"] == ack.status and rec["status"] in {"applied", "rejected", "failed"})
                    or (rec["status"] == "applied" and ack.status == "already_applied")
                )
                if status_matches:
                    store.mark_command_result(
                        device_id, ack.command_id, rec["status"],
                        applied_at=rec["applied_at"], error_code=rec["error_code"], acked=True,
                    )
            return True

    async def _flush_unacked_commands(self) -> int:
        store = self.runtime.store
        if store is None:
            return 0
        device_id = self._resolve_device_id()
        sent = 0
        for rec in store.list_unacked_commands(device_id):
            status = rec["status"]
            if status == "applied":
                ack = CommandAck(command_id=rec["command_id"], status="applied", applied_at=rec["applied_at"])
            elif status in {"rejected", "failed"}:
                ack = CommandAck(command_id=rec["command_id"], status=status, error_code=rec["error_code"])
            else:
                continue
            if not await self._send_command_ack(ack):
                break
            sent += 1
        return sent

    async def _flush_pending_deletion_ack(self) -> bool:
        store = self.runtime.store
        if store is None:
            return False
        device_id = self._resolve_device_id()
        async with self._get_ack_lock():
            pending = store.get_pending_deletion_ack()
            if pending is None:
                return False
            try:
                if "idempotency_key" in inspect.signature(self.transport.ack_deletion).parameters:
                    await self.transport.ack_deletion(device_id, pending, idempotency_key=str(pending.deletion_id))
                else:
                    await self.transport.ack_deletion(device_id, pending)
            except DeviceRevokedError:
                await self._handle_revoked_async()
                raise
            except TransportError:
                return False
            store.clear_pending_deletion_ack(pending.purge_generation)
            return True

    async def _sync_policy_once(self) -> Policy:
        device_id = self._resolve_device_id()
        gen_before = self.runtime._current_purge_generation()
        try:
            signed = await self.transport.fetch_policy(device_id)
        except DeviceRevokedError:
            await self._handle_revoked_async()
            raise
        if self.runtime.verifier is not None:
            verified = self.runtime.apply_signed_policy(signed, purge_generation=gen_before)
            await self._wait_dns_task()
            return verified
        if self.runtime._current_purge_generation() != gen_before:
            raise StaleGenerationError("Policy thuộc generation cũ đã bị hủy bởi purge")
        self.runtime.apply_policy(signed.payload)
        await self._wait_dns_task()
        return signed.payload

    async def handle_purge_generation(self, new_generation: int, deletion_id: UUID | None = None,
                                      fetch_policy_after: bool = True) -> dict:
        """Dừng uploader, xóa sạch dữ liệu cũ theo generation, gửi DeletionAck và tải policy mới."""
        async with self._get_sync_lock():
            old_gen = self.runtime._current_purge_generation()
            store = self.runtime.store
            if store is not None:
                store.execute_purge_generation(new_generation, deletion_id=deletion_id)
            elif new_generation > old_gen:
                self.runtime._in_memory_purge_gen = max(self.runtime._in_memory_purge_gen, new_generation)
                self.runtime._in_memory_allowance.clear()
                self.runtime._in_memory_commands = {
                    k: v for k, v in self.runtime._in_memory_commands.items()
                    if v.get("purge_generation", 0) >= self.runtime._in_memory_purge_gen
                }
            if new_generation > old_gen:
                self._reset_runtime_after_purge()
                await self._deactivate_dns_async()
            acked = await self._flush_pending_deletion_ack()
            if new_generation > old_gen and fetch_policy_after:
                await self._sync_policy_once()
            return {"purge_generation": new_generation, "deletion_acked": acked}

    async def handle_incoming_command(self, command: Command, fetch_policy_after: bool = True) -> CommandAck:
        if command.kind == CommandKind.PURGE:
            async with self._get_sync_lock():
                old_gen = self.runtime._current_purge_generation()
                ack = self.runtime.apply_command_once(command)
                is_new_gen = ack.status == "applied" and command.purge_generation > old_gen
                if is_new_gen:
                    await self._deactivate_dns_async()
                await self._send_command_ack(ack)
                await self._flush_pending_deletion_ack()
                if is_new_gen and fetch_policy_after:
                    await self._sync_policy_once()
                return ack

        ack = self.runtime.apply_command_once(command)
        await self._send_command_ack(ack)
        return ack

    def _record_dns_event_safe(self, action: str, report_domain: str | None,
                               reason: str | None, policy: Policy | None) -> None:
        try:
            self.runtime.record_dns_event(action, report_domain, reason=reason, policy=policy)
        except Exception:
            pass

    def _on_dns_event(self, action: str, report_domain: str | None,
                      reason: str | None, policy: Policy | None) -> None:
        loop = self._loop
        if loop is not None and loop.is_running():
            try:
                loop.call_soon_threadsafe(
                    self._record_dns_event_safe, action, report_domain, reason, policy,
                )
            except RuntimeError:
                pass
            return
        self._record_dns_event_safe(action, report_domain, reason, policy)

    def _reconcile_dns_sync(self) -> None:
        with self._dns_op_lock:
            if not self._dns_active or self._stopped or self._revoked or self.dns_adapter is None:
                return
            reconcile = getattr(self.dns_adapter, "reconcile_dns_if_changed", None)
            if reconcile is not None:
                reconcile(self.dns_bind_host)

    async def run_heartbeat_once(self) -> dict:
        if self._dns_active and self.dns_adapter is not None:
            try:
                await asyncio.to_thread(self._reconcile_dns_sync)
            except Exception:
                pass

        device_id = self._resolve_device_id()
        hb_in = self.runtime.build_heartbeat_input()
        try:
            hb = await self.transport.send_heartbeat(device_id, hb_in)
        except DeviceRevokedError:
            await self._handle_revoked_async()
            raise

        self.runtime.time_tracker.sync_server_time(hb.server_time)
        local_gen = self.runtime._current_purge_generation()
        handled_cmd_ids: set[UUID] = set()
        if hb.purge_generation > local_gen:
            purge_cmd = next(
                (c for c in hb.commands if c.kind == CommandKind.PURGE and c.purge_generation == hb.purge_generation),
                None,
            )
            if purge_cmd is not None:
                await self.handle_incoming_command(purge_cmd, fetch_policy_after=False)
                handled_cmd_ids.add(purge_cmd.command_id)
            if self.runtime._current_purge_generation() < hb.purge_generation:
                await self.handle_purge_generation(
                    hb.purge_generation,
                    deletion_id=purge_cmd.command_id if purge_cmd is not None else None,
                    fetch_policy_after=False,
                )

        policy_updated = False
        policy_err: Exception | None = None
        current_ver = self.runtime.policy.version if self.runtime.policy is not None else 0
        if hb.policy_version > 0 and (self.runtime.policy is None or hb.policy_version != current_ver):
            try:
                await self._sync_policy_once()
                policy_updated = True
            except DeviceRevokedError:
                raise
            except StaleGenerationError:
                pass
            except (TransportError, PolicyVerificationError, ValueError) as exc:
                policy_err = exc

        for cmd in hb.commands:
            if cmd.command_id in handled_cmd_ids:
                continue
            await self.handle_incoming_command(cmd, fetch_policy_after=False)

        await self._flush_pending_deletion_ack()
        await self._flush_unacked_commands()
        if policy_err is not None:
            raise policy_err

        return {
            "policy_version": hb.policy_version,
            "purge_generation": hb.purge_generation,
            "policy_updated": policy_updated,
            "commands_count": len(hb.commands),
        }

    async def flush_outbox_once(self, limit: int = 200) -> dict:
        store = self.runtime.store
        if store is None:
            return {"sent": 0, "stale_generation": False}

        need_heartbeat_sync = False
        result: dict = {"sent": 0, "stale_generation": False}
        async with self._get_sync_lock():
            if store.get_pending_deletion_ack() is not None:
                if not await self._flush_pending_deletion_ack():
                    return result
            batch = store.dequeue_pending_batch(limit=limit)
            if batch is None:
                return result
            device_id = self._resolve_device_id()
            try:
                receipt = await self.transport.send_events(device_id, batch)
            except DeviceRevokedError:
                await self._handle_revoked_async()
                raise
            except TransportError as exc:
                if exc.status_code == 409 and exc.error_code in {"STALE_GENERATION", "CONFLICT_OR_STALE_GENERATION", None}:
                    need_heartbeat_sync = True
                else:
                    raise
            if not need_heartbeat_sync:
                counts = store.apply_batch_receipt(batch, receipt)
                result = {"sent": len(batch.items), "counts": counts, "stale_generation": False}

        if need_heartbeat_sync:
            await self.run_heartbeat_once()
            return {"sent": 0, "stale_generation": True}
        return result

    async def handle_ipc_proxy_call(self, method: str, child_request: ChildRequestInput | None = None,
                                    report_range: ReportRange | None = None, audit_cursor: str | None = None,
                                    audit_limit: int = 5, ui_visible: bool | None = None):
        if method == "status":
            return self.runtime.get_tray_status()
        if method == "ui_presence":
            self.runtime.record_ui_presence(bool(ui_visible))
            return Done(completed=True)
        try:
            if method in {"more_time", "wrong_block"}:
                if child_request is None:
                    raise ValueError("Thiếu child_request cho yêu cầu từ trẻ")
                return await self.transport.submit_child_request(self._resolve_device_id(), child_request)
            if method == "report":
                if report_range is None:
                    raise ValueError("Thiếu report_range cho yêu cầu báo cáo")
                return await self.transport.fetch_child_report(self._resolve_child_id(), report_range)
            if method == "audit":
                return await self.transport.fetch_child_audit(
                    self._resolve_child_id(), cursor=audit_cursor, limit=audit_limit,
                )
        except DeviceRevokedError:
            self._handle_revoked()
            raise
        raise ValueError(f"Method IPC không hợp lệ: {method}")

    def bind_ipc_server(self, ipc_server: NamedPipeServer,
                        loop: asyncio.AbstractEventLoop | None = None) -> NamedPipeServer:
        self.ipc_server = ipc_server
        runtime = self.runtime

        def _run_coro(coro):
            target_loop = loop or self._loop
            if target_loop is not None and target_loop.is_running():
                try:
                    same_loop = asyncio.get_running_loop() is target_loop
                except RuntimeError:
                    same_loop = False
                if same_loop:
                    coro.close()
                    raise RuntimeError("Không gọi đồng bộ IPC proxy ngay trên main event loop")
                try:
                    fut = asyncio.run_coroutine_threadsafe(coro, target_loop)
                except BaseException:
                    coro.close()
                    raise
                try:
                    return fut.result(timeout=ipc_server.rpc_timeout_sec)
                except BaseException:
                    fut.cancel()
                    raise

            async def _drain():
                try:
                    return await coro
                finally:
                    await self._wait_dns_task()

            return asyncio.run(_drain())

        class _ThreadSafeRuntimeView:
            @property
            def policy(self):
                return runtime.policy

            @property
            def time_tracker(self):
                return runtime.time_tracker

            def get_tray_status(self):
                async def _op():
                    return runtime.get_tray_status()
                return _run_coro(_op())

            def record_ui_presence(self, visible: bool) -> None:
                async def _op():
                    runtime.record_ui_presence(visible)
                _run_coro(_op())

        ipc_server.runtime = _ThreadSafeRuntimeView()
        ipc_server._on_child_request = lambda req: _run_coro(
            self.handle_ipc_proxy_call(req.kind, child_request=req)
        )
        ipc_server._on_report = lambda rng: _run_coro(
            self.handle_ipc_proxy_call("report", report_range=rng)
        )
        ipc_server._on_audit = lambda cursor, limit: _run_coro(
            self.handle_ipc_proxy_call("audit", audit_cursor=cursor, audit_limit=limit)
        )
        return ipc_server

    async def _tick_loop(self) -> None:
        while not self._stopped:
            try:
                self.runtime.tick()
            except Exception:
                pass
            if self._stopped:
                break
            await asyncio.sleep(self.tick_interval_sec)

    async def _heartbeat_loop(self) -> None:
        while not self._stopped:
            try:
                await self.run_heartbeat_once()
            except DeviceRevokedError:
                return
            except Exception:
                pass
            if self._stopped:
                break
            await asyncio.sleep(self.heartbeat_interval_sec)

    async def _outbox_loop(self) -> None:
        while not self._stopped:
            try:
                await self.flush_outbox_once()
            except DeviceRevokedError:
                return
            except Exception:
                pass
            if self._stopped:
                break
            await asyncio.sleep(self.outbox_interval_sec)

    async def _ws_loop(self) -> None:
        if self.ws_client is None:
            return
        try:
            await self.ws_client.run_forever()
        except DeviceRevokedError:
            await self._handle_revoked_async()
        except Exception:
            pass

    async def start(self) -> None:
        if self._revoked:
            raise DeviceRevokedError("Thiết bị đã bị thu hồi", status_code=410, error_code="DEVICE_REVOKED")
        if self._tasks and any(not t.done() for t in self._tasks):
            return
        self._loop = asyncio.get_running_loop()
        self._stopped = False

        old_gen = self.runtime._current_purge_generation()
        reconciled = self.runtime.reconcile_pending_commands()
        if self.runtime._current_purge_generation() > old_gen:
            await self._deactivate_dns_async()
        if self.ws_client is not None:
            self.ws_client.on_command = self.handle_incoming_command

        async def _flush_startup_acks() -> None:
            for ack in reconciled:
                try:
                    if not await self._send_command_ack(ack):
                        break
                except DeviceRevokedError:
                    return
            try:
                await self._flush_pending_deletion_ack()
            except DeviceRevokedError:
                return

        ack_task = asyncio.create_task(_flush_startup_acks())
        self._tasks = [
            asyncio.create_task(self._tick_loop()),
            asyncio.create_task(self._heartbeat_loop()),
            asyncio.create_task(self._outbox_loop()),
            ack_task,
        ]
        if self.ws_client is not None:
            self._tasks.append(asyncio.create_task(self._ws_loop()))
        await asyncio.wait({ack_task}, timeout=0.05)
        if self._revoked:
            tasks = list(self._tasks)
            self._tasks.clear()
            for task in tasks:
                task.cancel()
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            raise DeviceRevokedError("Thiết bị đã bị thu hồi", status_code=410, error_code="DEVICE_REVOKED")

    async def stop(self) -> None:
        self._stopped = True
        if self.ws_client is not None:
            self.ws_client.stop()
        tasks = list(self._tasks)
        self._tasks.clear()
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        try:
            if self.runtime.policy is not None:
                now_utc = self.runtime.time_tracker.estimated_utc().replace(microsecond=0)
                self.runtime._enqueue_events(self.runtime.usage_tracker.flush_active_segment(now_utc, self.runtime.policy))
            self.runtime._save_checkpoint()
        finally:
            await self._deactivate_dns_async()
