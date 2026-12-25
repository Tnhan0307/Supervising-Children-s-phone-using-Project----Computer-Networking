"""In-memory WebSocket command hub for pushing urgent commands (<5s SLA) to connected devices."""

import asyncio
import threading
from uuid import UUID

from fastapi import WebSocket


class CommandHub:
    """Tracks live WebSocket connections per device_id and delivers JSON command frames."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._connections: dict[UUID, set[tuple[WebSocket, asyncio.AbstractEventLoop]]] = {}

    def register(self, device_id: UUID, websocket: WebSocket, loop: asyncio.AbstractEventLoop) -> None:
        with self._lock:
            self._connections.setdefault(device_id, set()).add((websocket, loop))

    def unregister(self, device_id: UUID, websocket: WebSocket) -> None:
        with self._lock:
            entries = self._connections.get(device_id)
            if not entries:
                return
            self._connections[device_id] = {(ws, lp) for ws, lp in entries if ws is not websocket}
            if not self._connections[device_id]:
                del self._connections[device_id]

    async def send_to_device(self, device_id: UUID, payload: dict) -> int:
        """Send a JSON Command frame to all active sockets for device_id. Returns delivered count."""
        with self._lock:
            targets = list(self._connections.get(device_id, ()))
        delivered = 0
        for ws, _loop in targets:
            try:
                await ws.send_json(payload)
                delivered += 1
            except Exception:
                self.unregister(device_id, ws)
        return delivered

    def notify_from_sync(self, device_id: UUID, payload: dict) -> None:
        """Best-effort thread-safe dispatch from synchronous FastAPI endpoints."""
        with self._lock:
            targets = list(self._connections.get(device_id, ()))
        for ws, loop in targets:
            try:
                if loop.is_closed():
                    self.unregister(device_id, ws)
                    continue
                asyncio.run_coroutine_threadsafe(self._safe_send(device_id, ws, payload), loop)
            except Exception:
                self.unregister(device_id, ws)

    async def _safe_send(self, device_id: UUID, ws: WebSocket, payload: dict) -> None:
        try:
            await ws.send_json(payload)
        except Exception:
            self.unregister(device_id, ws)
