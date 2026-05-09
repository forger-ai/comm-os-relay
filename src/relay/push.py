"""Real-time push channel between the relay and connected client devices.

Each device of a CommOs user can hold a long-lived WebSocket connection
(`/ws`) that the relay uses to nudge it whenever a new envelope is
queued for delivery. The push frame is intentionally minimal — just
`{"type": "new_pending"}` — so the existing pull semantics
(`GET /messages/pending/{username}`) remain the source of truth for
what the device actually needs to drain.

Design notes
------------
- The registry is pure in-memory state; on relay restart, every
  connected client reconnects and re-establishes presence.
- Notifications are best-effort: if a socket is dead, the queued
  message still lives in `StoredPendingMessage` and the next reconnect
  + drain delivers it. We never block `enqueue()` on a slow recipient.
- A single `(username, device_id)` may have multiple sockets briefly
  during reconnect overlap; we push to all of them.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from starlette.websockets import WebSocket, WebSocketState

log = logging.getLogger(__name__)


class ConnectionRegistry:
    """Tracks active WebSocket connections keyed by `(username, device_id)`.

    Methods are async so a future iteration can move to a process-wide
    registry (e.g., pub/sub on Redis) without changing call sites.
    """

    def __init__(self) -> None:
        self._connections: dict[tuple[str, int], set[WebSocket]] = {}
        self._lock = asyncio.Lock()

    async def register(
        self, username: str, device_id: int, ws: WebSocket
    ) -> None:
        async with self._lock:
            self._connections.setdefault((username, device_id), set()).add(ws)
        log.debug("ws registered for %s:%s", username, device_id)

    async def unregister(
        self, username: str, device_id: int, ws: WebSocket
    ) -> None:
        async with self._lock:
            sockets = self._connections.get((username, device_id))
            if sockets:
                sockets.discard(ws)
                if not sockets:
                    del self._connections[(username, device_id)]
        log.debug("ws unregistered for %s:%s", username, device_id)

    async def notify(
        self, username: str, device_id: int, payload: dict[str, Any]
    ) -> int:
        """Push `payload` to every live socket for `(username, device_id)`.

        Returns the number of sockets the frame was successfully sent to.
        Sockets in a non-CONNECTED state are skipped silently — the
        WS handler's `finally` branch will evict them on the next tick.
        """
        async with self._lock:
            sockets = list(self._connections.get((username, device_id), ()))

        delivered = 0
        for ws in sockets:
            if ws.client_state is not WebSocketState.CONNECTED:
                continue
            try:
                await ws.send_json(payload)
                delivered += 1
            except Exception as error:  # noqa: BLE001 — best-effort push
                log.debug(
                    "ws send failed for %s:%s: %s",
                    username,
                    device_id,
                    error,
                )
        return delivered

    def active_count(self) -> int:
        """Return the total number of registered sockets (debug/metrics)."""
        return sum(len(s) for s in self._connections.values())
