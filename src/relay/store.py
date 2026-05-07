"""In-memory storage for the relay skeleton.

Replaceable with a persistent store (Postgres, Cloudflare D1, etc.) without
changing callers. The skeleton holds bundles and pending messages keyed by
username.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import Lock
from typing import Optional

from relay.wire import PendingMessage, PreKeyPublic, QueueMessage, RegisterBundle


@dataclass
class StoredBundle:
    bundle: RegisterBundle
    one_time_prekeys: deque[PreKeyPublic] = field(default_factory=deque)


class BundleStore:
    """Thread-safe registry of bundles and unconsumed one-time pre-keys."""

    def __init__(self) -> None:
        self._bundles: dict[str, StoredBundle] = {}
        self._lock = Lock()

    def upsert(self, bundle: RegisterBundle) -> None:
        with self._lock:
            self._bundles[bundle.username] = StoredBundle(
                bundle=bundle,
                one_time_prekeys=deque(bundle.one_time_prekeys),
            )

    def get(self, username: str) -> Optional[StoredBundle]:
        with self._lock:
            return self._bundles.get(username)

    def consume_one_time_prekey(self, username: str) -> Optional[PreKeyPublic]:
        with self._lock:
            stored = self._bundles.get(username)
            if stored is None or not stored.one_time_prekeys:
                return None
            return stored.one_time_prekeys.popleft()

    def remaining_one_time_prekeys(self, username: str) -> int:
        with self._lock:
            stored = self._bundles.get(username)
            return len(stored.one_time_prekeys) if stored else 0


class MessageQueue:
    """Per-recipient FIFO queue of opaque envelopes."""

    def __init__(self) -> None:
        self._queues: dict[str, deque[PendingMessage]] = {}
        self._lock = Lock()

    def enqueue(self, message: QueueMessage) -> None:
        pending = PendingMessage(
            from_username=message.from_username,
            received_at=datetime.now(timezone.utc),
            envelope=message.envelope,
        )
        with self._lock:
            self._queues.setdefault(message.to_username, deque()).append(pending)

    def drain(self, username: str) -> list[PendingMessage]:
        with self._lock:
            queue = self._queues.get(username)
            if not queue:
                return []
            messages = list(queue)
            queue.clear()
            return messages

    def pending_count(self, username: str) -> int:
        with self._lock:
            queue = self._queues.get(username)
            return len(queue) if queue else 0
