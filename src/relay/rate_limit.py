"""Tiny per-key token bucket for rate limiting.

Used to throttle bundle reads so a hostile client cannot drain a victim's
one-time pre-keys at line rate. State lives in process memory; restarting
the relay resets all buckets. That is acceptable while the abuse model is
modest — moving to a shared cache (Redis, Cloudflare KV) is a follow-up.
"""

from __future__ import annotations

import time
from threading import Lock

from fastapi import HTTPException, Request, status


class TokenBucket:
    """Per-key token bucket. `capacity` tokens, refilling at `rate` per second."""

    def __init__(self, *, capacity: float, refill_rate_per_second: float) -> None:
        self.capacity = capacity
        self.refill_rate = refill_rate_per_second
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = Lock()

    def consume(self, key: str, tokens: float = 1.0) -> bool:
        now = time.time()
        with self._lock:
            current, last = self._buckets.get(key, (self.capacity, now))
            elapsed = now - last
            current = min(self.capacity, current + elapsed * self.refill_rate)
            if current >= tokens:
                self._buckets[key] = (current - tokens, now)
                return True
            self._buckets[key] = (current, now)
            return False


_BUNDLE_READ_BUCKET = TokenBucket(
    capacity=30,
    refill_rate_per_second=30 / 60,  # 30 reads per minute, sustained
)


def _client_key(request: Request) -> str:
    if request.client is None:
        return "unknown"
    return request.client.host or "unknown"


def rate_limit_bundle_read(request: Request) -> None:
    """Per-IP rate limit for `GET /bundle/*` reads."""
    if not _BUNDLE_READ_BUCKET.consume(_client_key(request)):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="rate_limit_exceeded",
        )
