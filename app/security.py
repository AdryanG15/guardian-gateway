"""In-memory rate limiting and request-guard helpers.

A single-process, sliding-window limiter is enough for this exercise.  In a
multi-replica deployment the store would move to Redis so limits are shared.
"""

from __future__ import annotations

import time
from collections import deque
from typing import Deque, Dict

from .concurrency import LazyLock


class SlidingWindowRateLimiter:
    def __init__(self, limit_per_minute: int, window_seconds: float = 60.0) -> None:
        self.limit = limit_per_minute
        self.window = window_seconds
        self._hits: Dict[str, Deque[float]] = {}
        self._lock = LazyLock()

    async def allow(self, key: str) -> bool:
        if self.limit <= 0:
            return True

        now = time.monotonic()
        cutoff = now - self.window
        async with self._lock:
            bucket = self._hits.setdefault(key, deque())
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.limit:
                return False
            bucket.append(now)
            return True
