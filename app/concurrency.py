"""Tiny lazy-lock helper.

Creating ``asyncio.Lock()`` at application-construction time can bind the lock
to a different event loop on Python 3.9 (the loop is created implicitly).  A
lazy lock is created on first use, inside the running loop, which keeps the app
testable and safe across worker lifecycles.
"""

from __future__ import annotations

import asyncio
from typing import Optional


class LazyLock:
    def __init__(self) -> None:
        self._lock: Optional[asyncio.Lock] = None

    def _get(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    async def __aenter__(self) -> "LazyLock":
        await self._get().acquire()
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        self._get().release()
