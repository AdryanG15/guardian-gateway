"""Async circuit breaker.

States
------
CLOSED     Requests flow to the upstream.  Consecutive failures are counted.
OPEN       All requests fail fast with ``CircuitOpenError`` (no upstream wait).
HALF_OPEN  After the recovery timeout, exactly one probe request is allowed.
           Success closes the circuit, failure re-opens it immediately.

The breaker is safe for concurrent use: a single ``asyncio.Lock`` protects the
state transition and only one half-open probe can be in flight.
"""

from __future__ import annotations

import asyncio
import enum
import time
from typing import Awaitable, Callable, Dict, Optional, TypeVar

from .concurrency import LazyLock

T = TypeVar("T")


class CircuitState(str, enum.Enum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class CircuitOpenError(Exception):
    """Raised instantly when the circuit is open or a probe is in flight."""

    def __init__(self, retry_after_seconds: float, state: CircuitState) -> None:
        self.retry_after_seconds = max(0.0, round(retry_after_seconds, 2))
        self.state = state
        super().__init__(f"Circuit is {state.value}; retry in {self.retry_after_seconds}s")


class CircuitBreaker:
    def __init__(
        self,
        failure_threshold: int = 3,
        recovery_timeout_seconds: float = 15.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if failure_threshold < 1:
            raise ValueError("failure_threshold must be >= 1")
        if recovery_timeout_seconds <= 0:
            raise ValueError("recovery_timeout_seconds must be > 0")

        self._failure_threshold = failure_threshold
        self._recovery_timeout = recovery_timeout_seconds
        self._clock = clock

        self._state = CircuitState.CLOSED
        self._consecutive_failures = 0
        self._opened_at: Optional[float] = None
        self._probe_in_flight = False
        self._last_error: Optional[str] = None
        self._lock = LazyLock()

    @property
    def state(self) -> CircuitState:
        return self._state

    @property
    def failure_threshold(self) -> int:
        return self._failure_threshold

    async def call(self, operation: Callable[[], Awaitable[T]]) -> T:
        """Run *operation* through the breaker, applying state transitions."""
        await self._acquire_permission()
        try:
            result = await operation()
        except asyncio.CancelledError:
            await self._release_probe()
            raise
        except Exception as exc:  # noqa: BLE001 - any upstream failure counts
            await self._on_failure(exc)
            raise
        else:
            await self._on_success()
            return result

    async def _acquire_permission(self) -> None:
        async with self._lock:
            now = self._clock()

            if self._state == CircuitState.OPEN:
                elapsed = now - (self._opened_at or now)
                remaining = self._recovery_timeout - elapsed
                if remaining > 0:
                    raise CircuitOpenError(remaining, CircuitState.OPEN)
                # Cooldown elapsed: allow a single probe.
                self._state = CircuitState.HALF_OPEN
                self._probe_in_flight = True
                return

            if self._state == CircuitState.HALF_OPEN:
                if self._probe_in_flight:
                    raise CircuitOpenError(self._recovery_timeout, CircuitState.HALF_OPEN)
                self._probe_in_flight = True

    async def _release_probe(self) -> None:
        async with self._lock:
            if self._state == CircuitState.HALF_OPEN:
                self._probe_in_flight = False

    async def _on_success(self) -> None:
        async with self._lock:
            self._state = CircuitState.CLOSED
            self._consecutive_failures = 0
            self._opened_at = None
            self._probe_in_flight = False
            self._last_error = None

    async def _on_failure(self, exc: BaseException) -> None:
        async with self._lock:
            self._consecutive_failures += 1
            self._last_error = type(exc).__name__
            self._probe_in_flight = False

            # A failed half-open probe re-opens immediately; a closed circuit
            # opens once the threshold is reached.
            if (
                self._state == CircuitState.HALF_OPEN
                or self._consecutive_failures >= self._failure_threshold
            ):
                self._state = CircuitState.OPEN
                self._opened_at = self._clock()

    async def reset(self) -> None:
        await self._on_success()

    async def snapshot(self) -> Dict[str, object]:
        async with self._lock:
            now = self._clock()
            retry_in = 0.0
            if self._state == CircuitState.OPEN and self._opened_at is not None:
                retry_in = max(0.0, self._recovery_timeout - (now - self._opened_at))

            return {
                "state": self._state.value,
                "consecutiveFailures": self._consecutive_failures,
                "failureThreshold": self._failure_threshold,
                "recoveryTimeoutSeconds": self._recovery_timeout,
                "retryInSeconds": round(retry_in, 2),
                "lastError": self._last_error,
            }
