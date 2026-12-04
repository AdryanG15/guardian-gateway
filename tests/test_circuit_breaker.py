from __future__ import annotations

import pytest

from app.circuit_breaker import (
    CircuitBreaker,
    CircuitOpenError,
    CircuitState,
)


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class Boom(Exception):
    pass


async def failing() -> str:
    raise Boom("upstream down")


async def succeeding() -> str:
    return "ok"


async def test_opens_after_three_consecutive_failures() -> None:
    clock = FakeClock()
    breaker = CircuitBreaker(3, 15, clock=clock)

    for _ in range(3):
        with pytest.raises(Boom):
            await breaker.call(failing)

    assert breaker.state is CircuitState.OPEN
    snapshot = await breaker.snapshot()
    assert snapshot["consecutiveFailures"] == 3
    assert snapshot["retryInSeconds"] == 15.0


async def test_open_circuit_fails_fast_without_calling_upstream() -> None:
    clock = FakeClock()
    breaker = CircuitBreaker(3, 15, clock=clock)
    for _ in range(3):
        with pytest.raises(Boom):
            await breaker.call(failing)

    calls = 0

    async def should_not_run() -> str:
        nonlocal calls
        calls += 1
        return "nope"

    with pytest.raises(CircuitOpenError) as excinfo:
        await breaker.call(should_not_run)
    assert calls == 0
    assert excinfo.value.retry_after_seconds == 15.0


async def test_half_open_probe_success_closes_circuit() -> None:
    clock = FakeClock()
    breaker = CircuitBreaker(3, 15, clock=clock)
    for _ in range(3):
        with pytest.raises(Boom):
            await breaker.call(failing)

    clock.advance(15.1)
    result = await breaker.call(succeeding)
    assert result == "ok"
    assert breaker.state is CircuitState.CLOSED
    snapshot = await breaker.snapshot()
    assert snapshot["consecutiveFailures"] == 0


async def test_half_open_probe_failure_reopens_immediately() -> None:
    clock = FakeClock()
    breaker = CircuitBreaker(3, 15, clock=clock)
    for _ in range(3):
        with pytest.raises(Boom):
            await breaker.call(failing)

    clock.advance(16)
    with pytest.raises(Boom):
        await breaker.call(failing)
    assert breaker.state is CircuitState.OPEN
    snapshot = await breaker.snapshot()
    assert snapshot["consecutiveFailures"] == 4
    assert snapshot["retryInSeconds"] == 15.0


async def test_success_resets_consecutive_failure_count() -> None:
    clock = FakeClock()
    breaker = CircuitBreaker(3, 15, clock=clock)

    for _ in range(2):
        with pytest.raises(Boom):
            await breaker.call(failing)
    assert await breaker.call(succeeding) == "ok"

    for _ in range(2):
        with pytest.raises(Boom):
            await breaker.call(failing)

    assert breaker.state is CircuitState.CLOSED
    snapshot = await breaker.snapshot()
    assert snapshot["consecutiveFailures"] == 2


async def test_manual_reset() -> None:
    clock = FakeClock()
    breaker = CircuitBreaker(1, 15, clock=clock)
    with pytest.raises(Boom):
        await breaker.call(failing)
    assert breaker.state is CircuitState.OPEN

    await breaker.reset()
    assert breaker.state is CircuitState.CLOSED
    assert await breaker.call(succeeding) == "ok"
