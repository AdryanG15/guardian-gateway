"""Mock upstream AI provider.

Simulates an external LLM call that takes two seconds and can fail.  Failure
injection exists purely so the circuit breaker can be demonstrated; it is
disabled in production via ``ALLOW_MOCK_FAILURE_INJECTION=false``.

Modes
-----
never        Always succeed.
always       Always fail (after the simulated latency).
every_other  Alternate failure / success.
next_n       Fail the next N calls, then recover.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Dict

from .concurrency import LazyLock

logger = logging.getLogger(__name__)


class MockAIError(Exception):
    """Upstream AI provider is unavailable (simulated)."""


class MockAIClient:
    def __init__(self, delay_seconds: float = 2.0, failure_mode: str = "never") -> None:
        self._delay = delay_seconds
        self._mode = failure_mode
        self._next_failures = 0
        self._toggle = False
        self._lock = LazyLock()

    @property
    def delay_seconds(self) -> float:
        return self._delay

    async def configure(self, mode: str, next_failures: int = 0) -> None:
        async with self._lock:
            self._mode = mode
            self._next_failures = max(0, next_failures)
            self._toggle = False

    async def _should_fail(self) -> bool:
        async with self._lock:
            if self._mode == "always":
                return True
            if self._mode == "every_other":
                self._toggle = not self._toggle
                return self._toggle
            if self._mode == "next_n":
                if self._next_failures > 0:
                    self._next_failures -= 1
                    return True
                # Exhausted: behave like "never" from now on.
                self._mode = "never"
                return False
            return False

    async def generate(self, sanitized_prompt: str) -> str:
        # The sanitized prompt is the only thing that would ever reach a real
        # provider.  It is intentionally not logged.
        await asyncio.sleep(self._delay)

        if await self._should_fail():
            logger.warning("mock_ai_failure mode=%s", self._mode)
            raise MockAIError("Simulated upstream AI failure")

        preview = sanitized_prompt[:80].replace("\n", " ")
        return (
            "Generated Answer: This is a simulated AI response based on the "
            f"sanitized request ({len(sanitized_prompt)} chars). Preview: {preview!r}"
        )

    async def snapshot(self) -> Dict[str, object]:
        async with self._lock:
            return {
                "delaySeconds": self._delay,
                "failureMode": self._mode,
                "pendingNextFailures": self._next_failures,
            }
