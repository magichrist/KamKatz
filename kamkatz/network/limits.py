"""Deterministic rate and concurrency primitives for the network gateway.

Both primitives are import-safe and I/O-free: no sockets, threads, timers or
background tasks are started at import time.  Callers may inject a clock and a
sleep function so limiter behaviour is reproducible in tests; production uses
``time.monotonic`` and ``asyncio.sleep``.
"""

from __future__ import annotations

import asyncio
import math
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

Clock = Callable[[], float]
Delay = Callable[[float], Awaitable[None]]


class RateLimiter:
    """Async, monotonic-clock based limiter with one slot per ``acquire``.

    The next slot is reserved while holding a lock, *before* waiting, so
    concurrent callers can never exceed ``rate`` requests per second.  A
    cancelled wait keeps its reservation: that is fail-closed, because a
    cancelled caller must not make an extra request later.
    """

    __slots__ = ("_clock", "_delay", "_interval", "_lock", "_next_at", "_rate")

    def __init__(
        self,
        rate: float,
        *,
        clock: Clock = time.monotonic,
        delay: Delay = asyncio.sleep,
    ) -> None:
        if isinstance(rate, bool) or not isinstance(rate, (int, float)):
            raise ValueError("rate must be a finite positive number")
        if not math.isfinite(rate) or rate <= 0:
            raise ValueError("rate must be a finite positive number")
        self._rate = float(rate)
        self._interval = 1.0 / self._rate
        self._clock = clock
        self._delay = delay
        self._next_at = 0.0
        self._lock = asyncio.Lock()

    @property
    def rate(self) -> float:
        return self._rate

    @property
    def interval(self) -> float:
        return self._interval

    async def acquire(self) -> None:
        """Reserve the next slot and wait until it becomes due."""
        async with self._lock:
            now = self._clock()
            start = max(now, self._next_at)
            self._next_at = start + self._interval
            wait = start - now
        if wait > 0:
            await self._delay(wait)

    def reset(self) -> None:
        """Forget reserved slots (only safe when no requests are in flight)."""
        self._next_at = 0.0


class ConcurrencyGate:
    """Bounded async admission gate with explicit, balanced release."""

    __slots__ = ("_active", "_limit", "_semaphore")

    def __init__(self, limit: int) -> None:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("limit must be a positive integer")
        self._limit = limit
        self._semaphore = asyncio.Semaphore(limit)
        self._active = 0

    @property
    def limit(self) -> int:
        return self._limit

    @property
    def active(self) -> int:
        return self._active

    async def acquire(self) -> None:
        """Wait for a slot and mark it active."""
        await self._semaphore.acquire()
        self._active += 1

    def release(self) -> None:
        """Return an active slot; raises if the gate was not acquired."""
        if self._active <= 0:
            raise RuntimeError("concurrency gate released without an acquisition")
        self._active -= 1
        self._semaphore.release()

    @asynccontextmanager
    async def slot(self) -> AsyncIterator[None]:
        """Async context manager that always releases on exit or cancellation."""
        await self.acquire()
        try:
            yield
        finally:
            self.release()

    async def __aenter__(self) -> ConcurrencyGate:
        await self.acquire()
        return self

    async def __aexit__(self, *_exc: object) -> None:
        self.release()
