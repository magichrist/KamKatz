"""Bounded async worker pool with host fairness, backpressure and cancellation.

The pool owns a fixed number of worker tasks - never one task per submitted
job - so a scan over thousands of hosts cannot grow the task set without
bound.  Three properties matter for real operator machines:

* **Bounded** - at most ``max_workers`` jobs run at once.
* **Fair** - jobs submitted with a ``host`` are dispatched round-robin across
  hosts, so one slow device cannot starve every other device's queue.
* **Backpressured** - with ``max_pending`` set, :meth:`WorkerPool.submit`
  waits instead of queueing without limit.

Cancellation is cooperative through :class:`CancellationToken`.  A token can
be shared with the engine, the network policy and the TUI run monitor; once it
is cancelled no new work is scheduled and open tasks drain or are cancelled.

Importing this module has no side effects and performs no I/O.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections import deque
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from typing import Any, TypeVar

__all__ = [
    "CancellationToken",
    "FairScheduler",
    "WorkerPool",
    "WorkerPoolError",
    "WorkerStats",
]

T = TypeVar("T")
R = TypeVar("R")


class WorkerPoolError(RuntimeError):
    """The pool was used after shutdown or in an invalid state."""


class CancellationToken:
    """A cooperative, asyncio-safe cancellation signal.

    ``cancel()`` is idempotent and keeps the first reason.  ``raise_if_cancelled``
    raises :class:`asyncio.CancelledError`; callers must let it propagate - it
    derives from ``BaseException`` precisely so broad ``except Exception``
    handlers never swallow it.

    ``set()`` is an alias for ``cancel()`` so the TUI run monitor, which calls
    ``token.set()``, can drive the same token.
    """

    __slots__ = ("_event", "_reason")

    def __init__(self) -> None:
        self._event = asyncio.Event()
        self._reason = ""

    def cancel(self, reason: str = "cancelled") -> None:
        """Request cancellation; the first reason wins."""
        if not self._event.is_set():
            self._reason = reason or "cancelled"
        self._event.set()

    def set(self) -> None:
        """Alias for :meth:`cancel` (the interface the TUI run monitor uses)."""
        self.cancel()

    def reset(self) -> None:
        """Clear the token so it can be reused (mainly for tests)."""
        self._reason = ""
        self._event.clear()

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    @property
    def is_set(self) -> bool:
        """Alias for ``cancelled`` (asyncio.Event-compatible spelling)."""
        return self._event.is_set()

    @property
    def reason(self) -> str:
        return self._reason

    def raise_if_cancelled(self) -> None:
        """Raise :class:`asyncio.CancelledError` when cancellation was requested."""
        if self._event.is_set():
            raise asyncio.CancelledError(self._reason or "cancelled")

    async def wait(self) -> None:
        """Wait until cancellation is requested."""
        await self._event.wait()


class FairScheduler:
    """Round-robin queue across hosts.

    Each host keeps its own FIFO queue and a host with work is appended to the
    rotation.  :meth:`next` pops one item from the host at the front of the
    rotation and only re-appends that host when it still has items, so a host
    with a thousand queued jobs gets one slot per turn just like a host with
    one job.
    """

    __slots__ = ("_order", "_queues")

    def __init__(self) -> None:
        self._queues: dict[str, deque[Any]] = {}
        self._order: deque[str] = deque()

    def add(self, host: str, item: Any) -> None:
        """Queue ``item`` for ``host`` (an empty host is its own FIFO bucket)."""
        queue = self._queues.get(host)
        if queue is None:
            queue = self._queues[host] = deque()
            self._order.append(host)
        queue.append(item)

    def next(self) -> tuple[str, Any] | None:
        """Pop the next item in fair order, or ``None`` when empty."""
        if not self._order:
            return None
        host = self._order.popleft()
        queue = self._queues[host]
        item = queue.popleft()
        if queue:
            self._order.append(host)
        else:
            del self._queues[host]
        return host, item

    def empty(self) -> bool:
        return not self._order

    def __len__(self) -> int:
        return sum(len(queue) for queue in self._queues.values())

    def hosts(self) -> tuple[str, ...]:
        """Hosts with queued work, in rotation order."""
        return tuple(self._order)


@dataclass(slots=True)
class _Job:
    coro: Awaitable[Any]
    future: asyncio.Future[Any]
    host: str


@dataclass(slots=True)
class WorkerStats:
    """Counters for one pool lifetime."""

    submitted: int = 0
    completed: int = 0
    failed: int = 0
    cancelled: int = 0
    pending: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "submitted": self.submitted,
            "completed": self.completed,
            "failed": self.failed,
            "cancelled": self.cancelled,
            "pending": self.pending,
        }


def _discard(awaitable: Awaitable[Any]) -> None:
    """Close a coroutine that will never be awaited (avoids RuntimeWarning)."""
    close = getattr(awaitable, "close", None)
    if callable(close):
        with contextlib.suppress(Exception):  # closing is best effort
            close()


def _retrieve_exception(future: asyncio.Future[Any]) -> None:
    """Mark a future's exception as retrieved when nobody awaits it."""
    if future.cancelled():
        return
    with contextlib.suppress(Exception):
        future.exception()


class WorkerPool:
    """A bounded pool of asyncio worker tasks.

    >>> async with WorkerPool(max_workers=4, max_pending=64) as pool:
    ...     futures = [await pool.submit(probe(host), host=host) for host in hosts]
    ...     results = await asyncio.gather(*futures, return_exceptions=True)

    Workers start lazily on the first submission.  Leaving the context manager
    drains outstanding work by default; ``cancel_on_exit=True`` cancels it
    instead and the already-completed futures keep their results (partial
    results are retained by the caller).
    """

    def __init__(
        self,
        max_workers: int = 8,
        *,
        max_pending: int = 0,
        cancel_token: CancellationToken | None = None,
    ) -> None:
        if isinstance(max_workers, bool) or not isinstance(max_workers, int) or max_workers < 1:
            raise ValueError("max_workers must be a positive integer")
        if isinstance(max_pending, bool) or not isinstance(max_pending, int) or max_pending < 0:
            raise ValueError("max_pending must be a non-negative integer")
        self._max_workers = max_workers
        self._max_pending = max_pending
        self._token = cancel_token
        self._scheduler = FairScheduler()
        self._workers: list[asyncio.Task[None]] = []
        self._pending_slots = asyncio.Semaphore(max_pending) if max_pending else None
        self._pending = 0
        self._ready = asyncio.Event()
        self._idle = asyncio.Event()
        self._idle.set()
        self._closed = False
        self._cancelled = False
        self._stats = WorkerStats()

    # -- observability -------------------------------------------------------
    @property
    def max_workers(self) -> int:
        return self._max_workers

    @property
    def max_pending(self) -> int:
        return self._max_pending

    @property
    def open_tasks(self) -> int:
        """Worker tasks currently alive (never exceeds ``max_workers``)."""
        return sum(1 for task in self._workers if not task.done())

    @property
    def pending(self) -> int:
        """Jobs submitted but not yet completed, failed or cancelled."""
        return self._pending

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    def stats(self) -> dict[str, int]:
        """Snapshot of submitted/completed/failed/cancelled/pending."""
        self._stats.pending = self._pending
        return self._stats.to_dict()

    # -- submission ----------------------------------------------------------
    async def submit(self, coro: Awaitable[R], *, host: str = "") -> asyncio.Future[R]:
        """Schedule ``coro`` and return its future.

        With ``max_pending`` set this waits while that many jobs are already
        outstanding - the backpressure that keeps memory flat on huge scans.
        Raises :class:`WorkerPoolError` after shutdown and
        :class:`asyncio.CancelledError` once the token is cancelled; in both
        cases the coroutine is closed instead of leaking a "never awaited"
        warning.
        """
        acquired = False
        try:
            self._check_open()
            self._check_token()
            if self._pending_slots is not None:
                await self._pending_slots.acquire()
                acquired = True
            self._check_open()
            self._check_token()
        except BaseException:
            if acquired and self._pending_slots is not None:
                self._pending_slots.release()
            _discard(coro)
            raise

        loop = asyncio.get_running_loop()
        future: asyncio.Future[R] = loop.create_future()
        future.add_done_callback(_retrieve_exception)
        self._ensure_workers()
        self._scheduler.add(host, _Job(coro, future, host))
        self._pending += 1
        self._stats.submitted += 1
        self._idle.clear()
        self._ready.set()
        return future

    async def map(
        self,
        func: Callable[[T], Awaitable[R]],
        items: Iterable[T],
        *,
        host_of: Callable[[T], str] | None = None,
    ) -> list[R | None]:
        """Apply ``func`` to every item, bounded by the pool.

        Results keep input order.  Entries that failed or were cancelled are
        ``None`` (counted in :meth:`stats`); when the shared token cancels the
        run, already-submitted work is still collected so partial results are
        returned instead of lost.
        """
        pending_items = list(items)
        futures: list[asyncio.Future[R]] = []
        try:
            for item in pending_items:
                host = host_of(item) if host_of is not None else ""
                futures.append(await self.submit(func(item), host=host))
        except asyncio.CancelledError:
            if self._token is None or not self._token.cancelled:
                raise
            # Token cancellation: keep whatever was already submitted.
            pending_items = pending_items[: len(futures)]

        gathered = await asyncio.gather(*futures, return_exceptions=True)
        results: list[R | None] = [
            None if isinstance(outcome, BaseException) else outcome for outcome in gathered
        ]
        results.extend([None] * (len(pending_items) - len(results)))
        return results

    async def join(self) -> None:
        """Wait until every submitted job has finished (or been cancelled)."""
        await self._idle.wait()

    def cancel(self, reason: str = "cancelled") -> None:
        """Cancel queued and running work; already-finished futures keep results.

        Cancellation is terminal for the pool: no new work is accepted.
        """
        if self._cancelled:
            return
        self._cancelled = True
        self._closed = True
        if self._token is not None:
            self._token.cancel(reason)
        job = self._scheduler.next()
        while job is not None:
            _, queued = job
            _discard(queued.coro)
            if not queued.future.done():
                queued.future.cancel()
            self._release(cancelled=True)
            job = self._scheduler.next()
        for task in self._workers:
            task.cancel()
        self._ready.set()

    async def shutdown(self, *, cancel: bool = False) -> None:
        """Stop accepting work, then drain (default) or cancel open jobs."""
        if cancel:
            self.cancel("pool shutdown")
        else:
            self._closed = True
            self._ready.set()
            await self.join()
        self._ready.set()
        if self._workers:
            await asyncio.gather(*self._workers, return_exceptions=True)
            self._workers.clear()
        self._assert_clean()

    # -- context manager -----------------------------------------------------
    async def __aenter__(self) -> WorkerPool:
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.shutdown(cancel=self._cancelled or exc is not None)

    # -- internals -----------------------------------------------------------
    def _check_open(self) -> None:
        if self._closed:
            raise WorkerPoolError("worker pool is closed")

    def _check_token(self) -> None:
        if self._token is not None:
            self._token.raise_if_cancelled()

    def _ensure_workers(self) -> None:
        if self._workers:
            return
        loop = asyncio.get_running_loop()
        self._workers = [
            loop.create_task(self._worker(), name=f"kamkatz-worker-{index}")
            for index in range(self._max_workers)
        ]

    async def _worker(self) -> None:
        while True:
            await self._ready.wait()
            job = self._scheduler.next()
            if job is None:
                self._ready.clear()
                if self._closed:
                    return
                continue
            await self._run_job(job[1])

    async def _run_job(self, job: _Job) -> None:
        future = job.future
        if future.cancelled():
            _discard(job.coro)
            self._release(cancelled=True)
            return
        try:
            result = await job.coro
        except asyncio.CancelledError:
            if not future.done():
                future.cancel()
            self._release(cancelled=True)
            if self._cancelled:
                raise
            # The job itself was cancelled (e.g. via the shared token); the
            # worker stays alive for the remaining queue.
        except Exception as exc:
            if not future.done():
                future.set_exception(exc)
            self._release(failed=True)
        else:
            if not future.done():
                future.set_result(result)
            self._release(completed=True)

    def _release(self, *, completed: bool = False, failed: bool = False,
                 cancelled: bool = False) -> None:
        self._pending -= 1
        if completed:
            self._stats.completed += 1
        if failed:
            self._stats.failed += 1
        if cancelled:
            self._stats.cancelled += 1
        if self._pending_slots is not None:
            self._pending_slots.release()
        if self._pending == 0:
            self._idle.set()

    def _assert_clean(self) -> None:
        if self._pending != 0:
            raise WorkerPoolError(f"{self._pending} job(s) were never released")
        if len(self._scheduler) != 0:
            raise WorkerPoolError(f"{len(self._scheduler)} job(s) remained queued")
        if any(not task.done() for task in self._workers):
            raise WorkerPoolError("worker tasks were still running at shutdown")
