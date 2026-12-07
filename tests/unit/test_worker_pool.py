"""Unit tests for the bounded async worker pool.

Code behavior only: no sockets, no subprocesses and no real timers beyond
short event waits.  Each test asserts one property the pool promises on real
operator machines: bounded concurrency, host fairness, backpressure,
cooperative cancellation and no leaked tasks.
"""

from __future__ import annotations

import asyncio

import pytest

from kamkatz.network.workers import (
    CancellationToken,
    FairScheduler,
    WorkerPool,
    WorkerPoolError,
)


def _baseline_tasks() -> set[asyncio.Task]:
    return set(asyncio.all_tasks()) - {asyncio.current_task()}


# ------------------------------------------------------------------ token
def test_cancellation_token_lifecycle() -> None:
    token = CancellationToken()
    assert token.cancelled is False
    assert token.reason == ""
    token.cancel("operator pressed x")
    assert token.cancelled is True
    assert token.is_set is True
    assert token.reason == "operator pressed x"
    with pytest.raises(asyncio.CancelledError):
        token.raise_if_cancelled()
    # idempotent: the first reason wins
    token.cancel("something else")
    assert token.reason == "operator pressed x"
    token.reset()
    assert token.cancelled is False


def test_cancellation_token_set_alias() -> None:
    """The TUI run monitor drives the token through ``set()``."""
    token = CancellationToken()
    token.set()
    assert token.cancelled is True


async def test_cancellation_token_wait() -> None:
    token = CancellationToken()

    async def waiter() -> None:
        await token.wait()

    task = asyncio.create_task(waiter())
    await asyncio.sleep(0)
    assert not task.done()
    token.cancel()
    await asyncio.wait_for(task, timeout=1.0)


# ------------------------------------------------------------------ fairness
def test_fair_scheduler_round_robins_across_hosts() -> None:
    scheduler = FairScheduler()
    scheduler.add("a", "a1")
    scheduler.add("a", "a2")
    scheduler.add("a", "a3")
    scheduler.add("b", "b1")
    assert len(scheduler) == 4
    assert [scheduler.next()[1] for _ in range(4)] == ["a1", "b1", "a2", "a3"]
    assert scheduler.next() is None
    assert scheduler.empty()


def test_fair_scheduler_keeps_host_order_stable() -> None:
    scheduler = FairScheduler()
    for host in ("h1", "h2", "h3"):
        scheduler.add(host, host)
    assert [scheduler.next()[0] for _ in range(3)] == ["h1", "h2", "h3"]


# ------------------------------------------------------------------ bounded
async def test_pool_never_runs_more_than_max_workers() -> None:
    running = 0
    peak = 0
    gate = asyncio.Event()

    async def job() -> None:
        nonlocal running, peak
        running += 1
        peak = max(peak, running)
        try:
            await gate.wait()
        finally:
            running -= 1

    async with WorkerPool(max_workers=2) as pool:
        futures = [await pool.submit(job()) for _ in range(6)]
        # Let the workers pick up their jobs.
        await asyncio.sleep(0.01)
        assert running == 2
        gate.set()
        await asyncio.gather(*futures)

    assert peak == 2
    assert pool.stats()["completed"] == 6


async def test_task_count_stays_bounded_by_max_workers() -> None:
    gate = asyncio.Event()

    async def job() -> None:
        await gate.wait()

    async with WorkerPool(max_workers=3) as pool:
        futures = [await pool.submit(job()) for _ in range(50)]
        assert pool.open_tasks == 3          # fixed workers, not one task per job
        gate.set()
        await asyncio.gather(*futures)
        assert pool.open_tasks == 3


async def test_no_task_leaks_after_shutdown() -> None:
    before = _baseline_tasks()

    async def job() -> int:
        await asyncio.sleep(0)
        return 1

    async with WorkerPool(max_workers=4) as pool:
        futures = [await pool.submit(job()) for _ in range(10)]
        assert await asyncio.gather(*futures) == [1] * 10

    assert _baseline_tasks() == before


# ------------------------------------------------------------------ stats
async def test_stats_track_submitted_completed_failed() -> None:
    async def ok() -> str:
        return "ok"

    async def boom() -> None:
        raise RuntimeError("expected failure")

    async with WorkerPool(max_workers=2) as pool:
        good = await pool.submit(ok())
        bad = await pool.submit(boom())
        assert await good == "ok"
        with pytest.raises(RuntimeError):
            await bad
        await pool.join()
        stats = pool.stats()
    assert stats["submitted"] == 2
    assert stats["completed"] == 1
    assert stats["failed"] == 1
    assert stats["cancelled"] == 0
    assert stats["pending"] == 0


async def test_map_keeps_input_order() -> None:
    async def double(value: int) -> int:
        await asyncio.sleep(0)
        return value * 2

    async with WorkerPool(max_workers=4) as pool:
        results = await pool.map(double, [3, 1, 4, 1, 5])
    assert results == [6, 2, 8, 2, 10]


async def test_map_marks_failures_none() -> None:
    async def maybe(value: int) -> int:
        if value == 2:
            raise ValueError("bad value")
        return value

    async with WorkerPool(max_workers=2) as pool:
        results = await pool.map(maybe, [1, 2, 3])
    assert results == [1, None, 3]
    assert pool.stats()["failed"] == 1


async def test_map_host_fairness() -> None:
    """With one worker, a busy host must not starve a quiet host."""
    order: list[str] = []

    async def record(item: tuple[str, str]) -> str:
        order.append(item[1])
        return item[1]

    items = [("a", "a1"), ("a", "a2"), ("a", "a3"), ("b", "b1")]
    async with WorkerPool(max_workers=1) as pool:
        await pool.map(record, items, host_of=lambda item: item[0])
    assert order == ["a1", "b1", "a2", "a3"]


# ------------------------------------------------------------------ backpressure
async def test_submit_blocks_when_max_pending_reached() -> None:
    gate = asyncio.Event()

    async def job() -> None:
        await gate.wait()

    async with WorkerPool(max_workers=1, max_pending=2) as pool:
        first = await pool.submit(job())
        second = await pool.submit(job())
        third = asyncio.ensure_future(pool.submit(job()))
        await asyncio.sleep(0.01)
        assert not third.done()             # backpressure: third waits for a slot
        gate.set()
        await asyncio.gather(first, second)
        third_future = await asyncio.wait_for(third, timeout=1.0)
        await third_future


async def test_backpressure_rejects_no_submission() -> None:
    """Once the slot frees, the waiting submission goes through."""
    release = asyncio.Event()

    async def job() -> int:
        await release.wait()
        return 1

    async with WorkerPool(max_workers=1, max_pending=1) as pool:
        first = await pool.submit(job())
        blocked = asyncio.ensure_future(pool.submit(job()))
        await asyncio.sleep(0.01)
        assert not blocked.done()
        release.set()
        await first
        second = await asyncio.wait_for(blocked, timeout=1.0)
        assert await second == 1


# ------------------------------------------------------------------ cancellation
async def test_pool_cancel_stops_running_and_queued_jobs() -> None:
    started = asyncio.Event()

    async def slow() -> None:
        started.set()
        await asyncio.sleep(10)

    async def never_runs() -> None:
        raise AssertionError("queued job must not start after cancel")

    pool = WorkerPool(max_workers=1)
    running = await pool.submit(slow())
    queued = await pool.submit(never_runs())
    await asyncio.wait_for(started.wait(), timeout=1.0)
    pool.cancel("operator aborted")
    await pool.shutdown(cancel=True)

    assert running.cancelled() or isinstance(running.exception(), asyncio.CancelledError)
    assert queued.cancelled()
    stats = pool.stats()
    assert stats["cancelled"] == 2
    assert stats["pending"] == 0


async def test_submit_after_cancel_raises() -> None:
    pool = WorkerPool(max_workers=1)
    pool.cancel()
    with pytest.raises((asyncio.CancelledError, WorkerPoolError)):
        await pool.submit(asyncio.sleep(0))
    await pool.shutdown(cancel=True)


async def test_submit_after_shutdown_raises() -> None:
    pool = WorkerPool(max_workers=1)
    await pool.shutdown()
    with pytest.raises(WorkerPoolError):
        await pool.submit(asyncio.sleep(0))


async def test_shared_token_cancels_pool_work() -> None:
    token = CancellationToken()
    started = asyncio.Event()

    async def slow() -> None:
        started.set()
        await asyncio.sleep(10)

    async with WorkerPool(max_workers=1, cancel_token=token) as pool:
        future = await pool.submit(slow())
        await asyncio.wait_for(started.wait(), timeout=1.0)
        token.cancel("TUI monitor")
        pool.cancel()
        with pytest.raises(asyncio.CancelledError):
            await future


async def test_context_exit_cancels_on_exception() -> None:
    started = asyncio.Event()

    async def slow() -> None:
        started.set()
        await asyncio.sleep(10)

    pool = WorkerPool(max_workers=1)
    with pytest.raises(RuntimeError):
        async with pool:
            await pool.submit(slow())
            await asyncio.wait_for(started.wait(), timeout=1.0)
            raise RuntimeError("body failed")
    assert pool.open_tasks == 0
    assert pool.stats()["pending"] == 0


async def test_join_waits_for_all_work() -> None:
    done: list[int] = []

    async def job(value: int) -> None:
        await asyncio.sleep(0)
        done.append(value)

    async with WorkerPool(max_workers=3) as pool:
        for value in range(10):
            await pool.submit(job(value))
        await pool.join()
        assert sorted(done) == list(range(10))


async def test_invalid_limits_rejected() -> None:
    with pytest.raises(ValueError):
        WorkerPool(max_workers=0)
    with pytest.raises(ValueError):
        WorkerPool(max_workers=1, max_pending=-1)
