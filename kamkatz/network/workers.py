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
import math
import os
import shutil
import signal
import tempfile
import time
from collections import deque
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeVar

__all__ = [
    "DEFAULT_ENV_ALLOWLIST",
    "CancellationToken",
    "FairScheduler",
    "SubprocessDenied",
    "SubprocessResult",
    "WorkerPool",
    "WorkerPoolError",
    "WorkerStats",
    "build_environment",
    "run_hardened",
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


# ---------------------------------------------------------------------------
# Hardened subprocess execution
# ---------------------------------------------------------------------------
#
# Every external tool invocation should go through :func:`run_hardened`:
#
# * argv arrays only - there is no ``shell`` parameter at all;
# * the executable is resolved to an absolute path before spawning;
# * the central :class:`~kamkatz.network.policy.NetworkPolicy` must authorize
#   the target/action class *before* the process is started (fail closed);
# * the environment is an allowlist, never the whole inherited environment;
# * a dedicated working directory, a wall-clock timeout and bounded
#   stdout/stderr are enforced;
# * secrets are redacted from the recorded command and output;
# * the child runs in its own process group and the whole group is killed on
#   timeout or cancellation.

#: Environment variables that are safe to pass through by default.  The whole
#: environment is never inherited: an operator's tokens must not leak to a tool.
DEFAULT_ENV_ALLOWLIST: tuple[str, ...] = (
    "PATH",
    "HOME",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "SYSTEMROOT",
    "WINDIR",
    "USERPROFILE",
    "PATHEXT",
    "COMSPEC",
)

#: argv flags whose following value is a secret and must never be recorded.
_SECRET_FLAGS = frozenset(
    {
        "-p",
        "--auth",
        "--api-key",
        "--apikey",
        "--credential",
        "--pass",
        "--passwd",
        "--password",
        "--private-key",
        "--secret",
        "--token",
    }
)


class SubprocessDenied(WorkerPoolError):
    """A subprocess was refused before it was started.

    ``decision`` carries the structured policy decision when one is available.
    """

    def __init__(self, reason: str, decision: Any = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.decision = decision


@dataclass(frozen=True, slots=True)
class SubprocessResult:
    """The bounded, redacted outcome of one hardened subprocess run."""

    argv: tuple[str, ...]
    returncode: int | None
    stdout: str
    stderr: str
    timed_out: bool
    truncated: bool
    duration: float

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out

    def to_dict(self) -> dict[str, Any]:
        return {
            "argv": list(self.argv),
            "returncode": self.returncode,
            "timed_out": self.timed_out,
            "truncated": self.truncated,
            "duration": self.duration,
            "ok": self.ok,
            # Output is already redacted/size-bounded; never include the env.
            "stdout": self.stdout,
            "stderr": self.stderr,
        }


def build_environment(
    allowlist: Sequence[str] = DEFAULT_ENV_ALLOWLIST,
    *,
    source: Mapping[str, str] | None = None,
    overrides: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return a minimal environment containing only allowlisted variables.

    ``source`` defaults to :data:`os.environ`; ``overrides`` are applied last
    and must be plain string pairs.
    """
    base = os.environ if source is None else source
    env = {key: str(base[key]) for key in allowlist if key in base}
    for key, value in (overrides or {}).items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise ValueError("environment overrides must be string pairs")
        env[key] = value
    return env


def _validate_argv(argv: Sequence[str]) -> list[str]:
    if isinstance(argv, (str, bytes)):
        raise ValueError("argv must be a sequence of arguments, not a string")
    items = list(argv)
    if not items:
        raise ValueError("argv must not be empty")
    for item in items:
        if not isinstance(item, str) or not item or "\x00" in item:
            raise ValueError("argv entries must be non-empty strings without NUL")
    return items


def _resolve_executable(name: str) -> str:
    resolved = shutil.which(name)
    if resolved:
        return resolved
    candidate = Path(name)
    if candidate.is_file():
        return str(candidate.resolve())
    raise FileNotFoundError(f"executable not found: {name!r}")


def _sanitize_argv(argv: Sequence[str], redactor: Any) -> tuple[str, ...]:
    """Redact secrets from a command line before it is ever recorded."""
    from ..evidence.redaction import REDACTED

    sanitized: list[str] = []
    mask_next = False
    for item in argv:
        if mask_next:
            sanitized.append(REDACTED)
            mask_next = False
            continue
        if item in _SECRET_FLAGS:
            sanitized.append(item)
            mask_next = True
            continue
        if "=" in item:
            flag, _, _value = item.partition("=")
            if flag in _SECRET_FLAGS:
                sanitized.append(f"{flag}={REDACTED}")
                continue
        sanitized.append(redactor.redact_text(item))
    return tuple(sanitized)


async def _read_bounded(
    stream: asyncio.StreamReader, cap: int
) -> tuple[bytes, bool]:
    """Read a stream to EOF but retain at most ``cap`` bytes.

    The stream is always fully drained - stopping early would fill the pipe and
    block the child - while memory stays bounded by ``cap``.
    """
    chunks: list[bytes] = []
    total = 0
    truncated = False
    while True:
        chunk = await stream.read(8192)
        if not chunk:
            break
        if total < cap:
            take = chunk[: cap - total]
            chunks.append(take)
            total += len(take)
            if len(take) < len(chunk):
                truncated = True
        else:
            truncated = True
    return b"".join(chunks), truncated


async def _kill_process_group(process: asyncio.subprocess.Process, *, graceful: bool) -> None:
    """Kill the child's whole process group (not just the leader)."""
    if process.returncode is not None:
        return
    if hasattr(os, "killpg"):
        try:
            pgid: int | None = os.getpgid(process.pid)
        except (ProcessLookupError, OSError):
            pgid = None
        if pgid is not None:
            signals = (
                ((signal.SIGTERM, 0.2), (signal.SIGKILL, 0.0))
                if graceful
                else ((signal.SIGKILL, 0.0),)
            )
            for sig, pause in signals:
                with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
                    os.killpg(pgid, sig)
                if pause:
                    await asyncio.sleep(pause)
                if process.returncode is not None:
                    return
            return
    with contextlib.suppress(ProcessLookupError, OSError):
        process.kill()


async def run_hardened(
    argv: Sequence[str],
    *,
    policy: Any,
    target: str,
    action_class: Any,
    port: int | None = None,
    protocol: str | None = None,
    cwd: str | Path | None = None,
    env_allowlist: Sequence[str] = DEFAULT_ENV_ALLOWLIST,
    env_overrides: Mapping[str, str] | None = None,
    timeout: float = 30.0,
    max_output_bytes: int = 65536,
    stdin_data: bytes | None = None,
    cancel_token: CancellationToken | None = None,
    redactor: Any = None,
    secrets: Iterable[str] = (),
) -> SubprocessResult:
    """Run one external tool under every subprocess safeguard.

    The process is started only after ``policy`` authorizes ``target`` for
    ``action_class``.  A missing or malformed policy denies the request (fail
    closed) with :class:`SubprocessDenied`.  The returned command and output are
    redacted; the environment is never returned or logged.
    """
    from ..evidence.redaction import Redactor
    from .policy import PolicyDenied

    resolved = _validate_argv(argv)
    if (
        policy is None
        or not callable(getattr(policy, "authorize", None))
        or not callable(getattr(policy, "guard", None))
    ):
        raise SubprocessDenied("no network policy supplied")
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ValueError("timeout must be a positive finite number")
    if isinstance(max_output_bytes, bool) or not isinstance(max_output_bytes, int) or max_output_bytes < 1:
        raise ValueError("max_output_bytes must be a positive integer")
    if cancel_token is not None:
        cancel_token.raise_if_cancelled()

    redaction = redactor if redactor is not None else Redactor()
    for secret in secrets:
        redaction.add_secret(secret)

    try:
        decision = policy.authorize(
            target, action_class, protocol=protocol, port=port
        )
    except Exception:
        raise SubprocessDenied("authorization error") from None
    if not getattr(decision, "allowed", False):
        reason = getattr(decision, "reason", "denied")
        raise SubprocessDenied(f"subprocess denied: {reason}", decision)

    executable = _resolve_executable(resolved[0])
    command = [executable, *resolved[1:]]
    environment = build_environment(env_allowlist, overrides=env_overrides)
    recorded_argv = _sanitize_argv(command, redaction)

    workdir: str
    created_dir = False
    if cwd is None:
        workdir = tempfile.mkdtemp(prefix="kamkatz-subprocess-")
        created_dir = True
    else:
        workdir = str(cwd)
        Path(workdir).mkdir(parents=True, exist_ok=True, mode=0o700)

    started = time.monotonic()
    try:
        try:
            async with policy.guard(target, action_class, protocol=protocol, port=port):
                spawn_kwargs: dict[str, Any] = {
                    "stdin": (
                        asyncio.subprocess.PIPE
                        if stdin_data is not None
                        else asyncio.subprocess.DEVNULL
                    ),
                    "stdout": asyncio.subprocess.PIPE,
                    "stderr": asyncio.subprocess.PIPE,
                    "cwd": workdir,
                    "env": environment,
                }
                if os.name == "posix":
                    # Own session/process group so the whole tree can be killed.
                    spawn_kwargs["start_new_session"] = True
                process = await asyncio.create_subprocess_exec(*command, **spawn_kwargs)
                out_task = asyncio.create_task(
                    _read_bounded(process.stdout, max_output_bytes)
                )
                err_task = asyncio.create_task(
                    _read_bounded(process.stderr, max_output_bytes)
                )
                timed_out = False
                try:
                    if stdin_data is not None:
                        try:
                            process.stdin.write(stdin_data)
                            await process.stdin.drain()
                        except (BrokenPipeError, ConnectionResetError, OSError):
                            pass  # the child exited before reading all its input
                        finally:
                            with contextlib.suppress(Exception):
                                process.stdin.close()
                    try:
                        await asyncio.wait_for(process.wait(), timeout)
                    except asyncio.TimeoutError:
                        timed_out = True
                        await _kill_process_group(process, graceful=True)
                        with contextlib.suppress(asyncio.TimeoutError):
                            await asyncio.wait_for(process.wait(), 5.0)
                    stdout_bytes, out_truncated = await out_task
                    stderr_bytes, err_truncated = await err_task
                except asyncio.CancelledError:
                    await _kill_process_group(process, graceful=False)
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await asyncio.shield(process.wait())
                    for task in (out_task, err_task):
                        task.cancel()
                    with contextlib.suppress(asyncio.CancelledError, Exception):
                        await asyncio.gather(out_task, err_task, return_exceptions=True)
                    raise
        except PolicyDenied as exc:
            raise SubprocessDenied(
                f"subprocess denied: {exc.reason}", getattr(exc, "decision", None)
            ) from None
    finally:
        if created_dir:
            shutil.rmtree(workdir, ignore_errors=True)

    stdout_text = redaction.redact_text(
        stdout_bytes.decode("utf-8", errors="replace")
    )
    stderr_text = redaction.redact_text(
        stderr_bytes.decode("utf-8", errors="replace")
    )
    return SubprocessResult(
        argv=recorded_argv,
        returncode=process.returncode,
        stdout=stdout_text,
        stderr=stderr_text,
        timed_out=timed_out,
        truncated=out_truncated or err_truncated,
        duration=time.monotonic() - started,
    )
