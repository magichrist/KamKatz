"""Resource profiling for long scans on real operator machines.

Records peak/current RSS, open file descriptors, asyncio task count and CPU
time while a scan runs, then writes a JSON profile next to the run reports.
Standard library only: ``resource``, ``/proc`` (Linux), ``/dev/fd`` or ``lsof``
(macOS/BSD fallback) and ``asyncio``.

Importing this module performs no I/O.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import resource
import subprocess
import sys
import time
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

__all__ = [
    "ResourceProfiler",
    "ResourceSample",
    "profile_scan",
]


def _peak_rss_bytes() -> int:
    """Peak RSS of this process; ``ru_maxrss`` is KiB on Linux and bytes on macOS."""
    usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return int(usage) if sys.platform == "darwin" else int(usage) * 1024


def _current_rss_bytes() -> int:
    """Current RSS from /proc when available, else the getrusage peak."""
    try:
        with open("/proc/self/statm", encoding="ascii") as handle:
            pages = int(handle.read().split()[1])
        return pages * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, IndexError, AttributeError):
        return _peak_rss_bytes()


def _open_fds() -> int:
    """Open file descriptors: /proc on Linux, /dev/fd on macOS/BSD, else lsof.

    Returns ``-1`` when the count cannot be determined - an unknown value is
    reported honestly rather than guessed.
    """
    for proc_path in ("/proc/self/fd", "/dev/fd"):
        try:
            return len(os.listdir(proc_path))
        except OSError:
            continue
    try:
        completed = subprocess.run(
            ["lsof", "-p", str(os.getpid())],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return -1
    if completed.returncode != 0:
        return -1
    return max(0, len(completed.stdout.splitlines()) - 1)


def _task_count() -> int:
    """Tasks on the running loop (0 when called outside asyncio)."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return 0
    return len(asyncio.all_tasks(loop))


@dataclass(frozen=True, slots=True)
class ResourceSample:
    """One point-in-time measurement of the process resources in use."""

    timestamp: float
    rss_bytes: int
    open_fds: int
    task_count: int
    cpu_time: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": round(self.timestamp, 4),
            "rss_bytes": self.rss_bytes,
            "open_fds": self.open_fds,
            "task_count": self.task_count,
            "cpu_time": round(self.cpu_time, 4),
        }


def _mean(values: list[int | float]) -> float:
    return round(sum(values) / len(values), 2) if values else 0.0


@dataclass
class ResourceProfiler:
    """Collects :class:`ResourceSample` rows and summarizes them.

    Inject ``clock``/``cpu_clock`` in tests so samples are deterministic.
    """

    clock: Callable[[], float] = time.time
    cpu_clock: Callable[[], float] = time.process_time
    samples: list[ResourceSample] = field(default_factory=list)

    def sample(self) -> ResourceSample:
        """Take one measurement and append it to :attr:`samples`."""
        row = ResourceSample(
            timestamp=float(self.clock()),
            rss_bytes=_current_rss_bytes(),
            open_fds=_open_fds(),
            task_count=_task_count(),
            cpu_time=float(self.cpu_clock()),
        )
        self.samples.append(row)
        return row

    def report(self) -> dict[str, Any]:
        """Peak/mean summary of every sample taken so far."""
        count = len(self.samples)
        if not count:
            return {
                "sample_count": 0,
                "duration_seconds": 0.0,
                "rss_peak_bytes": 0,
                "rss_mean_bytes": 0.0,
                "open_fds_peak": 0,
                "open_fds_mean": 0.0,
                "task_count_peak": 0,
                "cpu_seconds": 0.0,
            }
        rss = [s.rss_bytes for s in self.samples if s.rss_bytes >= 0]
        fds = [s.open_fds for s in self.samples if s.open_fds >= 0]
        cpu = [s.cpu_time for s in self.samples]
        return {
            "sample_count": count,
            "duration_seconds": round(
                max(0.0, self.samples[-1].timestamp - self.samples[0].timestamp), 4
            ),
            "rss_peak_bytes": max(rss) if rss else 0,
            "rss_mean_bytes": _mean(rss),
            "open_fds_peak": max(fds) if fds else -1,
            "open_fds_mean": _mean(fds),
            "task_count_peak": max(s.task_count for s in self.samples),
            "cpu_seconds": round(max(cpu) - min(cpu), 4) if cpu else 0.0,
        }

    def to_dict(self) -> dict[str, Any]:
        """Full machine-readable profile: summary plus every raw sample."""
        return {
            "tool": "kamkatz",
            "kind": "resource-profile",
            "report": self.report(),
            "samples": [s.to_dict() for s in self.samples],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def write(self, path: str | Path) -> Path:
        """Write the JSON profile to ``path`` and return it."""
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(self.to_json() + "\n", encoding="utf-8")
        return out


@asynccontextmanager
async def profile_scan(
    out: str | Path | None = None,
    *,
    interval: float = 0.5,
    profiler: ResourceProfiler | None = None,
) -> AsyncIterator[ResourceProfiler]:
    """Record resource samples while a scan runs, writing JSON on exit.

    A background sampler takes one sample per ``interval`` seconds (plus one at
    entry and exit).  The profile is written even when the body is cancelled, so
    an aborted run still leaves evidence of what it was using.
    """
    if interval <= 0:
        raise ValueError("interval must be positive")
    prof = profiler if profiler is not None else ResourceProfiler()
    stop = asyncio.Event()

    async def sampler() -> None:
        while not stop.is_set():
            prof.sample()
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(stop.wait(), timeout=interval)

    prof.sample()
    task = asyncio.create_task(sampler(), name="kamkatz-resource-sampler")
    try:
        yield prof
    finally:
        stop.set()
        task.cancel()
        try:
            await asyncio.gather(task, return_exceptions=True)
        finally:
            prof.sample()
            if out is not None:
                prof.write(out)
