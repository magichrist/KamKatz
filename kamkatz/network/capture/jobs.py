"""Persistent capture jobs and their explicit nine-state machine.

Every transition is validated against :data:`TRANSITIONS`, appended to the
job's history and written to disk atomically (``0600`` in a ``0700``
directory) before the caller proceeds.  A crash therefore leaves an honest
record, and :meth:`CaptureJobManager.recover_incomplete` marks jobs that were
RUNNING/STOPPING when the process died as INTERRUPTED instead of silently
presenting them as complete.

The manager is thread-safe: one re-entrant lock guards the in-memory cache and
every file operation.
"""

from __future__ import annotations

import re
import threading
import uuid
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from kamkatz.storage.io import read_json_document, write_private_json

from .models import (
    CaptureJobError,
    CaptureLimitError,
    CaptureSource,
    CaptureStatus,
    utc_now,
)

__all__ = [
    "ACTIVE_STATUSES",
    "TERMINAL_STATUSES",
    "TRANSITIONS",
    "CaptureJob",
    "CaptureJobManager",
    "JobTransition",
    "can_transition",
]

_JOB_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

#: The complete legal transition table for all nine states.  Terminal states
#: map to an empty set: a finished job is never reopened.
TRANSITIONS: dict[CaptureStatus, frozenset[CaptureStatus]] = {
    CaptureStatus.PLANNED: frozenset(
        {CaptureStatus.PREFLIGHTED, CaptureStatus.FAILED, CaptureStatus.CANCELLED}
    ),
    CaptureStatus.PREFLIGHTED: frozenset(
        {CaptureStatus.RUNNING, CaptureStatus.FAILED, CaptureStatus.CANCELLED}
    ),
    CaptureStatus.RUNNING: frozenset(
        {
            CaptureStatus.STOPPING,
            CaptureStatus.FINALIZING,
            CaptureStatus.INTERRUPTED,
            CaptureStatus.FAILED,
        }
    ),
    CaptureStatus.STOPPING: frozenset(
        {CaptureStatus.FINALIZING, CaptureStatus.INTERRUPTED, CaptureStatus.FAILED}
    ),
    CaptureStatus.FINALIZING: frozenset(
        {CaptureStatus.COMPLETE, CaptureStatus.INTERRUPTED, CaptureStatus.FAILED}
    ),
    CaptureStatus.COMPLETE: frozenset(),
    CaptureStatus.INTERRUPTED: frozenset(),
    CaptureStatus.FAILED: frozenset(),
    CaptureStatus.CANCELLED: frozenset(),
}

#: States that count against ``max_concurrent``.
ACTIVE_STATUSES = frozenset(
    {
        CaptureStatus.PLANNED,
        CaptureStatus.PREFLIGHTED,
        CaptureStatus.RUNNING,
        CaptureStatus.STOPPING,
        CaptureStatus.FINALIZING,
    }
)
#: States a job can never leave.
TERMINAL_STATUSES = frozenset(
    {
        CaptureStatus.COMPLETE,
        CaptureStatus.INTERRUPTED,
        CaptureStatus.FAILED,
        CaptureStatus.CANCELLED,
    }
)

_UNSET = object()


def can_transition(current: CaptureStatus, new: CaptureStatus) -> bool:
    """Whether ``current -> new`` is legal (same-state moves are not)."""
    return new in TRANSITIONS[current]


@dataclass(frozen=True, slots=True)
class JobTransition:
    """One recorded state change."""

    status: CaptureStatus
    at: str
    note: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "status", CaptureStatus(self.status))
        if not self.at:
            raise CaptureJobError("transition timestamp must not be empty")

    def to_dict(self) -> dict[str, Any]:
        return {"status": self.status.value, "at": self.at, "note": self.note}

    @classmethod
    def from_dict(cls, data: Any) -> JobTransition:
        if not isinstance(data, dict):
            raise CaptureJobError("job transition must be a mapping")
        return cls(
            status=data.get("status", CaptureStatus.PLANNED.value),
            at=data.get("at", ""),
            note=data.get("note", ""),
        )


@dataclass(frozen=True, slots=True)
class CaptureJob:
    """One persisted capture job record."""

    capture_id: str
    status: CaptureStatus = CaptureStatus.PLANNED
    created_at: str = field(default_factory=utc_now)
    updated_at: str = field(default_factory=utc_now)
    backend: str = ""
    output_path: str = ""
    manifest_path: str = ""
    asset_ids: tuple[str, ...] = ()
    scope_id: str = ""
    source: CaptureSource | None = None
    started_at: str | None = None
    ended_at: str | None = None
    pid: int | None = None
    packet_count: int | None = None
    byte_count: int | None = None
    dropped_packets: int | None = None
    rotation_segments: tuple[str, ...] = ()
    error: str = ""
    history: tuple[JobTransition, ...] = ()

    def __post_init__(self) -> None:
        if not _JOB_ID_RE.fullmatch(self.capture_id or ""):
            raise CaptureJobError(f"invalid capture id: {self.capture_id!r}")
        object.__setattr__(self, "status", CaptureStatus(self.status))
        object.__setattr__(self, "asset_ids", tuple(self.asset_ids or ()))
        object.__setattr__(self, "rotation_segments", tuple(self.rotation_segments or ()))
        object.__setattr__(self, "history", tuple(self.history or ()))
        if self.source is not None and not isinstance(self.source, CaptureSource):
            raise CaptureJobError("job source must be a CaptureSource")

    @property
    def active(self) -> bool:
        return self.status in ACTIVE_STATUSES

    def to_dict(self) -> dict[str, Any]:
        return {
            "capture_id": self.capture_id,
            "status": self.status.value,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "backend": self.backend,
            "output_path": self.output_path,
            "manifest_path": self.manifest_path,
            "asset_ids": list(self.asset_ids),
            "scope_id": self.scope_id,
            "source": self.source.to_dict() if self.source is not None else None,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "pid": self.pid,
            "packet_count": self.packet_count,
            "byte_count": self.byte_count,
            "dropped_packets": self.dropped_packets,
            "rotation_segments": list(self.rotation_segments),
            "error": self.error,
            "history": [entry.to_dict() for entry in self.history],
        }

    @classmethod
    def from_dict(cls, data: Any) -> CaptureJob:
        if not isinstance(data, dict):
            raise CaptureJobError("capture job record must be a mapping")
        source_data = data.get("source")
        history_data = data.get("history", ())
        if not isinstance(history_data, (list, tuple)):
            raise CaptureJobError("job history must be a list")
        return cls(
            capture_id=data.get("capture_id", ""),
            status=data.get("status", CaptureStatus.PLANNED.value),
            created_at=data.get("created_at", utc_now()),
            updated_at=data.get("updated_at", utc_now()),
            backend=data.get("backend", ""),
            output_path=data.get("output_path", ""),
            manifest_path=data.get("manifest_path", ""),
            asset_ids=tuple(data.get("asset_ids", ())),
            scope_id=data.get("scope_id", ""),
            source=CaptureSource.from_dict(source_data) if source_data is not None else None,
            started_at=data.get("started_at"),
            ended_at=data.get("ended_at"),
            pid=data.get("pid"),
            packet_count=data.get("packet_count"),
            byte_count=data.get("byte_count"),
            dropped_packets=data.get("dropped_packets"),
            rotation_segments=tuple(data.get("rotation_segments", ())),
            error=data.get("error", ""),
            history=tuple(JobTransition.from_dict(item) for item in history_data),
        )


def _validate_counter(value: Any, label: str) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise CaptureJobError(f"{label} must be a non-negative integer or None")
    return value


class CaptureJobManager:
    """Thread-safe, file-backed registry of capture jobs."""

    def __init__(self, root: str | Path, *, max_concurrent: int = 4) -> None:
        if isinstance(max_concurrent, bool) or not isinstance(max_concurrent, int):
            raise ValueError("max_concurrent must be an integer")
        if max_concurrent < 1:
            raise ValueError("max_concurrent must be positive")
        self.root = Path(root)
        self._jobs_dir = self.root / "jobs"
        self._max_concurrent = max_concurrent
        self._lock = threading.RLock()
        self._cache: dict[str, CaptureJob] = {}

    @property
    def max_concurrent(self) -> int:
        return self._max_concurrent

    # ------------------------------------------------------------------ paths
    def _path(self, capture_id: str) -> Path:
        if not _JOB_ID_RE.fullmatch(capture_id or ""):
            raise CaptureJobError(f"invalid capture id: {capture_id!r}")
        return self._jobs_dir / f"{capture_id}.json"

    @staticmethod
    def new_capture_id() -> str:
        """Opaque, filename-safe id: ``cap-<UTC>-<random>``."""
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        return f"cap-{stamp}-{uuid.uuid4().hex[:8]}"

    # ------------------------------------------------------------------ records
    def create(
        self,
        *,
        capture_id: str | None = None,
        backend: str = "",
        output_path: str = "",
        manifest_path: str = "",
        source: CaptureSource | None = None,
        asset_ids: tuple[str, ...] = (),
        scope_id: str = "",
    ) -> CaptureJob:
        """Create and persist a PLANNED job, enforcing the concurrency cap."""
        with self._lock:
            identifier = capture_id or self.new_capture_id()
            path = self._path(identifier)
            if path.exists() or identifier in self._cache:
                raise CaptureJobError(f"capture job already exists: {identifier}")
            active = sum(1 for job in self._load_all() if job.active)
            if active >= self._max_concurrent:
                raise CaptureLimitError(
                    f"maximum concurrent capture jobs reached ({self._max_concurrent})"
                )
            now = utc_now()
            job = CaptureJob(
                capture_id=identifier,
                status=CaptureStatus.PLANNED,
                created_at=now,
                updated_at=now,
                backend=backend,
                output_path=output_path,
                manifest_path=manifest_path,
                asset_ids=asset_ids,
                scope_id=scope_id,
                source=source,
                history=(JobTransition(CaptureStatus.PLANNED, now, "created"),),
            )
            self._save(job)
            return job

    def get(self, capture_id: str) -> CaptureJob:
        """Load one job from the cache or disk."""
        with self._lock:
            cached = self._cache.get(capture_id)
            if cached is not None:
                return cached
            path = self._path(capture_id)
            if not path.is_file():
                raise CaptureJobError(f"unknown capture job: {capture_id!r}")
            try:
                job = CaptureJob.from_dict(read_json_document(path))
            except (OSError, ValueError, CaptureJobError) as exc:
                raise CaptureJobError(f"invalid capture job record {path}: {exc}") from exc
            self._cache[capture_id] = job
            return job

    def list(self) -> list[CaptureJob]:
        """All known jobs, oldest first."""
        with self._lock:
            return sorted(self._load_all(), key=lambda job: (job.created_at, job.capture_id))

    def transition(
        self,
        capture_id: str,
        status: CaptureStatus | str,
        *,
        note: str = "",
        error: str | None = None,
        pid: int | None = None,
    ) -> CaptureJob:
        """Apply a validated transition and persist it."""
        with self._lock:
            job = self.get(capture_id)
            target = CaptureStatus(status)
            if not can_transition(job.status, target):
                raise CaptureJobError(
                    f"illegal capture transition: {job.status.value} -> {target.value}"
                )
            now = utc_now()
            history = (*job.history, JobTransition(target, now, note))
            updated = replace(
                job,
                status=target,
                updated_at=now,
                history=history,
                error=job.error if error is None else error,
                pid=job.pid if pid is None else pid,
                started_at=(
                    now
                    if target is CaptureStatus.RUNNING and job.started_at is None
                    else job.started_at
                ),
                ended_at=now if target.terminal else job.ended_at,
            )
            self._save(updated)
            return updated

    def update_counters(
        self,
        capture_id: str,
        *,
        packet_count: Any = _UNSET,
        byte_count: Any = _UNSET,
        dropped_packets: Any = _UNSET,
        rotation_segments: Any = _UNSET,
    ) -> CaptureJob:
        """Merge backend counters into a job; ``None`` means "unavailable"."""
        with self._lock:
            job = self.get(capture_id)
            updated = replace(
                job,
                updated_at=utc_now(),
                packet_count=(
                    job.packet_count
                    if packet_count is _UNSET
                    else _validate_counter(packet_count, "packet_count")
                ),
                byte_count=(
                    job.byte_count
                    if byte_count is _UNSET
                    else _validate_counter(byte_count, "byte_count")
                ),
                dropped_packets=(
                    job.dropped_packets
                    if dropped_packets is _UNSET
                    else _validate_counter(dropped_packets, "dropped_packets")
                ),
                rotation_segments=(
                    job.rotation_segments
                    if rotation_segments is _UNSET
                    else tuple(rotation_segments or ())
                ),
            )
            self._save(updated)
            return updated

    def stop(self, capture_id: str) -> CaptureJob:
        """Request stop: RUNNING -> STOPPING, or cancel a not-yet-started job."""
        with self._lock:
            job = self.get(capture_id)
            if job.status is CaptureStatus.RUNNING:
                return self.transition(capture_id, CaptureStatus.STOPPING, note="stop requested")
            if job.status is CaptureStatus.STOPPING:
                return job
            if job.status in (CaptureStatus.PLANNED, CaptureStatus.PREFLIGHTED):
                return self.transition(
                    capture_id, CaptureStatus.CANCELLED, note="cancelled before start"
                )
            raise CaptureJobError(f"cannot stop a job in state {job.status.value}")

    def recover_incomplete(self) -> list[CaptureJob]:
        """Mark crash-orphaned RUNNING/STOPPING jobs as INTERRUPTED."""
        with self._lock:
            recovered: list[CaptureJob] = []
            for job in self._load_all():
                if job.status in (CaptureStatus.RUNNING, CaptureStatus.STOPPING):
                    recovered.append(
                        self.transition(
                            job.capture_id,
                            CaptureStatus.INTERRUPTED,
                            note="recovered after crash: no live backend",
                            error="capture was interrupted and recovered",
                        )
                    )
            return recovered

    # ------------------------------------------------------------------ helpers
    def _save(self, job: CaptureJob) -> None:
        write_private_json(self._path(job.capture_id), job.to_dict())
        self._cache[job.capture_id] = job

    def _load_all(self) -> list[CaptureJob]:
        if not self._jobs_dir.is_dir():
            return []
        jobs: list[CaptureJob] = []
        for path in sorted(self._jobs_dir.glob("*.json")):
            try:
                job = CaptureJob.from_dict(read_json_document(path))
            except (OSError, ValueError, CaptureJobError) as exc:
                raise CaptureJobError(f"invalid capture job record {path}: {exc}") from exc
            self._cache[job.capture_id] = job
            jobs.append(job)
        return jobs
