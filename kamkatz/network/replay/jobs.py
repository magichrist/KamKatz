"""Persisted replay job records and their audit trail.

Jobs are stored as private (``0600``) JSON inside ``0700`` directories and
replaced atomically.  Every state change is validated against
:data:`~kamkatz.network.replay.models.REPLAY_TRANSITIONS` before it is saved.

When an :class:`~kamkatz.app.audit.AuditLog` is supplied, every recorded
replay action carries the capture hash, profile, interface, parameters,
operator, timestamps and outcome - the audit record never depends on the
caller remembering to include them.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from kamkatz.app.audit import AuditDecision, AuditEvent, AuditLog
from kamkatz.scope.models import ActionClass
from kamkatz.storage.io import read_json_document, write_private_json

from .models import (
    ReplayJob,
    ReplayJobError,
    ReplayMetrics,
    ReplayMode,
    ReplayState,
    ReplayTransition,
    can_transition,
    utc_now,
)

__all__ = [
    "ReplayJobStore",
    "audit_replay_operation",
    "new_replay_job_id",
    "record_replay_audit",
]


def new_replay_job_id(mode: ReplayMode) -> str:
    """Opaque, filename-safe id: ``replay-<UTC>-<random>``."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"replay-{stamp}-{uuid.uuid4().hex[:8]}"


class ReplayJobStore:
    """File-backed registry of replay jobs under ``root``."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self._jobs_dir = self.root / "jobs"

    @property
    def jobs_dir(self) -> Path:
        """Directory holding one JSON document per job."""
        return self._jobs_dir

    def path_for(self, job_id: str) -> Path:
        """Resolve a job document path; invalid ids never touch the filesystem."""
        probe = ReplayJob(job_id=job_id, mode=ReplayMode.RAW_NETWORK, source_capture_hash="0" * 64)
        return self._jobs_dir / f"{probe.job_id}.json"

    def save(self, job: ReplayJob) -> Path:
        """Atomically persist ``job``."""
        if not isinstance(job, ReplayJob):
            raise ReplayJobError("only ReplayJob values can be saved")
        return write_private_json(self.path_for(job.job_id), job.to_dict())

    def create(self, job: ReplayJob) -> ReplayJob:
        """Persist a brand-new job, refusing to overwrite an existing record."""
        if self.path_for(job.job_id).exists():
            raise ReplayJobError(f"replay job already exists: {job.job_id}")
        if not job.history:
            job = replace(
                job,
                history=(ReplayTransition(job.state, job.updated_at, "created"),),
            )
        self.save(job)
        return job

    def get(self, job_id: str) -> ReplayJob:
        """Load one job record."""
        path = self.path_for(job_id)
        if not path.is_file():
            raise ReplayJobError(f"unknown replay job: {job_id!r}")
        try:
            return ReplayJob.from_dict(read_json_document(path))
        except (OSError, ValueError, ReplayJobError) as exc:
            raise ReplayJobError(f"invalid replay job record {path}: {exc}") from exc

    def list(self) -> list[ReplayJob]:
        """Every stored job, oldest first."""
        if not self._jobs_dir.is_dir():
            return []
        jobs: list[ReplayJob] = []
        for path in sorted(self._jobs_dir.glob("*.json")):
            try:
                jobs.append(ReplayJob.from_dict(read_json_document(path)))
            except (OSError, ValueError, ReplayJobError) as exc:
                raise ReplayJobError(f"invalid replay job record {path}: {exc}") from exc
        return sorted(jobs, key=lambda job: (job.created_at, job.job_id))

    def transition(
        self,
        job_id: str,
        state: ReplayState,
        *,
        note: str = "",
        metrics: ReplayMetrics | None = None,
        errors: tuple[str, ...] | None = None,
        report_path: str | None = None,
        params: Mapping[str, Any] | None = None,
    ) -> ReplayJob:
        """Apply one validated state change and persist it."""
        job = self.get(job_id)
        target = ReplayState(state)
        if target is job.state:
            return job
        if not can_transition(job.state, target):
            raise ReplayJobError(
                f"illegal replay transition: {job.state.value} -> {target.value}"
            )
        now = utc_now()
        updated = replace(
            job,
            state=target,
            updated_at=now,
            started_at=now if target is ReplayState.RUNNING and job.started_at is None else job.started_at,
            ended_at=now if target.terminal else job.ended_at,
            metrics=job.metrics if metrics is None else metrics,
            errors=job.errors if errors is None else tuple(errors),
            report_path=job.report_path if report_path is None else report_path,
            params=job.params if params is None else {**job.params, **params},
            history=(*job.history, ReplayTransition(target, now, note)),
        )
        self.save(updated)
        return updated


def record_replay_audit(
    audit: AuditLog | None,
    *,
    job: ReplayJob,
    action: str,
    outcome: str,
    target: str = "",
    interface: str = "",
    decision: AuditDecision | str = AuditDecision.ALLOW,
    parameters: Mapping[str, Any] | None = None,
) -> AuditEvent | None:
    """Append one replay action to ``audit`` with the full required context.

    Returns ``None`` when no audit log is supplied.  The action class is the
    transmit-capable EXTERNAL_NETWORK only for raw network replay jobs.
    """
    if audit is None:
        return None
    if not isinstance(job, ReplayJob):
        raise ReplayJobError("audit records require a ReplayJob")
    merged_params = {**dict(job.params), **dict(parameters or {})}
    metadata: dict[str, Any] = {
        "action": action,
        "capture_sha256": job.source_capture_hash,
        "profile": job.profile_id,
        "interface": interface,
        "parameters": merged_params,
        "operator": job.operator,
        "created_at": job.created_at,
        "started_at": job.started_at,
        "ended_at": job.ended_at,
        "recorded_at": utc_now(),
        "outcome": outcome,
        "state": job.state.value,
        "metrics": job.metrics.to_dict(),
    }
    action_class = (
        ActionClass.EXTERNAL_NETWORK
        if job.mode is ReplayMode.RAW_NETWORK
        else ActionClass.PASSIVE
    )
    return audit.record(
        run_id=job.job_id,
        operator=job.operator,
        profile=job.profile_id,
        action_class=action_class,
        target=target,
        decision=decision,
        reason=outcome,
        metadata=metadata,
    )


def audit_replay_operation(
    audit: AuditLog | None,
    *,
    mode: ReplayMode,
    action: str,
    outcome: str,
    source_capture_hash: str = "",
    profile_id: str = "",
    operator: str = "",
    target: str = "",
    interface: str = "",
    decision: AuditDecision | str = AuditDecision.ALLOW,
    parameters: Mapping[str, Any] | None = None,
) -> AuditEvent | None:
    """Audit a replay operation that has no persisted job record.

    Offline analysis and semantic simulator replay do not create job files, but
    every replay operation must still leave an audit trail.  This builds a
    transient in-memory :class:`ReplayJob` (never saved) and records it, so the
    same required context - capture hash, profile, operator, parameters and
    outcome - is attached as for a persisted raw-network job.  Returns ``None``
    when no audit log is supplied.
    """
    if audit is None:
        return None
    job = ReplayJob(
        job_id=new_replay_job_id(mode),
        mode=mode,
        source_capture_hash=source_capture_hash,
        profile_id=profile_id,
        operator=operator,
        state=ReplayState.RUNNING,
        params={},
    )
    return record_replay_audit(
        audit,
        job=job,
        action=action,
        outcome=outcome,
        target=target,
        interface=interface,
        decision=decision,
        parameters=parameters,
    )
