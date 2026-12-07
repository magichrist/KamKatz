"""Persistent, immutable run records for KAMKATZ assessments.

The store keeps one record per run in an append-only journal and exposes a
deterministic diff between any two runs.  Records are frozen after
finalization and files are private to the operator.
"""

from __future__ import annotations

from .database import (
    DEFAULT_RUN_STORE,
    RUN_SCHEMA_VERSION,
    RUN_STATUSES,
    TERMINAL_RUN_STATUSES,
    RunConflictError,
    RunDiff,
    RunImmutableError,
    RunRecord,
    RunResult,
    RunStatus,
    RunStore,
    RunStoreError,
    RunStoreIntegrityError,
    RunValidationError,
)

__all__ = [
    "DEFAULT_RUN_STORE",
    "RUN_SCHEMA_VERSION",
    "RUN_STATUSES",
    "TERMINAL_RUN_STATUSES",
    "RunConflictError",
    "RunDiff",
    "RunImmutableError",
    "RunRecord",
    "RunResult",
    "RunStatus",
    "RunStore",
    "RunStoreError",
    "RunStoreIntegrityError",
    "RunValidationError",
]
