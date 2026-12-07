"""Immutable run records backed by an append-only JSON journal.

One assessment produces exactly one run record.  While the assessment runs the
record is mutable-by-replacement; :meth:`RunStore.finalize` freezes it, and any
later attempt to finalize again is rejected.  The journal keeps every version,
the per-run snapshot is convenience for humans and tools, and both are written
with ``0600`` permissions inside a ``0700`` directory.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import threading
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from typing import Any

__all__ = [
    "DEFAULT_RUN_STORE",
    "RUN_SCHEMA_VERSION",
    "RUN_STATUSES",
    "TERMINAL_RUN_STATUSES",
    "RunDiff",
    "RunRecord",
    "RunResult",
    "RunStatus",
    "RunStore",
    "utc_now",
]

#: Version of the run record format implemented by this module.
RUN_SCHEMA_VERSION = "1.0"
#: Default store location for the CLI.
DEFAULT_RUN_STORE = Path(".kamkatz-runs")
#: Name of the append-only event journal inside a store.
JOURNAL_NAME = "journal.jsonl"
#: Sub-directory holding one snapshot per run.
RUNS_DIR = "runs"

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class RunStatus(str, Enum):
    """Lifecycle of one assessment run."""

    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


RUN_STATUSES: tuple[str, ...] = tuple(status.value for status in RunStatus)
TERMINAL_RUN_STATUSES: frozenset[str] = frozenset(RUN_STATUSES) - {RunStatus.RUNNING.value}


class RunStoreError(ValueError):
    """Base error for invalid run data or operations."""


class RunValidationError(RunStoreError):
    """A run record or result cannot be constructed from the supplied values."""


class RunConflictError(RunStoreError):
    """A run id already exists in the store."""


class RunImmutableError(RunStoreError):
    """A finalized run record cannot be changed again."""


class RunStoreIntegrityError(RunStoreError):
    """The journal or a snapshot on disk is inconsistent or corrupt."""


def utc_now() -> str:
    """Current UTC time as an ISO-8601 string (``Z`` suffix, second precision)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _require_text(value: Any, label: str, *, allow_empty: bool = True) -> str:
    if not isinstance(value, str):
        raise RunValidationError(f"{label} must be a string")
    if not allow_empty and not value.strip():
        raise RunValidationError(f"{label} must not be empty")
    return value


def _normalize_status(value: Any) -> str:
    if isinstance(value, RunStatus):
        return value.value
    if not isinstance(value, str):
        raise RunValidationError("status must be a string")
    normalized = value.strip().lower()
    if normalized not in RUN_STATUSES:
        raise RunValidationError(f"unknown run status {value!r}; expected one of {RUN_STATUSES}")
    return normalized


def _normalize_ids(values: Any, label: str) -> tuple[str, ...]:
    if values is None:
        return ()
    if isinstance(values, str):
        values = (values,)
    try:
        items = list(values)
    except TypeError as exc:
        raise RunValidationError(f"{label} must be a sequence of strings") from exc
    seen: dict[str, None] = {}
    for item in items:
        if not isinstance(item, str) or not item:
            raise RunValidationError(f"{label} entries must be non-empty strings")
        seen.setdefault(item, None)
    return tuple(seen)


def _jsonable(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted((_jsonable(item) for item in value), key=str)
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    return str(value)


@dataclass(frozen=True, slots=True, kw_only=True)
class RunRecord:
    """Provenance and outcome of one assessment.

    Frozen by construction and additionally guarded by the store: once a run is
    finalized, :meth:`RunStore.finalize` refuses to write another version.
    """

    run_id: str
    schema_version: str = RUN_SCHEMA_VERSION
    started_at: str = field(default_factory=utc_now)
    finished_at: str = ""
    operator: str = ""
    label: str = ""
    scope_id: str = ""
    profile: str = ""
    tool_version: str = ""
    data_set_version: str = ""
    probe_ids: tuple[str, ...] = ()
    evidence_ids: tuple[str, ...] = ()
    findings_summary: Mapping[str, Any] = field(default_factory=dict)
    config_hash: str = ""
    status: str = RunStatus.RUNNING.value

    def __post_init__(self) -> None:
        _require_text(self.run_id, "run_id", allow_empty=False)
        if not _SAFE_ID_RE.fullmatch(self.run_id):
            raise RunValidationError(f"run_id {self.run_id!r} must match {_SAFE_ID_RE.pattern}")
        _require_text(self.schema_version, "schema_version", allow_empty=False)
        _require_text(self.started_at, "started_at", allow_empty=False)
        _require_text(self.finished_at, "finished_at")
        for label in (
            "operator",
            "label",
            "scope_id",
            "profile",
            "tool_version",
            "data_set_version",
            "config_hash",
        ):
            _require_text(getattr(self, label), label)
        status = _normalize_status(self.status)
        if status == RunStatus.RUNNING.value and self.finished_at:
            raise RunValidationError("a running record must not have finished_at")
        if status in TERMINAL_RUN_STATUSES and not self.finished_at:
            raise RunValidationError(f"a {status} record requires finished_at")
        config_hash = self.config_hash.strip().lower()
        if config_hash and not _SHA256_RE.fullmatch(config_hash):
            raise RunValidationError("config_hash must be empty or a SHA-256 hex digest")
        if not isinstance(self.findings_summary, Mapping):
            raise RunValidationError("findings_summary must be a mapping")
        object.__setattr__(self, "status", status)
        object.__setattr__(self, "config_hash", config_hash)
        object.__setattr__(self, "probe_ids", _normalize_ids(self.probe_ids, "probe_ids"))
        object.__setattr__(self, "evidence_ids", _normalize_ids(self.evidence_ids, "evidence_ids"))
        object.__setattr__(
            self, "findings_summary", MappingProxyType(dict(self.findings_summary))
        )

    @property
    def finalized(self) -> bool:
        return self.status in TERMINAL_RUN_STATUSES

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-ready copy including the schema version."""
        return {
            "schema_version": self.schema_version,
            "run_id": self.run_id,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "operator": self.operator,
            "label": self.label,
            "scope_id": self.scope_id,
            "profile": self.profile,
            "tool_version": self.tool_version,
            "data_set_version": self.data_set_version,
            "probe_ids": list(self.probe_ids),
            "evidence_ids": list(self.evidence_ids),
            "findings_summary": _jsonable(dict(self.findings_summary)),
            "config_hash": self.config_hash,
            "status": self.status,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> RunRecord:
        """Rebuild a record, rejecting unsupported schema versions."""
        if not isinstance(data, Mapping):
            raise RunValidationError("run record must be a mapping")
        version = str(data.get("schema_version") or RUN_SCHEMA_VERSION)
        if version != RUN_SCHEMA_VERSION:
            raise RunValidationError(
                f"unsupported run schema_version {version!r} "
                f"(this build reads {RUN_SCHEMA_VERSION!r})"
            )
        try:
            return cls(
                run_id=data["run_id"],
                schema_version=version,
                started_at=data.get("started_at", utc_now()),
                finished_at=data.get("finished_at", ""),
                operator=data.get("operator", ""),
                label=data.get("label", ""),
                scope_id=data.get("scope_id", ""),
                profile=data.get("profile", ""),
                tool_version=data.get("tool_version", ""),
                data_set_version=data.get("data_set_version", ""),
                probe_ids=data.get("probe_ids", ()),
                evidence_ids=data.get("evidence_ids", ()),
                findings_summary=data.get("findings_summary", {}),
                config_hash=data.get("config_hash", ""),
                status=data.get("status", RunStatus.RUNNING.value),
            )
        except KeyError as exc:
            raise RunValidationError(f"run record is missing field {exc.args[0]!r}") from exc


@dataclass(frozen=True, slots=True, kw_only=True)
class RunResult:
    """The outcome passed to :meth:`RunStore.finalize`."""

    status: str = RunStatus.COMPLETED.value
    findings_summary: Mapping[str, Any] = field(default_factory=dict)
    evidence_ids: tuple[str, ...] = ()
    finished_at: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        status = _normalize_status(self.status)
        if status == RunStatus.RUNNING.value:
            raise RunValidationError("a run result cannot be 'running'")
        if not isinstance(self.findings_summary, Mapping):
            raise RunValidationError("findings_summary must be a mapping")
        _require_text(self.finished_at, "finished_at", allow_empty=False)
        object.__setattr__(self, "status", status)
        object.__setattr__(self, "evidence_ids", _normalize_ids(self.evidence_ids, "evidence_ids"))


@dataclass(frozen=True, slots=True)
class RunDiff:
    """Deterministic comparison between two run records."""

    run_a: str
    run_b: str
    status: tuple[str, str]
    probe_added: tuple[str, ...] = ()
    probe_removed: tuple[str, ...] = ()
    evidence_added: tuple[str, ...] = ()
    evidence_removed: tuple[str, ...] = ()
    findings_changes: tuple[tuple[str, Any, Any], ...] = ()
    metadata_changes: tuple[tuple[str, Any, Any], ...] = ()

    @property
    def changed(self) -> bool:
        return bool(
            self.status[0] != self.status[1]
            or self.probe_added
            or self.probe_removed
            or self.evidence_added
            or self.evidence_removed
            or self.findings_changes
            or self.metadata_changes
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_a": self.run_a,
            "run_b": self.run_b,
            "changed": self.changed,
            "status": {"a": self.status[0], "b": self.status[1]},
            "probe_added": list(self.probe_added),
            "probe_removed": list(self.probe_removed),
            "evidence_added": list(self.evidence_added),
            "evidence_removed": list(self.evidence_removed),
            "findings_changes": [
                {"path": path, "a": _jsonable(a), "b": _jsonable(b)}
                for path, a, b in self.findings_changes
            ],
            "metadata_changes": [
                {"path": path, "a": _jsonable(a), "b": _jsonable(b)}
                for path, a, b in self.metadata_changes
            ],
        }


def _diff_values(a: Any, b: Any, prefix: str = "") -> list[tuple[str, Any, Any]]:
    """Flatten the differences between two JSON-like values into sorted paths."""
    changes: list[tuple[str, Any, Any]] = []
    if isinstance(a, Mapping) and isinstance(b, Mapping):
        for key in sorted(set(a) | set(b), key=str):
            path = f"{prefix}{key}"
            if key not in a:
                changes.append((path, None, b[key]))
            elif key not in b:
                changes.append((path, a[key], None))
            else:
                changes.extend(_diff_values(a[key], b[key], prefix=f"{path}."))
    elif a != b:
        changes.append((prefix.rstrip("."), a, b))
    return changes


def _ensure_private_dir(path: Path) -> Path:
    """Create ``path`` as ``0700`` if missing; never chmod an existing directory."""
    path = Path(path)
    if path.is_dir():
        return path
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix":
        os.chmod(path, 0o700)
    return path


def _append_private_line(path: Path, line: str) -> None:
    flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    try:
        view = memoryview(line.encode("utf-8"))
        while view:
            written = os.write(descriptor, view)
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    if os.name == "posix":
        os.chmod(path, 0o600)


def _write_private_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(prefix=".tmp-", dir=path.parent)
    temporary_path = Path(temporary)
    try:
        view = memoryview(text.encode("utf-8"))
        while view:
            written = os.write(descriptor, view)
            view = view[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    try:
        if os.name == "posix":
            os.chmod(temporary_path, 0o600)
        os.replace(temporary_path, path)
    finally:
        if temporary_path.exists():
            temporary_path.unlink()


class RunStore:
    """Persistent store of immutable run records.

    The journal is the source of truth; snapshots under ``runs/`` are written
    for inspection.  A malformed journal line or a second finalization of the
    same run is an integrity error, never silently ignored.
    """

    def __init__(self, root: str | Path = DEFAULT_RUN_STORE) -> None:
        self.root = Path(root)
        self._lock = threading.RLock()
        self._records: dict[str, RunRecord] = {}
        self._finalized: set[str] = set()
        self._ensure_layout()
        self._load()

    # ------------------------------------------------------------------ layout
    @property
    def runs_dir(self) -> Path:
        return self.root / RUNS_DIR

    @property
    def journal_path(self) -> Path:
        return self.root / JOURNAL_NAME

    def _ensure_layout(self) -> None:
        _ensure_private_dir(self.root)
        _ensure_private_dir(self.runs_dir)
        if self.journal_path.is_file() and os.name == "posix":
            os.chmod(self.journal_path, 0o600)

    # ------------------------------------------------------------------ loading
    def _load(self) -> None:
        if self.journal_path.is_file():
            self._replay_journal()
        else:
            self._load_snapshots()

    def _replay_journal(self) -> None:
        for number, line in enumerate(
            self.journal_path.read_text(encoding="utf-8").splitlines(), start=1
        ):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise RunStoreIntegrityError(
                    f"{self.journal_path}: line {number} is not valid JSON"
                ) from exc
            if not isinstance(event, Mapping):
                raise RunStoreIntegrityError(f"{self.journal_path}: line {number} is not an object")
            kind = event.get("event")
            if kind not in ("run_created", "run_finalized"):
                raise RunStoreIntegrityError(f"unknown journal event {kind!r} on line {number}")
            try:
                record = RunRecord.from_dict(event.get("record"))
            except RunValidationError as exc:
                raise RunStoreIntegrityError(
                    f"{self.journal_path}: line {number} is invalid: {exc}"
                ) from exc
            if kind == "run_created":
                if record.run_id in self._records:
                    raise RunStoreIntegrityError(f"run {record.run_id!r} created twice")
                self._records[record.run_id] = record
                if record.finalized:
                    self._finalized.add(record.run_id)
            else:
                if record.run_id not in self._records:
                    raise RunStoreIntegrityError(f"finalized unknown run {record.run_id!r}")
                if record.run_id in self._finalized:
                    raise RunStoreIntegrityError(f"run {record.run_id!r} finalized twice")
                if not record.finalized:
                    raise RunStoreIntegrityError(
                        f"run {record.run_id!r} finalization is not terminal"
                    )
                self._records[record.run_id] = record
                self._finalized.add(record.run_id)

    def _load_snapshots(self) -> None:
        for path in sorted(self.runs_dir.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                record = RunRecord.from_dict(data)
            except (OSError, ValueError) as exc:
                raise RunStoreIntegrityError(f"{path}: cannot load run record: {exc}") from exc
            if record.run_id != path.stem:
                raise RunStoreIntegrityError(
                    f"{path}: run_id {record.run_id!r} does not match the file name"
                )
            self._records[record.run_id] = record
            if record.finalized:
                self._finalized.add(record.run_id)

    # ------------------------------------------------------------------ writes
    def create(self, record: RunRecord) -> RunRecord:
        """Persist a new run record; the run id must not already exist."""
        if not isinstance(record, RunRecord):
            raise TypeError("record must be a RunRecord")
        with self._lock:
            if record.run_id in self._records:
                raise RunConflictError(f"run {record.run_id!r} already exists")
            self._append_event({"event": "run_created", "record": record.to_dict()})
            self._write_snapshot(record)
            self._records[record.run_id] = record
            if record.finalized:
                self._finalized.add(record.run_id)
            return record

    def finalize(self, run_id: str, result: RunResult | Mapping[str, Any]) -> RunRecord:
        """Freeze a run record with its final result and return the new version.

        Only runs that are not yet finalized can be finalized; a second call is
        rejected because the record is immutable after the first one.
        """
        data = result if isinstance(result, Mapping) else self._result_mapping(result)
        with self._lock:
            record = self._records.get(run_id)
            if record is None:
                raise RunValidationError(f"unknown run {run_id!r}")
            if run_id in self._finalized:
                raise RunImmutableError(f"run {run_id!r} is already finalized and immutable")
            status = _normalize_status(data.get("status", RunStatus.COMPLETED.value))
            if status == RunStatus.RUNNING.value:
                raise RunValidationError("cannot finalize a run as 'running'")
            finished_at = _require_text(
                data.get("finished_at") or utc_now(), "finished_at", allow_empty=False
            )
            findings = data.get("findings_summary", record.findings_summary)
            if not isinstance(findings, Mapping):
                raise RunValidationError("findings_summary must be a mapping")
            evidence_ids = _normalize_ids(
                (*record.evidence_ids, *_normalize_ids(data.get("evidence_ids", ()), "evidence_ids")),
                "evidence_ids",
            )
            finalized = replace(
                record,
                status=status,
                finished_at=finished_at,
                findings_summary=findings,
                evidence_ids=evidence_ids,
            )
            self._append_event({"event": "run_finalized", "record": finalized.to_dict()})
            self._write_snapshot(finalized)
            self._records[run_id] = finalized
            self._finalized.add(run_id)
            return finalized

    @staticmethod
    def _result_mapping(result: RunResult) -> dict[str, Any]:
        if not isinstance(result, RunResult):
            raise TypeError("result must be a RunResult or a mapping")
        return {
            "status": result.status,
            "findings_summary": result.findings_summary,
            "evidence_ids": result.evidence_ids,
            "finished_at": result.finished_at,
        }

    def _append_event(self, event: Mapping[str, Any]) -> None:
        payload = dict(event)
        payload["schema_version"] = RUN_SCHEMA_VERSION
        line = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        _append_private_line(self.journal_path, line + "\n")

    def _write_snapshot(self, record: RunRecord) -> Path:
        path = self.runs_dir / f"{record.run_id}.json"
        text = json.dumps(record.to_dict(), indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        _write_private_atomic(path, text)
        return path

    # ------------------------------------------------------------------ reads
    def get(self, run_id: str) -> RunRecord | None:
        with self._lock:
            return self._records.get(run_id)

    def list_runs(self) -> list[RunRecord]:
        with self._lock:
            return sorted(self._records.values(), key=lambda record: (record.started_at, record.run_id))

    def is_finalized(self, run_id: str) -> bool:
        with self._lock:
            return run_id in self._finalized

    def diff(self, run_a: str, run_b: str) -> RunDiff:
        """Compare two recorded runs; output ordering is deterministic."""
        with self._lock:
            record_a = self._records.get(run_a)
            record_b = self._records.get(run_b)
        if record_a is None:
            raise RunValidationError(f"unknown run {run_a!r}")
        if record_b is None:
            raise RunValidationError(f"unknown run {run_b!r}")
        metadata_a = self._metadata(record_a)
        metadata_b = self._metadata(record_b)
        probes_a, probes_b = set(record_a.probe_ids), set(record_b.probe_ids)
        evidence_a, evidence_b = set(record_a.evidence_ids), set(record_b.evidence_ids)
        return RunDiff(
            run_a=run_a,
            run_b=run_b,
            status=(record_a.status, record_b.status),
            probe_added=tuple(sorted(probes_b - probes_a)),
            probe_removed=tuple(sorted(probes_a - probes_b)),
            evidence_added=tuple(sorted(evidence_b - evidence_a)),
            evidence_removed=tuple(sorted(evidence_a - evidence_b)),
            findings_changes=tuple(
                _diff_values(dict(record_a.findings_summary), dict(record_b.findings_summary))
            ),
            metadata_changes=tuple(_diff_values(metadata_a, metadata_b)),
        )

    @staticmethod
    def _metadata(record: RunRecord) -> dict[str, Any]:
        return {
            "operator": record.operator,
            "label": record.label,
            "scope_id": record.scope_id,
            "profile": record.profile,
            "tool_version": record.tool_version,
            "data_set_version": record.data_set_version,
            "started_at": record.started_at,
            "finished_at": record.finished_at,
            "config_hash": record.config_hash,
        }

    def __len__(self) -> int:
        with self._lock:
            return len(self._records)
