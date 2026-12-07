"""Append-only traffic history: one journal, one record per capture correlation.

The history is a journal, not a database.  Every linked :class:`TrafficRecord`
is appended as one JSON line carrying the record's canonical SHA-256, so a
later :meth:`TrafficHistoryStore.verify` can detect any edit by recomputing the
hash instead of trusting the file.  The journal is written ``0600`` inside a
``0700`` directory, appends are serialized with a process lock plus an advisory
file lock, and reads are bounded.

Queries are per asset id and de-duplicated by capture hash: re-linking the same
capture for an asset never produces two timeline entries.  Entries whose hash
does not match are not served by queries - ``verify`` is the way to inspect
them.
"""

from __future__ import annotations

import json
import os
import threading
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:  # pragma: no cover - platform dependent
    import fcntl
except ImportError:  # pragma: no cover - Windows
    fcntl = None  # type: ignore[assignment]

from .models import (
    CorrelationIntegrityError,
    CorrelationLinkError,
    CorrelationLookupError,
    CorrelationValidationError,
    TrafficRecord,
    canonical_json,
    traffic_record_id,
)

__all__ = [
    "DEFAULT_TRAFFIC_HISTORY_ROOT",
    "JOURNAL_NAME",
    "TRAFFIC_HISTORY_SCHEMA_VERSION",
    "HistoryIssue",
    "HistoryVerification",
    "TrafficHistoryStore",
]

#: Version of the journal entry format implemented here.
TRAFFIC_HISTORY_SCHEMA_VERSION = "1.0"
#: Default store location for the CLI.
DEFAULT_TRAFFIC_HISTORY_ROOT = Path(".kamkatz-traffic")
#: Name of the append-only journal inside a store root.
JOURNAL_NAME = "traffic_history.jsonl"

#: Read bound defaults: a journal is a local engagement artifact, not a data lake.
_DEFAULT_MAX_ENTRIES = 100_000
_DEFAULT_MAX_LINE_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class HistoryIssue:
    """One problem found while verifying the journal."""

    line: int
    kind: str
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"line": self.line, "kind": self.kind, "detail": self.detail}


@dataclass(frozen=True, slots=True)
class HistoryVerification:
    """Result of recomputing every journal record hash."""

    ok: bool
    entries: int
    valid: int
    issues: tuple[HistoryIssue, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "entries": self.entries,
            "valid": self.valid,
            "issues": [issue.to_dict() for issue in self.issues],
        }

    def describe(self) -> str:
        if self.ok:
            return f"traffic history intact ({self.entries} record(s))"
        return (
            f"traffic history FAILED verification: {len(self.issues)} issue(s) "
            f"across {self.entries} record(s)"
        )


@dataclass(frozen=True, slots=True)
class _JournalEntry:
    line: int
    record: TrafficRecord
    recorded_sha256: str
    actual_sha256: str

    @property
    def intact(self) -> bool:
        return bool(self.recorded_sha256) and self.recorded_sha256 == self.actual_sha256


def _ensure_private_dir(path: Path) -> Path:
    """Create ``path`` as ``0700`` when missing; never chmod an existing directory."""
    if path.is_dir():
        return path
    if path.exists():
        raise CorrelationValidationError(f"{path} exists and is not a directory")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix":
        os.chmod(path, 0o700)
    return path


class TrafficHistoryStore:
    """File-backed, append-only journal of per-asset traffic records."""

    def __init__(
        self,
        root: str | Path = DEFAULT_TRAFFIC_HISTORY_ROOT,
        *,
        max_entries: int = _DEFAULT_MAX_ENTRIES,
        max_line_bytes: int = _DEFAULT_MAX_LINE_BYTES,
    ) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise CorrelationValidationError("max_entries must be a positive integer")
        if isinstance(max_line_bytes, bool) or not isinstance(max_line_bytes, int) or max_line_bytes < 1:
            raise CorrelationValidationError("max_line_bytes must be a positive integer")
        self.root = Path(root)
        self._max_entries = max_entries
        self._max_line_bytes = max_line_bytes
        self._lock = threading.RLock()
        self._entries: list[_JournalEntry] = []
        self._loaded_size = -1
        _ensure_private_dir(self.root)
        if self.journal_path.is_file() and os.name == "posix":
            os.chmod(self.journal_path, 0o600)
        with self._lock, self._file_lock():
            self._entries = self._read_entries()
            self._loaded_size = self._journal_size()

    # ------------------------------------------------------------------ layout
    @property
    def journal_path(self) -> Path:
        return self.root / JOURNAL_NAME

    def _journal_size(self) -> int:
        try:
            return self.journal_path.stat().st_size
        except FileNotFoundError:
            return 0

    @contextmanager
    def _file_lock(self) -> Iterator[None]:
        """Advisory cross-process lock around journal reads and appends."""
        if fcntl is None:  # pragma: no cover - Windows
            yield
            return
        descriptor = os.open(self.journal_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)

    # ------------------------------------------------------------------ reading
    def _read_entries(self) -> list[_JournalEntry]:
        if not self.journal_path.is_file():
            return []
        entries: list[_JournalEntry] = []
        with self.journal_path.open("rb") as handle:
            for number, raw in enumerate(handle, start=1):
                if len(raw) > self._max_line_bytes:
                    raise CorrelationIntegrityError(
                        f"{self.journal_path}: line {number} exceeds {self._max_line_bytes} bytes"
                    )
                if not raw.strip():
                    continue
                if len(entries) >= self._max_entries:
                    raise CorrelationIntegrityError(
                        f"{self.journal_path}: more than {self._max_entries} entries; "
                        "refusing an unbounded read"
                    )
                entries.append(self._parse_line(number, raw))
        return entries

    def _parse_line(self, number: int, raw: bytes) -> _JournalEntry:
        try:
            event = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise CorrelationIntegrityError(
                f"{self.journal_path}: line {number} is not valid JSON"
            ) from exc
        if not isinstance(event, Mapping):
            raise CorrelationIntegrityError(f"{self.journal_path}: line {number} is not an object")
        version = str(event.get("schema_version") or TRAFFIC_HISTORY_SCHEMA_VERSION)
        if version != TRAFFIC_HISTORY_SCHEMA_VERSION:
            raise CorrelationIntegrityError(
                f"{self.journal_path}: unsupported schema_version {version!r} "
                f"(this build reads {TRAFFIC_HISTORY_SCHEMA_VERSION!r})"
            )
        try:
            record = TrafficRecord.from_dict(event.get("record"))
        except (CorrelationValidationError, TypeError) as exc:
            raise CorrelationIntegrityError(
                f"{self.journal_path}: line {number} holds an invalid record: {exc}"
            ) from exc
        recorded = str(event.get("record_sha256") or "").strip().lower()
        return _JournalEntry(
            line=number,
            record=record,
            recorded_sha256=recorded,
            actual_sha256=record.content_sha256(),
        )

    def _refresh_locked(self) -> None:
        size = self._journal_size()
        if size != self._loaded_size:
            self._entries = self._read_entries()
            self._loaded_size = size

    def _refresh(self) -> None:
        with self._file_lock():
            self._refresh_locked()

    # ------------------------------------------------------------------ writing
    def _append_locked(self, line: str) -> None:
        flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        descriptor = os.open(self.journal_path, flags, 0o600)
        try:
            view = memoryview(line.encode("utf-8"))
            while view:
                written = os.write(descriptor, view)
                view = view[written:]
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        if os.name == "posix":
            os.chmod(self.journal_path, 0o600)

    def link(self, record: TrafficRecord) -> bool:
        """Append ``record`` once per (capture hash, asset id); True if written.

        Re-linking a record whose capture and asset ids are already present is a
        no-op.  Linking the same capture again with an additional asset appends
        a new record version; queries de-duplicate by capture hash and keep the
        newest version.
        """
        if not isinstance(record, TrafficRecord):
            raise TypeError("record must be a TrafficRecord")
        if not record.asset_ids:
            raise CorrelationLinkError("record has no asset ids to link")
        pairs = [(record.capture_sha256, asset) for asset in record.asset_ids]
        with self._lock, self._file_lock():
            self._refresh_locked()
            if len(self._entries) >= self._max_entries:
                raise CorrelationIntegrityError(
                    f"{self.journal_path}: more than {self._max_entries} entries; "
                    "refusing an unbounded journal"
                )
            linked = {
                (entry.record.capture_sha256, asset)
                for entry in self._entries
                if entry.intact
                for asset in entry.record.asset_ids
            }
            if all(pair in linked for pair in pairs):
                return False
            event = {
                "schema_version": TRAFFIC_HISTORY_SCHEMA_VERSION,
                "record": record.to_dict(),
                "record_sha256": record.content_sha256(),
            }
            line = canonical_json(event) + "\n"
            self._append_locked(line)
            self._entries = self._read_entries()
            self._loaded_size = self._journal_size()
            return True

    # ------------------------------------------------------------------ queries
    def records(self, asset_id: str, *, limit: int | None = None) -> list[TrafficRecord]:
        """Records linked to ``asset_id``, oldest first, newest version per capture.

        ``limit`` keeps the newest N records (still returned oldest first).
        """
        wanted = str(asset_id or "").strip()
        if not wanted:
            raise CorrelationLookupError("asset id must not be empty")
        if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit < 1):
            raise CorrelationValidationError("limit must be a positive integer")
        with self._lock:
            self._refresh()
            entries = [entry for entry in self._entries if entry.intact]
        by_capture: dict[str, TrafficRecord] = {}
        for entry in entries:
            if wanted in entry.record.asset_ids:
                by_capture[entry.record.capture_sha256] = entry.record
        ordered = sorted(
            by_capture.values(), key=lambda record: (record.observed_at, record.capture_sha256)
        )
        if limit is not None:
            ordered = ordered[-limit:]
        return ordered

    def latest(self, asset_id: str) -> TrafficRecord | None:
        """Newest record for ``asset_id``, or ``None`` when nothing is linked."""
        records = self.records(asset_id, limit=1)
        return records[0] if records else None

    def list_assets(self) -> list[str]:
        """Every asset id (including candidates) present in intact entries."""
        with self._lock:
            self._refresh()
            entries = [entry for entry in self._entries if entry.intact]
        return sorted({asset for entry in entries for asset in entry.record.asset_ids})

    def verify(self) -> HistoryVerification:
        """Re-read the journal and recompute every record hash from scratch."""
        with self._lock, self._file_lock():
            entries = self._read_entries()
        issues: list[HistoryIssue] = []
        for entry in entries:
            if not entry.intact:
                issues.append(
                    HistoryIssue(
                        line=entry.line,
                        kind="tampered",
                        detail=(
                            f"recorded sha256 {entry.recorded_sha256[:12] or '<missing>'} "
                            f"does not match content {entry.actual_sha256[:12]}"
                        ),
                    )
                )
                continue
            expected_id = traffic_record_id(entry.record.capture_sha256, entry.record.asset_ids)
            if entry.record.record_id != expected_id:
                issues.append(
                    HistoryIssue(
                        line=entry.line,
                        kind="inconsistent-record-id",
                        detail=f"record id {entry.record.record_id!r} != derived {expected_id!r}",
                    )
                )
        return HistoryVerification(
            ok=not issues,
            entries=len(entries),
            valid=len(entries) - len(issues),
            issues=tuple(issues),
        )

    def __len__(self) -> int:
        with self._lock:
            return sum(1 for entry in self._entries if entry.intact)
