"""Immutable, versioned evidence records.

An evidence artifact describes one stored blob: what it proves, where it came
from, how it was redacted and how long it may be retained.  Records are frozen
dataclasses; a correction is a new record linked to the original by an
:class:`EvidenceCorrection`, never an edit of the original.

All records serialize with an explicit ``schema_version`` so stored evidence
stays readable across releases.  This module is import-safe: no network, no web
runtime, no rendering dependency.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any

__all__ = [
    "EVIDENCE_SCHEMA_VERSION",
    "REDACTION_STATES",
    "EvidenceArtifact",
    "EvidenceConflictError",
    "EvidenceCorrection",
    "EvidenceError",
    "EvidenceIntegrityError",
    "EvidenceValidationError",
    "RedactionState",
    "utc_now",
]

#: Version of the evidence record format implemented by this module.
EVIDENCE_SCHEMA_VERSION = "1.0"


class RedactionState(str, Enum):
    """How much of an artifact's content is actually stored."""

    #: stored verbatim (only when redaction found nothing to remove)
    RAW = "raw"
    #: stored after deterministic secret redaction
    REDACTED = "redacted"
    #: content deliberately not stored; only metadata is retained
    WITHHELD = "withheld"


REDACTION_STATES: tuple[str, ...] = tuple(state.value for state in RedactionState)

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class EvidenceError(ValueError):
    """Base error for invalid evidence data or operations."""


class EvidenceValidationError(EvidenceError):
    """An evidence record cannot be constructed from the supplied values."""


class EvidenceConflictError(EvidenceError):
    """An operation would overwrite evidence that is immutable."""


class EvidenceIntegrityError(EvidenceError):
    """Stored evidence is missing or does not match its recorded hash."""


def utc_now() -> str:
    """Current UTC time as an ISO-8601 string (``Z`` suffix, second precision)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _require_text(value: Any, label: str, *, allow_empty: bool = True) -> str:
    if not isinstance(value, str):
        raise EvidenceValidationError(f"{label} must be a string")
    if not allow_empty and not value.strip():
        raise EvidenceValidationError(f"{label} must not be empty")
    return value


def _normalize_state(value: Any) -> str:
    if isinstance(value, RedactionState):
        return value.value
    if not isinstance(value, str):
        raise EvidenceValidationError("redaction_state must be a string")
    normalized = value.strip().lower()
    if normalized not in REDACTION_STATES:
        raise EvidenceValidationError(
            f"unknown redaction_state {value!r}; expected one of {REDACTION_STATES}"
        )
    return normalized


def _freeze_mapping(value: Any, label: str) -> Mapping[str, Any]:
    if value is None:
        return MappingProxyType({})
    if not isinstance(value, Mapping):
        raise EvidenceValidationError(f"{label} must be a mapping")
    return MappingProxyType(dict(value))


def _normalize_ids(values: Any, label: str) -> tuple[str, ...]:
    if values is None:
        return ()
    if isinstance(values, str):
        values = (values,)
    try:
        items = list(values)
    except TypeError as exc:
        raise EvidenceValidationError(f"{label} must be a sequence of strings") from exc
    seen: dict[str, None] = {}
    for item in items:
        if not isinstance(item, str) or not item:
            raise EvidenceValidationError(f"{label} entries must be non-empty strings")
        seen.setdefault(item, None)
    return tuple(seen)


def _freeze_events(values: Any, label: str) -> tuple[Mapping[str, Any], ...]:
    if values is None:
        return ()
    if isinstance(values, Mapping):
        values = (values,)
    if isinstance(values, (str, bytes)):
        raise EvidenceValidationError(f"{label} must be a sequence of mappings")
    try:
        items = list(values)
    except TypeError as exc:
        raise EvidenceValidationError(f"{label} must be a sequence of mappings") from exc
    events: list[Mapping[str, Any]] = []
    for item in items:
        if not isinstance(item, Mapping):
            raise EvidenceValidationError(f"{label} entries must be mappings")
        events.append(MappingProxyType(dict(item)))
    return tuple(events)


@dataclass(frozen=True, slots=True)
class EvidenceArtifact:
    """One immutable evidence record pointing at a stored blob.

    ``path`` is relative to the evidence store root and ``sha256`` is the hash
    of the bytes *as stored* (after redaction).  ``secret_reference`` is a
    pointer to a secret in an external vault (``vault://``, ``keyring://``, ...),
    never a secret value.
    """

    evidence_id: str
    run_id: str
    asset_id: str = ""
    check_id: str = ""
    check_version: str = ""
    target_id: str = ""
    source_protocol: str = ""
    sha256: str = ""
    size: int = 0
    mime_type: str = "application/octet-stream"
    timestamp: str = field(default_factory=utc_now)
    redaction_state: str = RedactionState.REDACTED.value
    retention_metadata: Mapping[str, Any] = field(default_factory=dict)
    secret_reference: str = ""
    path: str = ""
    # Lineage and provenance (all optional so older records stay readable).
    evidence_type: str = ""
    source_artifact_id: str = ""
    source_artifact_sha256: str = ""
    finding_ids: tuple[str, ...] = ()
    tool_name: str = ""
    tool_version: str = ""
    tool_config_hash: str = ""
    original_sha256: str = ""
    access_classification: str = "internal"
    clock_source: str = ""
    custody_events: tuple[Mapping[str, Any], ...] = ()

    def __post_init__(self) -> None:
        _require_text(self.evidence_id, "evidence_id", allow_empty=False)
        _require_text(self.run_id, "run_id", allow_empty=False)
        for label in (
            "asset_id",
            "check_id",
            "check_version",
            "target_id",
            "source_protocol",
            "mime_type",
            "timestamp",
            "secret_reference",
            "path",
            "evidence_type",
            "source_artifact_id",
            "tool_name",
            "tool_version",
            "access_classification",
            "clock_source",
        ):
            _require_text(getattr(self, label), label)
        sha = _require_text(self.sha256, "sha256").strip().lower()
        if sha and not _SHA256_RE.fullmatch(sha):
            raise EvidenceValidationError("sha256 must be 64 lowercase hexadecimal characters")
        for label in ("source_artifact_sha256", "tool_config_hash", "original_sha256"):
            value = _require_text(getattr(self, label), label).strip().lower()
            if value and not _SHA256_RE.fullmatch(value):
                raise EvidenceValidationError(
                    f"{label} must be empty or 64 lowercase hexadecimal characters"
                )
            object.__setattr__(self, label, value)
        if isinstance(self.size, bool) or not isinstance(self.size, int) or self.size < 0:
            raise EvidenceValidationError("size must be a non-negative integer")
        object.__setattr__(self, "sha256", sha)
        object.__setattr__(self, "redaction_state", _normalize_state(self.redaction_state))
        object.__setattr__(
            self, "retention_metadata", _freeze_mapping(self.retention_metadata, "retention_metadata")
        )
        object.__setattr__(self, "finding_ids", _normalize_ids(self.finding_ids, "finding_ids"))
        object.__setattr__(self, "custody_events", _freeze_events(self.custody_events, "custody_events"))

    #: Aliases that make the §6 evidence-model vocabulary explicit without
    #: duplicating stored state (the canonical field is the source of truth).
    @property
    def collection_timestamp(self) -> str:
        """When the evidence was collected (the ``timestamp`` field)."""
        return self.timestamp

    @property
    def derived_sha256(self) -> str:
        """Hash of the derived/stored bytes (the ``sha256`` field)."""
        return self.sha256

    @property
    def storage_location(self) -> str:
        """Store-relative location of the blob (the ``path`` field)."""
        return self.path

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-ready copy including the schema version."""
        return {
            "schema_version": EVIDENCE_SCHEMA_VERSION,
            "evidence_id": self.evidence_id,
            "run_id": self.run_id,
            "asset_id": self.asset_id,
            "check_id": self.check_id,
            "check_version": self.check_version,
            "target_id": self.target_id,
            "source_protocol": self.source_protocol,
            "sha256": self.sha256,
            "size": self.size,
            "mime_type": self.mime_type,
            "timestamp": self.timestamp,
            "redaction_state": self.redaction_state,
            "retention_metadata": dict(self.retention_metadata),
            "secret_reference": self.secret_reference,
            "path": self.path,
            "evidence_type": self.evidence_type,
            "source_artifact_id": self.source_artifact_id,
            "source_artifact_sha256": self.source_artifact_sha256,
            "finding_ids": list(self.finding_ids),
            "tool_name": self.tool_name,
            "tool_version": self.tool_version,
            "tool_config_hash": self.tool_config_hash,
            "original_sha256": self.original_sha256,
            "access_classification": self.access_classification,
            "clock_source": self.clock_source,
            "custody_events": [dict(event) for event in self.custody_events],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> EvidenceArtifact:
        """Rebuild an artifact, rejecting unsupported schema versions."""
        if not isinstance(data, Mapping):
            raise EvidenceValidationError("evidence artifact must be a mapping")
        version = str(data.get("schema_version") or EVIDENCE_SCHEMA_VERSION)
        if version != EVIDENCE_SCHEMA_VERSION:
            raise EvidenceValidationError(
                f"unsupported evidence schema_version {version!r} "
                f"(this build reads {EVIDENCE_SCHEMA_VERSION!r})"
            )
        try:
            return cls(
                evidence_id=data["evidence_id"],
                run_id=data["run_id"],
                asset_id=data.get("asset_id", ""),
                check_id=data.get("check_id", ""),
                check_version=data.get("check_version", ""),
                target_id=data.get("target_id", ""),
                source_protocol=data.get("source_protocol", ""),
                sha256=data.get("sha256", ""),
                size=data.get("size", 0),
                mime_type=data.get("mime_type", "application/octet-stream"),
                timestamp=data.get("timestamp", utc_now()),
                redaction_state=data.get("redaction_state", RedactionState.REDACTED.value),
                retention_metadata=data.get("retention_metadata", {}),
                secret_reference=data.get("secret_reference", ""),
                path=data.get("path", ""),
                evidence_type=data.get("evidence_type", ""),
                source_artifact_id=data.get("source_artifact_id", ""),
                source_artifact_sha256=data.get("source_artifact_sha256", ""),
                finding_ids=data.get("finding_ids", ()),
                tool_name=data.get("tool_name", ""),
                tool_version=data.get("tool_version", ""),
                tool_config_hash=data.get("tool_config_hash", ""),
                original_sha256=data.get("original_sha256", ""),
                access_classification=data.get("access_classification", "internal"),
                clock_source=data.get("clock_source", ""),
                custody_events=data.get("custody_events", ()),
            )
        except KeyError as exc:
            raise EvidenceValidationError(f"evidence artifact is missing field {exc.args[0]!r}") from exc


@dataclass(frozen=True, slots=True)
class EvidenceCorrection:
    """A link proving ``new_evidence_id`` supersedes ``original_evidence_id``.

    Corrections are append-only events: the original artifact and blob are
    never modified or removed by a correction.
    """

    original_evidence_id: str
    new_evidence_id: str
    reason: str
    operator: str
    timestamp: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        _require_text(self.original_evidence_id, "original_evidence_id", allow_empty=False)
        _require_text(self.new_evidence_id, "new_evidence_id", allow_empty=False)
        _require_text(self.reason, "reason", allow_empty=False)
        _require_text(self.operator, "operator", allow_empty=False)
        _require_text(self.timestamp, "timestamp", allow_empty=False)
        if self.original_evidence_id == self.new_evidence_id:
            raise EvidenceValidationError("a correction must point at a different evidence id")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": EVIDENCE_SCHEMA_VERSION,
            "original_evidence_id": self.original_evidence_id,
            "new_evidence_id": self.new_evidence_id,
            "reason": self.reason,
            "operator": self.operator,
            "timestamp": self.timestamp,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> EvidenceCorrection:
        if not isinstance(data, Mapping):
            raise EvidenceValidationError("evidence correction must be a mapping")
        version = str(data.get("schema_version") or EVIDENCE_SCHEMA_VERSION)
        if version != EVIDENCE_SCHEMA_VERSION:
            raise EvidenceValidationError(
                f"unsupported evidence schema_version {version!r} "
                f"(this build reads {EVIDENCE_SCHEMA_VERSION!r})"
            )
        try:
            return cls(
                original_evidence_id=data["original_evidence_id"],
                new_evidence_id=data["new_evidence_id"],
                reason=data["reason"],
                operator=data["operator"],
                timestamp=data.get("timestamp", utc_now()),
            )
        except KeyError as exc:
            raise EvidenceValidationError(f"evidence correction is missing field {exc.args[0]!r}") from exc
