"""Review gate for every external artifact KAMKATZ may load.

External module and template sources (Metasploit modules, PoCs, Nuclei
templates, NSE scripts, native templates) are never trusted because they
parsed.  Each one is queued as a :class:`ReviewRecord`, a named reviewer
approves or rejects it, and :func:`is_released` is the single place that
answers whether it may be used: an approval alone is not enough when the
artifact requires the sandbox, it must also have passed a lab test.

Records persist as one private JSON document (mode 0600) with an explicit
schema version.  Loading fails closed: unreadable or malformed records are
skipped and unknown decisions become ``needs-more-review``.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..storage.io import write_private_json

__all__ = [
    "APPROVED",
    "DECISIONS",
    "DEFAULT_REVIEW_QUEUE",
    "KNOWN_ARTIFACT_KINDS",
    "NEEDS_MORE_REVIEW",
    "REJECTED",
    "REVIEW_SCHEMA_VERSION",
    "SUPPORTED_REVIEW_SCHEMA_VERSIONS",
    "ArtifactReviewError",
    "ReviewQueue",
    "ReviewRecord",
    "is_released",
]

#: Version of the review queue document written by this module.
REVIEW_SCHEMA_VERSION = 1
#: Review queue schema versions this build accepts.
SUPPORTED_REVIEW_SCHEMA_VERSIONS: frozenset[int] = frozenset({REVIEW_SCHEMA_VERSION})

#: Default persistence location for the review queue.
DEFAULT_REVIEW_QUEUE = Path(".kamkatz-review") / "queue.json"

#: The only review decisions a record may carry.
APPROVED = "approved"
REJECTED = "rejected"
NEEDS_MORE_REVIEW = "needs-more-review"
DECISIONS: tuple[str, ...] = (APPROVED, NEEDS_MORE_REVIEW, REJECTED)

#: Kinds the gate is expected to see; unknown kinds are still queued and reviewed.
KNOWN_ARTIFACT_KINDS: tuple[str, ...] = (
    "metasploit_module",
    "poc",
    "nuclei_template",
    "nmap_nse",
    "kamkatz_template",
)

_HEX_DIGITS = frozenset("0123456789abcdef")


class ArtifactReviewError(ValueError):
    """A review record or queue operation is invalid."""


def _utc_now() -> str:
    return datetime.now(tz=timezone.utc).isoformat(timespec="seconds")


def _check_sha256(value: Any, artifact_id: str = "") -> str:
    digest = str(value or "").strip().lower()
    if len(digest) != 64 or any(char not in _HEX_DIGITS for char in digest):
        prefix = f"{artifact_id}: " if artifact_id else ""
        raise ArtifactReviewError(
            f"{prefix}sha256 must be a 64-character hex digest, got {value!r}"
        )
    return digest


def _as_bool(value: Any, *, default: bool) -> bool:
    """Parse a stored boolean, falling back to the fail-safe default."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("true", "yes", "1"):
            return True
        if lowered in ("false", "no", "0"):
            return False
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    return default


# ---------------------------------------------------------------------- record
@dataclass(frozen=True)
class ReviewRecord:
    """One external artifact and the state of its human review.

    ``sandbox_required`` means the artifact is not purely declarative data and
    may only ever run inside the sandbox; such an artifact additionally needs
    ``lab_tested`` before it is released.  A record is queued with the decision
    ``needs-more-review`` and changes only through :class:`ReviewQueue`.
    """

    artifact_id: str
    kind: str
    source: str
    sha256: str
    reviewer: str = ""
    reviewed_at: str = ""
    decision: str = NEEDS_MORE_REVIEW
    notes: str = ""
    sandbox_required: bool = True
    lab_tested: bool = False

    def __post_init__(self) -> None:
        artifact_id = str(self.artifact_id or "").strip()
        if not artifact_id:
            raise ArtifactReviewError("artifact_id must not be empty")
        kind = str(self.kind or "").strip()
        if not kind:
            raise ArtifactReviewError(f"{artifact_id}: kind must not be empty")
        source = str(self.source or "").strip()
        if not source:
            raise ArtifactReviewError(f"{artifact_id}: source must not be empty")
        decision = str(self.decision or NEEDS_MORE_REVIEW).strip().lower()
        if decision not in DECISIONS:
            # Fail closed: an unknown decision is never treated as approved.
            decision = NEEDS_MORE_REVIEW
        reviewer = str(self.reviewer or "").strip()
        if decision == APPROVED and not reviewer:
            raise ArtifactReviewError(f"{artifact_id}: an approved record needs a reviewer")
        object.__setattr__(self, "artifact_id", artifact_id)
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "source", source)
        object.__setattr__(self, "sha256", _check_sha256(self.sha256, artifact_id))
        object.__setattr__(self, "reviewer", reviewer)
        object.__setattr__(self, "reviewed_at", str(self.reviewed_at or "").strip())
        object.__setattr__(self, "decision", decision)
        object.__setattr__(self, "notes", str(self.notes or "").strip())
        object.__setattr__(self, "sandbox_required", bool(self.sandbox_required))
        object.__setattr__(self, "lab_tested", bool(self.lab_tested))

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_id": self.artifact_id,
            "kind": self.kind,
            "source": self.source,
            "sha256": self.sha256,
            "reviewer": self.reviewer,
            "reviewed_at": self.reviewed_at,
            "decision": self.decision,
            "notes": self.notes,
            "sandbox_required": self.sandbox_required,
            "lab_tested": self.lab_tested,
        }

    @classmethod
    def from_dict(cls, data: Any) -> ReviewRecord:
        if not isinstance(data, Mapping):
            raise ArtifactReviewError(f"review record must be a mapping, got {type(data).__name__}")
        return cls(
            artifact_id=str(data.get("artifact_id") or ""),
            kind=str(data.get("kind") or ""),
            source=str(data.get("source") or ""),
            sha256=str(data.get("sha256") or ""),
            reviewer=str(data.get("reviewer") or ""),
            reviewed_at=str(data.get("reviewed_at") or ""),
            decision=str(data.get("decision") or NEEDS_MORE_REVIEW),
            notes=str(data.get("notes") or ""),
            sandbox_required=_as_bool(data.get("sandbox_required", True), default=True),
            lab_tested=_as_bool(data.get("lab_tested", False), default=False),
        )


def is_released(artifact: ReviewRecord) -> bool:
    """Return whether ``artifact`` may leave the review gate.

    Both conditions are required: the review was approved, and the artifact is
    either declarative data (no sandbox needed) or has passed a lab test.
    """
    if not isinstance(artifact, ReviewRecord):
        raise TypeError(f"expected a ReviewRecord, got {type(artifact).__name__}")
    return artifact.decision == APPROVED and (
        not artifact.sandbox_required or artifact.lab_tested
    )


# ----------------------------------------------------------------------- queue
class ReviewQueue:
    """Ordered review records persisted as one private, versioned JSON file."""

    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path is not None else DEFAULT_REVIEW_QUEUE
        self._records: dict[str, ReviewRecord] = {}
        self._load()

    # ------------------------------------------------------------------ loading
    def _load(self) -> None:
        if not self.path.is_file():
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            # An unreadable queue means nothing is reviewed, never that it is.
            return
        if not isinstance(data, Mapping):
            return
        raw_version = data.get("schema_version", REVIEW_SCHEMA_VERSION)
        try:
            version = int(raw_version)
        except (TypeError, ValueError) as exc:
            raise ArtifactReviewError(
                f"{self.path}: invalid schema_version {raw_version!r}"
            ) from exc
        if version not in SUPPORTED_REVIEW_SCHEMA_VERSIONS:
            supported = ", ".join(str(item) for item in sorted(SUPPORTED_REVIEW_SCHEMA_VERSIONS))
            raise ArtifactReviewError(
                f"{self.path}: unsupported schema_version {version} (supported: {supported})"
            )
        entries = data.get("records")
        if not isinstance(entries, list):
            return
        for entry in entries:
            try:
                record = ReviewRecord.from_dict(entry)
            except (ArtifactReviewError, TypeError, ValueError):
                continue  # fail closed: a malformed record is simply not reviewed
            self._records[record.artifact_id] = record

    def _save(self) -> None:
        write_private_json(
            self.path,
            {
                "schema_version": REVIEW_SCHEMA_VERSION,
                "records": [record.to_dict() for record in self.records()],
            },
        )

    # ------------------------------------------------------------------- writing
    def add(self, artifact: ReviewRecord) -> ReviewRecord:
        """Queue one artifact; an id is queued once."""
        if not isinstance(artifact, ReviewRecord):
            raise TypeError(f"expected a ReviewRecord, got {type(artifact).__name__}")
        if artifact.artifact_id in self._records:
            raise ArtifactReviewError(f"artifact already queued: {artifact.artifact_id}")
        self._records[artifact.artifact_id] = artifact
        self._save()
        return artifact

    def approve(self, artifact_id: str, reviewer: str, notes: str = "") -> ReviewRecord:
        """Approve one queued artifact after a named human reviewed it."""
        record = self._require(artifact_id)
        if not str(reviewer or "").strip():
            raise ArtifactReviewError("approval requires a named reviewer")
        updated = replace(
            record,
            decision=APPROVED,
            reviewer=str(reviewer).strip(),
            reviewed_at=_utc_now(),
            notes=str(notes or "").strip() or record.notes,
        )
        self._records[updated.artifact_id] = updated
        self._save()
        return updated

    def reject(self, artifact_id: str, reason: str) -> ReviewRecord:
        """Reject one queued artifact; the reason becomes the record's notes."""
        record = self._require(artifact_id)
        if not str(reason or "").strip():
            raise ArtifactReviewError("rejection requires a reason")
        updated = replace(
            record,
            decision=REJECTED,
            reviewed_at=_utc_now(),
            notes=str(reason).strip(),
        )
        self._records[updated.artifact_id] = updated
        self._save()
        return updated

    # ------------------------------------------------------------------- reading
    def _require(self, artifact_id: str) -> ReviewRecord:
        record = self._records.get(str(artifact_id or "").strip())
        if record is None:
            raise ArtifactReviewError(f"no queued artifact: {artifact_id!r}")
        return record

    def get(self, artifact_id: str) -> ReviewRecord | None:
        return self._records.get(str(artifact_id or "").strip())

    def pending(self) -> list[ReviewRecord]:
        """Records still waiting for a decision, sorted by artifact id."""
        return [
            record
            for record in self.records()
            if record.decision == NEEDS_MORE_REVIEW
        ]

    def records(self) -> list[ReviewRecord]:
        return [self._records[key] for key in sorted(self._records)]
