"""Firmware intake: provenance metadata, admission limits and quarantine.

Intake is the boundary between an operator-supplied file and the analysis
workspace.  Every file is assessed against configurable resource limits before
it is imported:

* accepted files are hashed, described and (optionally) stored read-only;
* malformed, oversized or suspicious files are quarantined with the reason
  recorded, never silently dropped and never analysed;
* files that do not exist or cannot be addressed safely are rejected.

Assessment only ever reads the input.  Quarantine copies a bounded amount of
data into a private directory and writes a JSON record; the original file is
left exactly as it was.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ._paths import copy_private, secure_dir, secure_write_text
from .artifacts import (
    DEFAULT_MAX_ARTIFACT_SIZE,
    DEFAULT_WORKSPACE,
    FirmwareArtifact,
    artifact_id_for,
    import_artifact,
    utc_now,
)

#: Subdirectory of the workspace holding quarantined files and records.
QUARANTINE_SUBDIR = "quarantine"
#: Default cap on an original filename, matching common filesystem limits.
DEFAULT_MAX_FILENAME_LENGTH = 255
_QUARANTINE_RECORD = "quarantine.json"
_HASH_CHUNK = 1024 * 1024

ACCEPTED = "accepted"
QUARANTINED = "quarantined"
REJECTED = "rejected"


@dataclass(frozen=True, slots=True)
class IntakeLimits:
    """Configurable admission limits for one firmware file."""

    max_size_bytes: int = DEFAULT_MAX_ARTIFACT_SIZE
    max_filename_length: int = DEFAULT_MAX_FILENAME_LENGTH
    allow_empty: bool = False
    reject_symlinks: bool = True
    allow_special_files: bool = False


@dataclass(frozen=True, slots=True)
class IntakeAssessment:
    """Verdict for one file before it enters the workspace."""

    path: str
    status: str
    reasons: tuple[str, ...] = ()
    size: int = 0
    sha256: str = ""
    sha256_complete: bool = True
    regular_file: bool = False

    @property
    def accepted(self) -> bool:
        return self.status == ACCEPTED

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "status": self.status,
            "reasons": list(self.reasons),
            "size": self.size,
            "sha256": self.sha256,
            "sha256_complete": self.sha256_complete,
            "regular_file": self.regular_file,
        }


@dataclass(frozen=True, slots=True)
class QuarantineRecord:
    """Metadata kept for one quarantined file."""

    quarantine_id: str
    original_path: str
    status: str
    reasons: tuple[str, ...]
    size: int = 0
    sha256: str = ""
    sha256_complete: bool = True
    stored_path: str = ""
    quarantined_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "quarantine_id": self.quarantine_id,
            "original_path": self.original_path,
            "status": self.status,
            "reasons": list(self.reasons),
            "size": self.size,
            "sha256": self.sha256,
            "sha256_complete": self.sha256_complete,
            "stored_path": self.stored_path,
            "quarantined_at": self.quarantined_at,
        }


@dataclass(frozen=True, slots=True)
class IntakeResult:
    """Outcome of :func:`intake_artifact`."""

    assessment: IntakeAssessment
    artifact: FirmwareArtifact | None = None
    quarantine: QuarantineRecord | None = None

    @property
    def accepted(self) -> bool:
        return self.artifact is not None


# ------------------------------------------------------------------ assessment
def assess_intake(path: str | Path, limits: IntakeLimits | None = None) -> IntakeAssessment:
    """Classify ``path`` as accepted, quarantined or rejected (read-only)."""
    limits = limits or IntakeLimits()
    path = Path(path)
    if not path.exists() and not path.is_symlink():
        return IntakeAssessment(path=str(path), status=REJECTED, reasons=("file does not exist",))
    reasons: list[str] = []
    name = path.name
    if _malformed_filename(name, limits.max_filename_length):
        reasons.append(f"malformed filename: {name!r}")
    if path.is_symlink():
        if limits.reject_symlinks:
            reasons.append(f"symlink (never followed): {os.readlink(path)}")
    elif not path.is_file() and not limits.allow_special_files:
        reasons.append("not a regular file")
    try:
        metadata = path.lstat() if path.is_symlink() else path.stat()
    except OSError as exc:
        return IntakeAssessment(
            path=str(path), status=REJECTED, reasons=(f"cannot stat file: {exc}",)
        )
    size = metadata.st_size
    regular = stat.S_ISREG(metadata.st_mode)
    if size == 0 and not limits.allow_empty:
        reasons.append("empty file")
    if size > limits.max_size_bytes:
        reasons.append(f"oversized: {size} bytes exceeds the {limits.max_size_bytes}-byte limit")
    mode = stat.S_IMODE(metadata.st_mode)
    if mode & (stat.S_ISUID | stat.S_ISGID):
        reasons.append("setuid/setgid permission bit set")
    sha256 = ""
    complete = True
    if regular and not path.is_symlink():
        sha256, complete = _hash_capped(path, limits.max_size_bytes)
    status = ACCEPTED if not reasons else QUARANTINED
    return IntakeAssessment(
        path=str(path),
        status=status,
        reasons=tuple(reasons),
        size=size,
        sha256=sha256,
        sha256_complete=complete,
        regular_file=regular,
    )


# ------------------------------------------------------------------ quarantine
def quarantine_artifact(
    path: str | Path,
    store_dir: str | Path = DEFAULT_WORKSPACE,
    *,
    reasons: tuple[str, ...] = (),
    limits: IntakeLimits | None = None,
) -> QuarantineRecord:
    """Record and (when small enough) copy one quarantined file.

    The original is never moved or modified.  Files above the size limit are
    only described, so quarantining cannot itself exhaust the disk.
    """
    limits = limits or IntakeLimits()
    path = Path(path)
    assessment = assess_intake(path, limits)
    all_reasons = tuple(dict.fromkeys((*reasons, *assessment.reasons))) or ("quarantined",)
    identifier = (
        artifact_id_for(assessment.sha256)
        if assessment.sha256
        else f"qz-{_fallback_id(path, assessment.size)}"
    )
    record_dir = secure_dir(Path(store_dir) / QUARANTINE_SUBDIR / identifier)
    stored_path = ""
    if (
        assessment.regular_file
        and not path.is_symlink()
        and assessment.size <= limits.max_size_bytes
    ):
        destination = record_dir / _safe_filename(path.name)
        copy_private(path, destination)
        if os.name == "posix":
            os.chmod(destination, 0o400)
        stored_path = str(destination)
    record = QuarantineRecord(
        quarantine_id=identifier,
        original_path=str(path),
        status=QUARANTINED,
        reasons=all_reasons,
        size=assessment.size,
        sha256=assessment.sha256,
        sha256_complete=assessment.sha256_complete,
        stored_path=stored_path,
        quarantined_at=utc_now(),
    )
    secure_write_text(
        record_dir / _QUARANTINE_RECORD,
        json.dumps(record.to_dict(), indent=2) + "\n",
    )
    return record


# ------------------------------------------------------------------ intake
def intake_artifact(
    path: str | Path,
    source: str | None = None,
    *,
    store_dir: str | Path = DEFAULT_WORKSPACE,
    limits: IntakeLimits | None = None,
    operator: str = "",
    claimed_vendor: str = "",
    claimed_model: str = "",
    claimed_version: str = "",
    acquired_at: str = "",
    license_notes: str = "",
    scope_ref: str = "",
) -> IntakeResult:
    """Assess ``path`` and either import it or quarantine it.

    Rejected inputs (missing, unreadable) are returned with the reasons on the
    assessment and no artifact.  Nothing is ever extracted or executed here.
    """
    limits = limits or IntakeLimits()
    assessment = assess_intake(path, limits)
    if assessment.accepted:
        artifact = import_artifact(
            path,
            source=source,
            store_dir=store_dir,
            max_size_bytes=limits.max_size_bytes,
            operator=operator,
            claimed_vendor=claimed_vendor,
            claimed_model=claimed_model,
            claimed_version=claimed_version,
            acquired_at=acquired_at,
            license_notes=license_notes,
            scope_ref=scope_ref,
        )
        return IntakeResult(assessment=assessment, artifact=artifact)
    if assessment.status == QUARANTINED:
        record = quarantine_artifact(path, store_dir, reasons=assessment.reasons, limits=limits)
        return IntakeResult(assessment=assessment, quarantine=record)
    return IntakeResult(assessment=assessment)


# ------------------------------------------------------------------ internals
def _malformed_filename(name: str, max_length: int) -> bool:
    if not name or name in (".", ".."):
        return True
    if len(name) > max_length:
        return True
    if "/" in name or "\\" in name or "\x00" in name:
        return True
    return any(ord(char) < 32 or ord(char) == 127 for char in name)


def _hash_capped(path: Path, cap: int) -> tuple[str, bool]:
    """Hash at most ``cap`` bytes; ``complete`` is False when the file is longer."""
    digest = hashlib.sha256()
    remaining = cap
    complete = True
    with open(path, "rb") as handle:
        while remaining > 0:
            chunk = handle.read(min(_HASH_CHUNK, remaining))
            if not chunk:
                break
            digest.update(chunk)
            remaining -= len(chunk)
        if remaining == 0 and handle.read(1):
            complete = False
    return digest.hexdigest(), complete


def _fallback_id(path: Path, size: int) -> str:
    seed = hashlib.sha256(f"{path}:{size}".encode()).hexdigest()
    return seed[:12]


def _safe_filename(name: str) -> str:
    cleaned = "".join(char if char.isalnum() or char in "._-" else "_" for char in name)
    return (cleaned.strip("._") or "quarantined.bin")[:128]


__all__ = [
    "ACCEPTED",
    "DEFAULT_MAX_FILENAME_LENGTH",
    "QUARANTINED",
    "QUARANTINE_SUBDIR",
    "REJECTED",
    "IntakeAssessment",
    "IntakeLimits",
    "IntakeResult",
    "QuarantineRecord",
    "assess_intake",
    "intake_artifact",
    "quarantine_artifact",
]
