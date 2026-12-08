"""Content-addressed, append-only evidence storage.

Layout under the store root (all directories ``0700``)::

    journal.jsonl          append-only event log (``0600``)
    manifest.json          evidence id -> SHA-256 (``0600``)
    objects/<aa>/<digest>  stored blobs (``0444``)

Blobs are addressed by the SHA-256 of the bytes *as stored*, so identical
evidence is stored once and every artifact stays independently verifiable.
Redaction (and, optionally, privacy scrubbing) runs before a single byte is
written.  Records are immutable: re-adding an id or correcting evidence never
overwrites the original blob or journal entry - corrections append a new
artifact and a linking :class:`~kamkatz.evidence.models.EvidenceCorrection`.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import threading
from collections.abc import Mapping
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .hashing import (
    MANIFEST_NAME,
    build_manifest,
    hash_artifact,
    hash_file,
    read_manifest,
    verify_artifact,
)
from .models import (
    EVIDENCE_SCHEMA_VERSION,
    EvidenceArtifact,
    EvidenceConflictError,
    EvidenceCorrection,
    EvidenceIntegrityError,
    EvidenceValidationError,
    RedactionState,
    utc_now,
)
from .redaction import MAX_INPUT_CHARS, Redactor

__all__ = ["DEFAULT_EVIDENCE_ROOT", "JOURNAL_NAME", "OBJECTS_DIR", "EvidenceStore"]

#: Default store location for the CLI.
DEFAULT_EVIDENCE_ROOT = Path(".kamkatz-evidence")
#: Name of the append-only event journal inside a store.
JOURNAL_NAME = "journal.jsonl"
#: Sub-directory holding content-addressed blobs.
OBJECTS_DIR = "objects"

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

#: Privacy-mode patterns, applied in order (URLs before their host parts).
_PRIVACY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("stream-url", re.compile(r"(?i)\b(?:rtsps?|rtmp|mms|ftp|sftp|ssh|telnet|https?)://[^\s\"'<>]+")),
    ("mac", re.compile(r"(?i)\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b")),
    (
        "serial",
        re.compile(
            r"(?i)\b(?:serial(?:[-_ ]?(?:number|no|#))?|s/n)\s*[:=#]?\s*[A-Za-z0-9][A-Za-z0-9._-]{3,}"
        ),
    ),
    ("location", re.compile(r"(?i)\b(?:latitude|longitude|lat|lon|lng|gps)\s*[:=]\s*-?\d+(?:\.\d+)?\b")),
    ("ipv4", re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")),
    (
        "hostname",
        re.compile(
            r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
            r"(?:local|lan|home|internal|corp|localdomain|com|net|org|io|cn|de|ru|jp|kr|tw|uk)\b"
        ),
    ),
)


def _privacy_scrub_text(text: str) -> str:
    for _label, pattern in _PRIVACY_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text


def _privacy_scrub_value(value: Any) -> Any:
    if isinstance(value, str):
        return _privacy_scrub_text(value)
    if isinstance(value, Mapping):
        return {
            _privacy_scrub_text(str(key)): _privacy_scrub_value(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_privacy_scrub_value(item) for item in value]
    return value


def _ensure_private_dir(path: Path) -> Path:
    """Create ``path`` as ``0700`` if missing; never chmod an existing directory.

    Existing directories may be the operator's own (``--dir ~`` must not turn
    their home into ``0700``), so only directories this call creates get the
    restrictive mode.  Files written inside are always ``0600``.
    """
    path = Path(path)
    if path.is_dir():
        return path
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if os.name == "posix":
        os.chmod(path, 0o700)
    return path


def _write_all(descriptor: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(descriptor, view)
        view = view[written:]


def _append_private_line(path: Path, line: str) -> None:
    flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    try:
        _write_all(descriptor, line.encode("utf-8"))
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    if os.name == "posix":
        os.chmod(path, 0o600)


def _write_private_text(path: Path, text: str) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    try:
        _write_all(descriptor, text.encode("utf-8"))
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    if os.name == "posix":
        os.chmod(path, 0o600)


def _secure_unlink(path: Path) -> None:
    """Best-effort overwrite-then-unlink of one evidence blob.

    This is *not* a guaranteed erasure primitive: copy-on-write filesystems,
    journaling, SSD wear-levelling, snapshots and backups can all retain the
    old blocks.  It only ensures the file's current content is overwritten
    before the directory entry disappears, which is the strongest thing a
    userspace tool can do portably.  Operators needing provable destruction
    must combine this with full-disk encryption and key destruction.
    """
    if os.name == "posix":
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
    try:
        size = path.stat().st_size
        with open(path, "r+b", buffering=0) as handle:
            zeroes = b"\x00" * 65536
            remaining = size
            while remaining > 0:
                chunk = zeroes[: min(remaining, len(zeroes))]
                handle.write(chunk)
                remaining -= len(chunk)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError:
        pass
    with contextlib.suppress(FileNotFoundError):
        path.unlink()


def _parse_deadline(value: Any) -> datetime | None:
    """Parse a retention deadline; unparsable values mean 'never expires'."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    try:
        return datetime.fromtimestamp(float(text), tz=timezone.utc)
    except (OverflowError, ValueError):
        pass
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _retention_value(metadata: Mapping[str, Any]) -> tuple[str, Any] | None:
    for key in ("retain_until", "expires_at", "delete_after"):
        value = metadata.get(key)
        if value not in (None, ""):
            return key, value
    return None


class EvidenceStore:
    """Persistent, content-addressed evidence store.

    The journal is the source of truth: on construction it is replayed into
    memory, so a store can be reopened, copied or audited later and still
    answers exactly what was recorded.  A malformed journal line is an
    integrity error, never silently skipped.
    """

    def __init__(
        self,
        root: str | Path = DEFAULT_EVIDENCE_ROOT,
        *,
        redactor: Redactor | None = None,
        privacy_mode: bool = False,
        allow_media: bool = False,
        max_artifact_bytes: int = MAX_INPUT_CHARS,
    ) -> None:
        if isinstance(max_artifact_bytes, bool) or max_artifact_bytes < 1:
            raise ValueError("max_artifact_bytes must be a positive integer")
        self.root = Path(root)
        self._redactor = redactor if redactor is not None else Redactor()
        self._privacy_mode = bool(privacy_mode)
        self._allow_media = bool(allow_media)
        self._max_artifact_bytes = max_artifact_bytes
        self._lock = threading.RLock()
        self._artifacts: dict[str, EvidenceArtifact] = {}
        self._corrections: list[EvidenceCorrection] = []
        self._deleted: dict[str, dict[str, Any]] = {}
        self._ensure_layout()
        self._replay_journal()

    # ------------------------------------------------------------------ layout
    @property
    def journal_path(self) -> Path:
        return self.root / JOURNAL_NAME

    @property
    def manifest_path(self) -> Path:
        return self.root / MANIFEST_NAME

    @property
    def objects_root(self) -> Path:
        return self.root / OBJECTS_DIR

    @property
    def privacy_mode(self) -> bool:
        return self._privacy_mode

    @property
    def allow_media(self) -> bool:
        return self._allow_media

    @property
    def max_artifact_bytes(self) -> int:
        return self._max_artifact_bytes

    def _ensure_layout(self) -> None:
        _ensure_private_dir(self.root)
        _ensure_private_dir(self.objects_root)
        for path in (self.journal_path, self.manifest_path):
            if path.is_file() and os.name == "posix":
                os.chmod(path, 0o600)

    # ------------------------------------------------------------------ journal
    def _replay_journal(self) -> None:
        if not self.journal_path.is_file():
            return
        for number, line in enumerate(
            self.journal_path.read_text(encoding="utf-8").splitlines(), start=1
        ):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError as exc:
                raise EvidenceIntegrityError(
                    f"{self.journal_path}: line {number} is not valid JSON"
                ) from exc
            if not isinstance(event, Mapping):
                raise EvidenceIntegrityError(f"{self.journal_path}: line {number} is not an object")
            kind = event.get("event")
            try:
                if kind == "evidence_added":
                    artifact = EvidenceArtifact.from_dict(event.get("artifact"))
                    self._register_loaded(artifact)
                elif kind == "evidence_corrected":
                    artifact = EvidenceArtifact.from_dict(event.get("artifact"))
                    correction = EvidenceCorrection.from_dict(event.get("correction"))
                    self._register_loaded(artifact)
                    self._corrections.append(correction)
                elif kind == "evidence_deleted":
                    evidence_id = str(event.get("evidence_id") or "")
                    if evidence_id not in self._artifacts:
                        raise EvidenceIntegrityError(
                            f"deletion of unknown evidence {evidence_id!r} on line {number}"
                        )
                    del self._artifacts[evidence_id]
                    self._deleted[evidence_id] = dict(event)
                else:
                    raise EvidenceIntegrityError(f"unknown journal event {kind!r} on line {number}")
            except (EvidenceValidationError, KeyError) as exc:
                raise EvidenceIntegrityError(
                    f"{self.journal_path}: line {number} is invalid: {exc}"
                ) from exc

    def _register_loaded(self, artifact: EvidenceArtifact) -> None:
        if artifact.evidence_id in self._artifacts or artifact.evidence_id in self._deleted:
            raise EvidenceIntegrityError(f"evidence {artifact.evidence_id!r} recorded twice")
        self._artifacts[artifact.evidence_id] = artifact

    def _append_event(self, event: Mapping[str, Any]) -> None:
        line = json.dumps(dict(event), sort_keys=True, separators=(",", ":"), ensure_ascii=True)
        _append_private_line(self.journal_path, line + "\n")

    # ------------------------------------------------------------------ content
    def _decode(self, data: bytes) -> tuple[str, str]:
        try:
            return "utf-8", data.decode("utf-8")
        except UnicodeDecodeError:
            # latin-1 maps every byte to one char and round-trips exactly, so a
            # binary blob survives redaction unchanged except for matched spans.
            return "latin-1", data.decode("latin-1")

    def _redact_text(self, text: str) -> str:
        if len(text) > MAX_INPUT_CHARS:
            raise EvidenceValidationError(
                f"artifact text exceeds {MAX_INPUT_CHARS} characters; "
                "split it or store it with redaction_state='withheld'"
            )
        return self._redactor.redact_text(text)

    def _sanitize(self, data: bytes) -> bytes:
        encoding, text = self._decode(data)
        text = self._redact_text(text)
        if self._privacy_mode:
            text = _privacy_scrub_text(text)
        return text.encode(encoding)

    def _prepare(
        self, data: bytes, requested_state: str
    ) -> tuple[bytes, str, str, str]:
        """Return ``(stored_bytes, sha256, state, relative_path)`` before writing."""
        state = RedactionState(requested_state).value
        if state == RedactionState.WITHHELD.value:
            return b"", "", state, ""
        if len(data) > self._max_artifact_bytes:
            raise EvidenceValidationError(
                f"artifact is {len(data)} bytes, over the {self._max_artifact_bytes}-byte limit"
            )
        stored = self._sanitize(data)
        if stored != data and state == RedactionState.RAW.value:
            state = RedactionState.REDACTED.value
        digest = hash_artifact(stored)
        return stored, digest, state, f"{OBJECTS_DIR}/{digest[:2]}/{digest}"

    def _write_object(self, digest: str, data: bytes) -> Path:
        directory = _ensure_private_dir(self.objects_root / digest[:2])
        path = directory / digest
        if path.is_symlink():
            raise EvidenceIntegrityError(f"stored object path is a symlink: {path}")
        if path.exists():
            if not verify_artifact(path, digest):
                raise EvidenceIntegrityError(f"stored object {digest} does not match its hash")
            return path
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        try:
            descriptor = os.open(path, flags, 0o600)
        except FileExistsError:
            if not verify_artifact(path, digest):
                raise EvidenceIntegrityError(f"stored object {digest} does not match its hash") from None
            return path
        try:
            _write_all(descriptor, data)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        if os.name == "posix":
            os.chmod(path, 0o444)
        return path

    def _resolve_object(self, relative: str) -> Path:
        path = (self.root / relative).resolve()
        root = self.root.resolve()
        if path != root and root not in path.parents:
            raise EvidenceIntegrityError(f"evidence path escapes the store: {relative!r}")
        return path

    # ------------------------------------------------------------------ writes
    def add(self, artifact: EvidenceArtifact, data: bytes | str) -> EvidenceArtifact:
        """Store ``data`` for ``artifact`` and return the persisted record.

        The artifact id must be new: evidence is immutable, and a correction is
        the supported way to supersede it.  Content is redacted before writing.
        """
        if not isinstance(artifact, EvidenceArtifact):
            raise TypeError("artifact must be an EvidenceArtifact")
        if not _SAFE_ID_RE.fullmatch(artifact.evidence_id):
            raise EvidenceValidationError(
                f"evidence_id {artifact.evidence_id!r} must match {_SAFE_ID_RE.pattern}"
            )
        payload = self._as_bytes(data)
        original_digest = hash_artifact(payload)
        with self._lock:
            if artifact.evidence_id in self._artifacts or artifact.evidence_id in self._deleted:
                raise EvidenceConflictError(
                    f"evidence {artifact.evidence_id!r} already exists; use correct() to supersede it"
                )
            self._require_collectable(artifact)
            artifact = self._privacy_filter_artifact(artifact)
            stored, digest, state, relative = self._prepare(payload, artifact.redaction_state)
            if artifact.sha256 and artifact.sha256 != digest:
                raise EvidenceValidationError(
                    "artifact sha256 does not match the stored (redacted) content; "
                    "leave sha256 empty and let the store compute it"
                )
            if relative:
                self._write_object(digest, stored)
            artifact = self._replace_storage_fields(artifact, digest, len(stored), state, relative)
            artifact = replace(
                artifact,
                original_sha256=original_digest,
                clock_source=artifact.clock_source or "system-utc",
                custody_events=(
                    *artifact.custody_events,
                    {"event": "collected", "timestamp": utc_now(), "stored_sha256": digest},
                ),
            )
            self._append_event(
                {
                    "event": "evidence_added",
                    "schema_version": EVIDENCE_SCHEMA_VERSION,
                    "artifact": artifact.to_dict(),
                }
            )
            self._artifacts[artifact.evidence_id] = artifact
            self._write_manifest()
            return artifact

    def correct(
        self,
        evidence_id: str,
        new_data: bytes | str,
        reason: str,
        operator: str,
    ) -> tuple[EvidenceArtifact, EvidenceCorrection]:
        """Supersede ``evidence_id`` with a new artifact version.

        The original artifact and blob are left untouched; the returned pair is
        the new artifact and the correction event linking it to the original.
        """
        payload = self._as_bytes(new_data)
        original_digest = hash_artifact(payload)
        with self._lock:
            original = self._artifacts.get(evidence_id)
            if original is None:
                raise EvidenceValidationError(f"unknown evidence {evidence_id!r}")
            if not reason.strip():
                raise EvidenceValidationError("a correction requires a reason")
            if not operator.strip():
                raise EvidenceValidationError("a correction requires the operator identity")
            new_id = self._next_correction_id(evidence_id)
            stored, digest, state, relative = self._prepare(
                payload, RedactionState.REDACTED.value
            )
            if relative:
                self._write_object(digest, stored)
            timestamp = utc_now()
            replacement = self._replace_storage_fields(
                EvidenceArtifact(
                    evidence_id=new_id,
                    run_id=original.run_id,
                    asset_id=original.asset_id,
                    check_id=original.check_id,
                    check_version=original.check_version,
                    target_id=original.target_id,
                    source_protocol=original.source_protocol,
                    mime_type=original.mime_type,
                    timestamp=timestamp,
                    redaction_state=state,
                    retention_metadata=dict(original.retention_metadata),
                    secret_reference=original.secret_reference,
                    original_sha256=original_digest,
                    custody_events=(
                        {
                            "event": "corrected",
                            "timestamp": timestamp,
                            "supersedes": evidence_id,
                            "stored_sha256": digest,
                        },
                    ),
                ),
                digest,
                len(stored),
                state,
                relative,
            )
            correction = EvidenceCorrection(
                original_evidence_id=evidence_id,
                new_evidence_id=new_id,
                reason=reason,
                operator=operator,
                timestamp=timestamp,
            )
            self._append_event(
                {
                    "event": "evidence_corrected",
                    "schema_version": EVIDENCE_SCHEMA_VERSION,
                    "artifact": replacement.to_dict(),
                    "correction": correction.to_dict(),
                }
            )
            self._artifacts[new_id] = replacement
            self._corrections.append(correction)
            self._write_manifest()
            return replacement, correction

    def import_artifact(
        self,
        artifact: EvidenceArtifact,
        data: bytes | str,
        *,
        correction: EvidenceCorrection | None = None,
    ) -> EvidenceArtifact:
        """Store already-sanitized bytes from a verified engagement export.

        Unlike :meth:`add`, the content is *not* redacted again: an export
        contains what was stored at collection time, and re-redacting would
        change the bytes and break the exported hash.  Callers must therefore
        only pass content whose hash was verified against a signed export
        (see :mod:`kamkatz.evidence.export`).  The recorded SHA-256, size and
        object path are always recomputed from ``data`` and must agree with
        the artifact, so a tampered blob is rejected here as well.

        ``correction`` links the imported artifact to an older version when
        an evidence id already exists with different content; the original is
        never overwritten.
        """
        if not isinstance(artifact, EvidenceArtifact):
            raise TypeError("artifact must be an EvidenceArtifact")
        if not _SAFE_ID_RE.fullmatch(artifact.evidence_id):
            raise EvidenceValidationError(
                f"evidence_id {artifact.evidence_id!r} must match {_SAFE_ID_RE.pattern}"
            )
        payload = self._as_bytes(data)
        digest = hash_artifact(payload)
        with self._lock:
            existing = self._artifacts.get(artifact.evidence_id)
            if existing is not None:
                if existing.sha256 == digest:
                    return existing
                raise EvidenceConflictError(
                    f"evidence {artifact.evidence_id!r} already exists with different content"
                )
            if artifact.evidence_id in self._deleted:
                raise EvidenceConflictError(
                    f"evidence {artifact.evidence_id!r} was deleted and cannot be re-imported"
                )
            if artifact.sha256 and artifact.sha256 != digest:
                raise EvidenceIntegrityError(
                    f"imported evidence {artifact.evidence_id!r} does not match its recorded hash"
                )
            if artifact.size and artifact.size != len(payload):
                raise EvidenceIntegrityError(
                    f"imported evidence {artifact.evidence_id!r} does not match its recorded size"
                )
            if correction is not None:
                if correction.new_evidence_id != artifact.evidence_id:
                    raise EvidenceValidationError(
                        "correction.new_evidence_id must equal the imported artifact id"
                    )
                if correction.original_evidence_id not in self._artifacts:
                    raise EvidenceValidationError(
                        f"correction references unknown evidence {correction.original_evidence_id!r}"
                    )
            relative = ""
            if artifact.sha256:
                self._write_object(digest, payload)
                relative = f"{OBJECTS_DIR}/{digest[:2]}/{digest}"
            elif payload:
                raise EvidenceIntegrityError(
                    f"evidence {artifact.evidence_id!r} has no recorded hash but carries content"
                )
            stored = replace(
                artifact,
                sha256=digest if artifact.sha256 else "",
                size=len(payload),
                path=relative,
                custody_events=(
                    *artifact.custody_events,
                    {"event": "imported", "timestamp": utc_now(), "stored_sha256": digest},
                ),
            )
            if correction is None:
                event: dict[str, Any] = {
                    "event": "evidence_added",
                    "schema_version": EVIDENCE_SCHEMA_VERSION,
                    "artifact": stored.to_dict(),
                }
            else:
                event = {
                    "event": "evidence_corrected",
                    "schema_version": EVIDENCE_SCHEMA_VERSION,
                    "artifact": stored.to_dict(),
                    "correction": correction.to_dict(),
                }
            self._append_event(event)
            self._artifacts[stored.evidence_id] = stored
            if correction is not None:
                self._corrections.append(correction)
            self._write_manifest()
            return stored

    def delete(
        self,
        evidence_id: str,
        *,
        reason: str = "",
        operator: str = "",
        force: bool = False,
        now: datetime | None = None,
    ) -> EvidenceArtifact:
        """Remove evidence whose retention deadline passed (or ``force``).

        A tombstone stays in the journal forever; the blob is removed only when
        no other active artifact still references the same content.
        """
        with self._lock:
            artifact = self._artifacts.get(evidence_id)
            if artifact is None:
                raise EvidenceValidationError(f"unknown evidence {evidence_id!r}")
            if not force and not self._is_expired(artifact, now or datetime.now(timezone.utc)):
                raise EvidenceValidationError(
                    f"evidence {evidence_id!r} is not past its retention deadline; pass force=True"
                )
            event = {
                "event": "evidence_deleted",
                "schema_version": EVIDENCE_SCHEMA_VERSION,
                "evidence_id": evidence_id,
                "reason": reason,
                "operator": operator,
                "timestamp": utc_now(),
            }
            self._append_event(event)
            del self._artifacts[evidence_id]
            self._deleted[evidence_id] = event
            if artifact.sha256 and not any(
                other.sha256 == artifact.sha256 for other in self._artifacts.values()
            ):
                path = self._resolve_object(artifact.path)
                if path.is_file():
                    _secure_unlink(path)
            self._write_manifest()
            return artifact

    def purge_expired(self, *, now: datetime | None = None) -> list[str]:
        """Delete every artifact past its retention deadline; return their ids."""
        moment = now or datetime.now(timezone.utc)
        with self._lock:
            expired = [
                artifact.evidence_id
                for artifact in self._sorted_artifacts()
                if self._is_expired(artifact, moment)
            ]
            for evidence_id in expired:
                self.delete(
                    evidence_id,
                    reason="retention deadline passed",
                    operator="retention-policy",
                    now=moment,
                )
            return expired

    # ------------------------------------------------------------------ reads
    def get(self, evidence_id: str) -> EvidenceArtifact | None:
        with self._lock:
            return self._artifacts.get(evidence_id)

    def read(self, evidence_id: str) -> bytes | None:
        """Return the stored bytes, or ``None`` for unknown/withheld/deleted evidence."""
        with self._lock:
            artifact = self._artifacts.get(evidence_id)
            if artifact is None or not artifact.path:
                return None
            path = self._resolve_object(artifact.path)
        try:
            return path.read_bytes()
        except OSError:
            return None

    def verify(self, evidence_id: str) -> bool:
        """True when the stored blob still hashes to the recorded SHA-256."""
        with self._lock:
            artifact = self._artifacts.get(evidence_id)
            if artifact is None or not artifact.path or not artifact.sha256:
                return False
            try:
                path = self._resolve_object(artifact.path)
            except EvidenceIntegrityError:
                return False
        return verify_artifact(path, artifact.sha256)

    def verify_all(self) -> list[str]:
        """Return the ids of artifacts whose stored content fails verification."""
        return [
            artifact.evidence_id
            for artifact in self.artifacts()
            if not self.verify(artifact.evidence_id)
        ]

    def manifest_sha256(self) -> str:
        """SHA-256 of the current ``manifest.json`` (empty when missing)."""
        with self._lock:
            if not self.manifest_path.is_file():
                return ""
            return hash_file(self.manifest_path)

    def verify_manifest(self) -> list[str]:
        """Return evidence ids where ``manifest.json`` disagrees with the journal.

        An empty list means the on-disk manifest still lists exactly the active
        artifacts and their recorded hashes.  Because the manifest is itself
        just a file, this detects accidental or partial tampering only; it does
        not stop an attacker who can rewrite both the manifest and the journal
        (see :mod:`kamkatz.evidence.signing` for exports that leave the host).
        """
        with self._lock:
            expected = {
                artifact.evidence_id: artifact.sha256
                for artifact in self._sorted_artifacts()
                if artifact.sha256
            }
            if not self.manifest_path.is_file():
                return sorted(expected)
            try:
                stored = read_manifest(self.manifest_path)
            except (OSError, ValueError) as exc:
                raise EvidenceIntegrityError(
                    f"{self.manifest_path}: manifest is unreadable or malformed: {exc}"
                ) from exc
            problems = {
                evidence_id
                for evidence_id, digest in expected.items()
                if stored.get(evidence_id) != digest
            }
            problems.update(evidence_id for evidence_id in stored if evidence_id not in expected)
            return sorted(problems)

    def list_for_run(self, run_id: str) -> list[EvidenceArtifact]:
        with self._lock:
            return sorted(
                (artifact for artifact in self._artifacts.values() if artifact.run_id == run_id),
                key=lambda artifact: artifact.evidence_id,
            )

    def artifacts(self) -> list[EvidenceArtifact]:
        with self._lock:
            return self._sorted_artifacts()

    def corrections(self, evidence_id: str | None = None) -> list[EvidenceCorrection]:
        with self._lock:
            if evidence_id is None:
                return list(self._corrections)
            return [
                correction
                for correction in self._corrections
                if evidence_id in (correction.original_evidence_id, correction.new_evidence_id)
            ]

    def manifest(self) -> dict[str, Any]:
        with self._lock:
            return build_manifest(self._sorted_artifacts())

    def write_manifest(self) -> Path:
        """Rewrite ``manifest.json`` from the active artifacts; return its path."""
        with self._lock:
            self._write_manifest()
            return self.manifest_path

    def retention_report(self, *, now: datetime | None = None) -> dict[str, Any]:
        """Summarize what is retained, what expired and what is on legal hold."""
        moment = now or datetime.now(timezone.utc)
        with self._lock:
            artifacts = self._sorted_artifacts()
            by_state = {state.value: 0 for state in RedactionState}
            for artifact in artifacts:
                by_state[artifact.redaction_state] = by_state.get(artifact.redaction_state, 0) + 1
            deadlines: dict[str, str] = {}
            expired: list[dict[str, str]] = []
            legal_hold: list[str] = []
            for artifact in artifacts:
                value = _retention_value(artifact.retention_metadata)
                if value is None:
                    continue
                field_name, raw = value
                deadlines[artifact.evidence_id] = f"{field_name}={raw}"
                if artifact.retention_metadata.get("legal_hold"):
                    legal_hold.append(artifact.evidence_id)
                elif self._is_expired(artifact, moment):
                    expired.append(
                        {"evidence_id": artifact.evidence_id, "deadline": f"{field_name}={raw}"}
                    )
            return {
                "schema_version": EVIDENCE_SCHEMA_VERSION,
                "root": str(self.root),
                "artifact_count": len(artifacts),
                "total_bytes": sum(artifact.size for artifact in artifacts),
                "by_redaction_state": dict(sorted(by_state.items())),
                "corrections": len(self._corrections),
                "deleted": len(self._deleted),
                "deadlines": dict(sorted(deadlines.items())),
                "expired": expired,
                "legal_hold": sorted(legal_hold),
                "privacy_mode": self._privacy_mode,
            }

    def __len__(self) -> int:
        with self._lock:
            return len(self._artifacts)

    # ------------------------------------------------------------------ helpers
    def _sorted_artifacts(self) -> list[EvidenceArtifact]:
        return [self._artifacts[key] for key in sorted(self._artifacts)]

    def _next_correction_id(self, evidence_id: str) -> str:
        number = 1
        while True:
            candidate = f"{evidence_id}-c{number}"
            if candidate not in self._artifacts and candidate not in self._deleted:
                return candidate
            number += 1

    def _is_expired(self, artifact: EvidenceArtifact, now: datetime) -> bool:
        if artifact.retention_metadata.get("legal_hold"):
            return False
        value = _retention_value(artifact.retention_metadata)
        if value is None:
            return False
        deadline = _parse_deadline(value[1])
        return deadline is not None and deadline <= now

    def _require_collectable(self, artifact: EvidenceArtifact) -> None:
        """Reject video content unless the operator explicitly enabled it.

        Captured video is bulky, privacy-sensitive and rarely needed as
        evidence; §8 requires it to be collected only on request.
        """
        if self._allow_media:
            return
        mime = artifact.mime_type.lower()
        kind = artifact.evidence_type.lower()
        if mime.startswith("video/") or kind in ("video", "media-video"):
            raise EvidenceValidationError(
                "video evidence is not collected unless explicitly requested; "
                "construct the store with allow_media=True"
            )

    def _privacy_filter_artifact(self, artifact: EvidenceArtifact) -> EvidenceArtifact:
        if not self._privacy_mode:
            return artifact
        is_screenshot = artifact.mime_type.lower().startswith("image/") or (
            "screenshot" in artifact.check_id.lower()
        )
        return replace(
            artifact,
            asset_id=_privacy_scrub_text(artifact.asset_id),
            target_id=_privacy_scrub_text(artifact.target_id),
            retention_metadata=_privacy_scrub_value(dict(artifact.retention_metadata)),
            redaction_state=(
                RedactionState.WITHHELD.value if is_screenshot else artifact.redaction_state
            ),
        )

    @staticmethod
    def _replace_storage_fields(
        artifact: EvidenceArtifact,
        digest: str,
        size: int,
        state: str,
        relative: str,
    ) -> EvidenceArtifact:
        return replace(
            artifact,
            sha256=digest,
            size=size,
            redaction_state=state,
            path=relative,
        )

    @staticmethod
    def _as_bytes(data: bytes | str) -> bytes:
        if isinstance(data, str):
            return data.encode("utf-8")
        if isinstance(data, (bytearray, memoryview)):
            return bytes(data)
        if isinstance(data, bytes):
            return data
        raise TypeError("evidence data must be bytes or str")

    def _write_manifest(self) -> None:
        manifest = build_manifest(self._sorted_artifacts())
        payload = json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=True) + "\n"
        _write_private_text(self.manifest_path, payload)
