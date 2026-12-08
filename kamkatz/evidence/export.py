"""Signed, hash-verified engagement export and import for evidence.

An export is one JSON document containing every active artifact record, the
stored bytes of every referenced blob (base64) and a ``manifest_sha256`` over
``evidence_id -> sha256``.  The whole document is signed with
:mod:`kamkatz.evidence.signing`, so an import verifies *both* layers:

1. the signature (with the explicit signing-key identity), and
2. every blob's SHA-256, every artifact's recorded hash/size and the manifest.

If any check fails, nothing is written.  Imports never overwrite: an id that
already exists with the same content is skipped, and different content becomes
a new version linked by an :class:`~kamkatz.evidence.models.EvidenceCorrection`.

Reminder from §7 of the plan: hashes detect tampering, but an attacker with
full control of this filesystem can rewrite data and hashes together.  The
signature only helps when the verifier holds a key the attacker does not or
keeps a copy off-host.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from ..storage.io import is_safe_relative_path, secure_write_text
from .hashing import build_manifest, hash_artifact
from .models import (
    EvidenceArtifact,
    EvidenceCorrection,
    EvidenceIntegrityError,
    EvidenceValidationError,
    utc_now,
)
from .signing import (
    EvidenceSignature,
    sign_document,
    verify_document,
)
from .storage import EvidenceStore

__all__ = [
    "EXPORT_FORMAT",
    "EXPORT_SCHEMA_VERSION",
    "EvidenceExportError",
    "ImportResult",
    "export_engagement",
    "import_engagement",
    "verify_engagement",
]

EXPORT_FORMAT = "kamkatz-evidence-export"
EXPORT_SCHEMA_VERSION = 1
_SUPPORTED_VERSIONS: frozenset[int] = frozenset({EXPORT_SCHEMA_VERSION})


class EvidenceExportError(ValueError):
    """An engagement export is malformed or cannot be verified."""


@dataclass(frozen=True)
class ImportResult:
    """What one verified import did, by outcome."""

    imported: tuple[str, ...] = ()
    skipped: tuple[str, ...] = ()
    versioned: tuple[str, ...] = ()
    signature: EvidenceSignature | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "imported": list(self.imported),
            "skipped": list(self.skipped),
            "versioned": list(self.versioned),
            "key_id": self.signature.key_id if self.signature else "",
        }


def _canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _manifest_sha256(artifacts: list[EvidenceArtifact]) -> str:
    return hashlib.sha256(_canonical(build_manifest(artifacts))).hexdigest()


def _read_document(path: str | Path) -> dict[str, Any]:
    source = Path(path)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except OSError as exc:
        raise EvidenceExportError(f"{source}: cannot read export: {exc}") from exc
    except ValueError as exc:
        raise EvidenceExportError(f"{source}: export is not valid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise EvidenceExportError(f"{source}: export must be a JSON object")
    return document


def _check_header(document: Mapping[str, Any]) -> None:
    if document.get("format") != EXPORT_FORMAT:
        raise EvidenceExportError("not a KamKatz evidence export (missing format marker)")
    version = document.get("schema_version")
    if version not in _SUPPORTED_VERSIONS:
        raise EvidenceExportError(
            f"unsupported export schema_version {version!r}; this build reads {sorted(_SUPPORTED_VERSIONS)}"
        )


def export_engagement(
    store: EvidenceStore,
    path: str | Path,
    *,
    key_id: str,
    hmac_key: str | bytes,
    tool_version: str = "",
    created_at: str | None = None,
    audit_log: Any | None = None,
) -> EvidenceSignature:
    """Write a signed, self-verifying export of ``store`` and return its signature.

    Fails closed: an artifact whose blob is missing or does not match its hash
    aborts the export instead of shipping unverifiable evidence.
    """
    if not isinstance(store, EvidenceStore):
        raise TypeError("store must be an EvidenceStore")
    artifacts = store.artifacts()
    objects: dict[str, str] = {}
    for artifact in artifacts:
        if not artifact.sha256:
            continue
        data = store.read(artifact.evidence_id)
        if data is None:
            raise EvidenceIntegrityError(
                f"evidence {artifact.evidence_id!r} has no readable blob; refusing to export"
            )
        digest = hash_artifact(data)
        if digest != artifact.sha256:
            raise EvidenceIntegrityError(
                f"evidence {artifact.evidence_id!r} does not match its recorded hash; refusing to export"
            )
        objects[digest] = base64.b64encode(data).decode("ascii")
    manifest_sha256 = _manifest_sha256(artifacts)
    document: dict[str, Any] = {
        "format": EXPORT_FORMAT,
        "schema_version": EXPORT_SCHEMA_VERSION,
        "created_at": created_at or utc_now(),
        "tool_version": tool_version,
        "manifest_sha256": manifest_sha256,
        "artifacts": [artifact.to_dict() for artifact in artifacts],
        "objects": dict(sorted(objects.items())),
    }
    signed = sign_document(document, key_id=key_id, hmac_key=hmac_key)
    target = Path(path)
    secure_write_text(target, json.dumps(signed, indent=2, sort_keys=True) + "\n")
    if audit_log is not None:
        record = getattr(audit_log, "record_export", None)
        if record is not None:
            record(
                path=str(target),
                key_id=key_id,
                evidence_count=len(artifacts),
                manifest_sha256=manifest_sha256,
            )
    return EvidenceSignature.from_dict(signed["signature"])


def _decode_objects(document: Mapping[str, Any]) -> dict[str, bytes]:
    raw = document.get("objects", {})
    if not isinstance(raw, Mapping):
        raise EvidenceExportError("objects must be a mapping of sha256 -> base64")
    decoded: dict[str, bytes] = {}
    for digest, encoded in raw.items():
        if not isinstance(digest, str) or not isinstance(encoded, str):
            raise EvidenceExportError("objects entries must be sha256 -> base64 strings")
        try:
            data = base64.b64decode(encoded.encode("ascii"), validate=True)
        except (binascii.Error, UnicodeEncodeError) as exc:
            raise EvidenceExportError(f"object {digest}: invalid base64: {exc}") from exc
        if hash_artifact(data) != digest:
            raise EvidenceIntegrityError(f"object {digest}: content does not match its hash")
        decoded[digest] = data
    return decoded


def _load_artifacts(document: Mapping[str, Any]) -> list[EvidenceArtifact]:
    raw = document.get("artifacts", [])
    if not isinstance(raw, list):
        raise EvidenceExportError("artifacts must be a list")
    artifacts: list[EvidenceArtifact] = []
    seen: set[str] = set()
    for index, item in enumerate(raw):
        if not isinstance(item, Mapping):
            raise EvidenceExportError(f"artifacts[{index}] must be a mapping")
        try:
            artifact = EvidenceArtifact.from_dict(item)
        except EvidenceValidationError as exc:
            raise EvidenceExportError(f"artifacts[{index}] is invalid: {exc}") from exc
        if artifact.evidence_id in seen:
            raise EvidenceExportError(f"artifacts[{index}] repeats id {artifact.evidence_id!r}")
        seen.add(artifact.evidence_id)
        if artifact.path and not is_safe_relative_path(artifact.path):
            raise EvidenceExportError(f"artifacts[{index}] has an unsafe storage path {artifact.path!r}")
        artifacts.append(artifact)
    return artifacts


def verify_engagement(
    path: str | Path,
    *,
    hmac_key: str | bytes | None,
    expected_key_id: str | None = None,
) -> EvidenceSignature:
    """Verify signature, manifest and every blob of an export, returning it.

    Raises :class:`EvidenceSignatureError` or :class:`EvidenceExportError` /
    :class:`EvidenceIntegrityError` on any mismatch - there is no partial pass.
    """
    _, signature = _load_verified(path, hmac_key=hmac_key, expected_key_id=expected_key_id)
    return signature


def _load_verified(
    path: str | Path,
    *,
    hmac_key: str | bytes | None,
    expected_key_id: str | None = None,
) -> tuple[dict[str, Any], EvidenceSignature]:
    """Parse and fully verify one export, returning the exact verified document.

    Importers use this single read so the bytes they act on are the bytes that
    were verified (no re-read window).
    """
    document = _read_document(path)
    signature = verify_document(document, hmac_key=hmac_key, expected_key_id=expected_key_id)
    _check_header(document)
    artifacts = _load_artifacts(document)
    objects = _decode_objects(document)
    if _manifest_sha256(artifacts) != str(document.get("manifest_sha256") or ""):
        raise EvidenceIntegrityError("manifest_sha256 does not match the exported artifacts")
    for artifact in artifacts:
        if not artifact.sha256:
            continue
        data = objects.get(artifact.sha256)
        if data is None:
            raise EvidenceIntegrityError(
                f"evidence {artifact.evidence_id!r}: referenced object is missing from the export"
            )
        if artifact.size and artifact.size != len(data):
            raise EvidenceIntegrityError(
                f"evidence {artifact.evidence_id!r}: size does not match its recorded value"
            )
    return document, signature


def _next_version_id(store: EvidenceStore, evidence_id: str) -> str:
    known = {artifact.evidence_id for artifact in store.artifacts()}
    number = 1
    while True:
        candidate = f"{evidence_id}-v{number}"
        if candidate not in known and store.get(candidate) is None:
            return candidate
        number += 1


def import_engagement(
    path: str | Path,
    store: EvidenceStore,
    *,
    hmac_key: str | bytes | None,
    expected_key_id: str | None = None,
    operator: str = "",
    on_conflict: str = "version",
    audit_log: Any | None = None,
) -> ImportResult:
    """Verify and import one signed export into ``store``.

    Conflicts (same id, different content) are recorded as new versions by
    default, never overwritten.  ``on_conflict`` may be ``"version"``,
    ``"skip"`` or ``"reject"``.  Nothing is written until the whole export is
    verified.
    """
    if not isinstance(store, EvidenceStore):
        raise TypeError("store must be an EvidenceStore")
    if on_conflict not in ("version", "skip", "reject"):
        raise EvidenceExportError(f"unknown on_conflict policy {on_conflict!r}")
    document, signature = _load_verified(path, hmac_key=hmac_key, expected_key_id=expected_key_id)
    artifacts = _load_artifacts(document)
    objects = _decode_objects(document)
    imported: list[str] = []
    skipped: list[str] = []
    versioned: list[str] = []
    for artifact in artifacts:
        data = objects.get(artifact.sha256, b"") if artifact.sha256 else b""
        if len(data) > store.max_artifact_bytes:
            raise EvidenceValidationError(
                f"evidence {artifact.evidence_id!r} is larger than this store allows"
            )
        existing = store.get(artifact.evidence_id)
        if existing is not None and existing.sha256 == artifact.sha256:
            skipped.append(artifact.evidence_id)
            continue
        if existing is not None:
            if on_conflict == "skip":
                skipped.append(artifact.evidence_id)
                continue
            if on_conflict == "reject":
                raise EvidenceValidationError(
                    f"evidence {artifact.evidence_id!r} already exists with different content"
                )
            # Already present as an earlier imported version: stay idempotent.
            if any(
                other.sha256 == artifact.sha256
                and (
                    other.evidence_id == artifact.evidence_id
                    or other.evidence_id.startswith(f"{artifact.evidence_id}-v")
                )
                for other in store.artifacts()
            ):
                skipped.append(artifact.evidence_id)
                continue
            new_id = _next_version_id(store, artifact.evidence_id)
            correction = EvidenceCorrection(
                original_evidence_id=artifact.evidence_id,
                new_evidence_id=new_id,
                reason="imported newer version",
                operator=operator or "import",
            )
            replacement = replace(
                artifact,
                evidence_id=new_id,
                path="",
                timestamp=utc_now(),
            )
            store.import_artifact(replacement, data, correction=correction)
            versioned.append(new_id)
            continue
        store.import_artifact(artifact, data)
        imported.append(artifact.evidence_id)

    result = ImportResult(
        imported=tuple(imported),
        skipped=tuple(skipped),
        versioned=tuple(versioned),
        signature=signature,
    )
    if audit_log is not None:
        record = getattr(audit_log, "record_import", None)
        if record is not None:
            record(
                path=str(Path(path)),
                key_id=signature.key_id,
                imported=len(imported),
                skipped=len(skipped),
                versioned=len(versioned),
            )
    return result
