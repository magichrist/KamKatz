"""SHA-256 hashing and hash manifests for evidence artifacts.

Evidence is verifiable independently of the store that produced it: every
artifact records the SHA-256 of the bytes as stored, and a manifest maps
``evidence_id`` to that hash so an auditor can re-verify a whole run with one
small file.  Nothing here opens a network connection or executes content.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from .models import EvidenceArtifact, EvidenceValidationError

__all__ = [
    "MANIFEST_NAME",
    "MANIFEST_SCHEMA_VERSION",
    "build_manifest",
    "hash_artifact",
    "hash_file",
    "manifest_entries",
    "read_manifest",
    "verify_artifact",
    "write_manifest",
]

#: Default manifest file name inside an evidence store.
MANIFEST_NAME = "manifest.json"
#: Version of the manifest document written by :func:`build_manifest`.
MANIFEST_SCHEMA_VERSION = "1.0"
_CHUNK_SIZE = 1024 * 1024


def hash_artifact(data: bytes) -> str:
    """Return the SHA-256 hex digest of ``data``."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("hash_artifact expects bytes")
    return hashlib.sha256(bytes(data)).hexdigest()


def hash_file(path: str | Path) -> str:
    """Return the SHA-256 hex digest of a file, read in bounded chunks."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(_CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def verify_artifact(path: str | Path, expected_sha256: str) -> bool:
    """True when the file at ``path`` hashes to ``expected_sha256``.

    A missing file, a directory, unreadable content or an empty/ill-formed
    expected hash all answer ``False`` rather than raising.
    """
    expected = str(expected_sha256 or "").strip().lower()
    if not expected:
        return False
    try:
        return hash_file(path) == expected
    except OSError:
        return False


def build_manifest(artifacts: Iterable[EvidenceArtifact]) -> dict[str, Any]:
    """Build a deterministic manifest document for ``artifacts``.

    Withheld artifacts have no stored blob and are omitted: the manifest only
    lists content that can actually be verified.
    """
    entries: dict[str, str] = {}
    for artifact in artifacts:
        if not artifact.sha256:
            continue
        entries[artifact.evidence_id] = artifact.sha256
    return {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "artifacts": dict(sorted(entries.items())),
    }


def manifest_entries(manifest: Mapping[str, Any] | None) -> dict[str, str]:
    """Extract and validate the ``evidence_id -> sha256`` mapping.

    Accepts both the versioned document written by :func:`build_manifest` and
    a bare mapping, so hand-written manifests keep working.
    """
    if manifest is None:
        return {}
    if not isinstance(manifest, Mapping):
        raise EvidenceValidationError("manifest must be a mapping")
    raw: Any = manifest.get("artifacts", manifest) if "artifacts" in manifest else manifest
    if not isinstance(raw, Mapping):
        raise EvidenceValidationError("manifest artifacts must be a mapping")
    entries: dict[str, str] = {}
    for evidence_id, digest in raw.items():
        if not isinstance(evidence_id, str) or not evidence_id:
            raise EvidenceValidationError("manifest evidence ids must be non-empty strings")
        if not isinstance(digest, str) or not digest:
            raise EvidenceValidationError(f"manifest hash for {evidence_id!r} must be a string")
        entries[evidence_id] = digest.strip().lower()
    return dict(sorted(entries.items()))


def write_manifest(manifest: Mapping[str, Any], path: str | Path) -> Path:
    """Write a manifest as stable JSON and return the path."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": MANIFEST_SCHEMA_VERSION,
        "artifacts": manifest_entries(manifest),
    }
    target.write_text(
        json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True) + "\n",
        encoding="utf-8",
    )
    return target


def read_manifest(path: str | Path) -> dict[str, str]:
    """Read a manifest file and return its ``evidence_id -> sha256`` mapping."""
    target = Path(path)
    data = json.loads(target.read_text(encoding="utf-8"))
    return manifest_entries(data)
