"""Unit tests for kamkatz.evidence.hashing.

Code behavior only: temporary files, no network, no subprocesses.
"""

from __future__ import annotations

import hashlib
import json

import pytest

from kamkatz.evidence.hashing import (
    MANIFEST_SCHEMA_VERSION,
    build_manifest,
    hash_artifact,
    hash_file,
    manifest_entries,
    read_manifest,
    verify_artifact,
    write_manifest,
)
from kamkatz.evidence.models import EvidenceArtifact, EvidenceValidationError


def _artifact(evidence_id: str, data: bytes) -> EvidenceArtifact:
    return EvidenceArtifact(
        evidence_id=evidence_id,
        run_id="run-1",
        sha256=hash_artifact(data),
    )


def test_hash_artifact_matches_hashlib() -> None:
    assert hash_artifact(b"abc") == hashlib.sha256(b"abc").hexdigest()
    assert hash_artifact(b"") == hashlib.sha256(b"").hexdigest()


def test_hash_artifact_accepts_bytearray_and_memoryview() -> None:
    expected = hash_artifact(b"payload")
    assert hash_artifact(bytearray(b"payload")) == expected
    assert hash_artifact(memoryview(b"payload")) == expected


def test_hash_artifact_rejects_text() -> None:
    with pytest.raises(TypeError):
        hash_artifact("not bytes")  # type: ignore[arg-type]


def test_hash_file_matches_hash_artifact(tmp_path) -> None:
    path = tmp_path / "blob"
    path.write_bytes(b"hello evidence")
    assert hash_file(path) == hash_artifact(b"hello evidence")


def test_verify_artifact(tmp_path) -> None:
    path = tmp_path / "blob"
    path.write_bytes(b"evidence")
    digest = hash_artifact(b"evidence")
    assert verify_artifact(path, digest)
    assert verify_artifact(path, digest.upper())
    assert not verify_artifact(path, "0" * 64)
    assert not verify_artifact(path, "")
    assert not verify_artifact(tmp_path / "missing", digest)


def test_build_manifest_sorted_and_skips_withheld() -> None:
    manifest = build_manifest(
        [
            _artifact("ev-b", b"b"),
            EvidenceArtifact(evidence_id="ev-z", run_id="run-1", redaction_state="withheld"),
            _artifact("ev-a", b"a"),
        ]
    )
    assert manifest["schema_version"] == MANIFEST_SCHEMA_VERSION
    assert list(manifest["artifacts"]) == ["ev-a", "ev-b"]
    assert manifest["artifacts"]["ev-a"] == hash_artifact(b"a")


def test_manifest_roundtrip(tmp_path) -> None:
    manifest = build_manifest([_artifact("ev-1", b"one"), _artifact("ev-2", b"two")])
    path = write_manifest(manifest, tmp_path / "manifest.json")
    assert read_manifest(path) == manifest["artifacts"]
    stored = json.loads(path.read_text(encoding="utf-8"))
    assert stored["schema_version"] == MANIFEST_SCHEMA_VERSION


def test_read_manifest_accepts_legacy_bare_mapping(tmp_path) -> None:
    legacy = tmp_path / "legacy.json"
    legacy.write_text(json.dumps({"ev-1": hash_artifact(b"one")}), encoding="utf-8")
    assert read_manifest(legacy) == {"ev-1": hash_artifact(b"one")}


def test_manifest_entries_rejects_invalid_values() -> None:
    with pytest.raises(EvidenceValidationError):
        manifest_entries({"": "abc"})
    with pytest.raises(EvidenceValidationError):
        manifest_entries({"ev-1": ""})
    with pytest.raises(EvidenceValidationError):
        manifest_entries({"ev-1": 5})  # type: ignore[dict-item]
    with pytest.raises(EvidenceValidationError):
        manifest_entries({"artifacts": "not-a-mapping"})
