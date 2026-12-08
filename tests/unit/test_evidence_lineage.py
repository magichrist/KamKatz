"""Unit tests for evidence lineage, custody and content addressing.

Code behavior only: temporary directories, no network, no subprocesses.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from kamkatz.evidence.models import EvidenceArtifact
from kamkatz.evidence.redaction import Redactor
from kamkatz.evidence.storage import EvidenceStore


def _store(tmp_path: Path, **kwargs) -> EvidenceStore:
    return EvidenceStore(tmp_path / "evidence", **kwargs)


def _artifact(evidence_id: str = "ev-1", **kwargs) -> EvidenceArtifact:
    return EvidenceArtifact(evidence_id=evidence_id, run_id="run-1", **kwargs)


def test_blobs_are_content_addressed_and_verified(tmp_path: Path) -> None:
    store = _store(tmp_path)
    first = store.add(_artifact("ev-1"), b"payload")
    second = store.add(_artifact("ev-2"), b"payload")
    digest = hashlib.sha256(b"payload").hexdigest()
    assert first.sha256 == digest
    assert first.path == second.path == f"objects/{digest[:2]}/{digest}"
    assert (store.root / first.path).name == digest
    assert store.verify("ev-1") and store.verify("ev-2")

    path = store.root / first.path
    os.chmod(path, 0o600)
    path.write_bytes(b"tampered")
    os.chmod(path, 0o444)
    assert not store.verify("ev-1")


def test_add_records_original_and_derived_hashes(tmp_path: Path) -> None:
    store = _store(tmp_path)
    artifact = store.add(_artifact(), b"plain")
    assert artifact.original_sha256 == hashlib.sha256(b"plain").hexdigest()
    assert artifact.sha256 == hashlib.sha256(b"plain").hexdigest()
    assert artifact.custody_events[0]["event"] == "collected"


def test_redaction_keeps_the_original_hash_distinct(tmp_path: Path) -> None:
    secret = "canary-SECRET-123"
    store = _store(tmp_path, redactor=Redactor([secret]))
    raw = f"Authorization: Bearer {secret}".encode()
    artifact = store.add(_artifact(), raw)
    assert artifact.redaction_state == "redacted"
    assert artifact.original_sha256 == hashlib.sha256(raw).hexdigest()
    assert artifact.sha256 == hashlib.sha256((store.root / artifact.path).read_bytes()).hexdigest()
    assert artifact.original_sha256 != artifact.sha256


def test_lineage_and_tool_provenance_are_preserved(tmp_path: Path) -> None:
    store = _store(tmp_path)
    source = "ab" * 32
    artifact = store.add(
        _artifact(
            source_artifact_sha256=source,
            finding_ids=("finding-1", "finding-1"),
            tool_name="tshark",
            tool_version="4.2.0",
            tool_config_hash="cd" * 32,
            access_classification="restricted",
        ),
        b"derived",
    )
    assert artifact.source_artifact_sha256 == source
    assert artifact.finding_ids == ("finding-1",)
    assert artifact.tool_name == "tshark"
    assert artifact.access_classification == "restricted"


def test_correction_is_a_new_version_with_custody(tmp_path: Path) -> None:
    store = _store(tmp_path)
    original = store.add(_artifact(), b"first")
    corrected, correction = store.correct("ev-1", b"second", "wrong capture", "alice")
    assert corrected.evidence_id == "ev-1-c1"
    assert corrected.original_sha256 == hashlib.sha256(b"second").hexdigest()
    assert corrected.custody_events[0]["event"] == "corrected"
    assert corrected.custody_events[0]["supersedes"] == "ev-1"
    assert correction.new_evidence_id == corrected.evidence_id
    # the original is untouched
    assert store.get("ev-1").sha256 == original.sha256


def test_record_round_trip_includes_new_fields() -> None:
    artifact = EvidenceArtifact(
        evidence_id="ev-1",
        run_id="run-1",
        source_artifact_sha256="ab" * 32,
        finding_ids=("finding-1",),
        tool_name="nmap",
        original_sha256="cd" * 32,
        custody_events=({"event": "collected"},),
        access_classification="restricted",
    )
    assert EvidenceArtifact.from_dict(artifact.to_dict()) == artifact


def test_old_record_without_new_fields_still_loads() -> None:
    legacy = {
        "schema_version": "1.0",
        "evidence_id": "ev-1",
        "run_id": "run-1",
        "sha256": "ab" * 32,
    }
    artifact = EvidenceArtifact.from_dict(legacy)
    assert artifact.source_artifact_sha256 == ""
    assert artifact.finding_ids == ()
    assert artifact.custody_events == ()
    assert artifact.access_classification == "internal"
