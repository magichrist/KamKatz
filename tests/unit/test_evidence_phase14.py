"""Phase 14: evidence model completeness, tamper evidence and signed export/import.

Code behavior only: temporary directories, no network, no subprocesses.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path

import pytest

from kamkatz.evidence.export import (
    export_engagement,
    import_engagement,
    verify_engagement,
)
from kamkatz.evidence.models import EvidenceArtifact, EvidenceIntegrityError, EvidenceValidationError
from kamkatz.evidence.signing import EvidenceSignatureError
from kamkatz.evidence.storage import EvidenceStore

KEY = "unit-test-signing-key"
KEY_ID = "ops-key-2026"


def _store(tmp_path: Path, name: str = "evidence", **kwargs) -> EvidenceStore:
    return EvidenceStore(tmp_path / name, **kwargs)


def _artifact(evidence_id: str = "ev-1", **kwargs) -> EvidenceArtifact:
    return EvidenceArtifact(evidence_id=evidence_id, run_id="run-1", **kwargs)


# ------------------------------------------------------------------ model §6
def test_evidence_model_carries_every_section_6_field() -> None:
    artifact = EvidenceArtifact(
        evidence_id="ev-1",
        run_id="run-1",
        asset_id="asset-1",
        finding_ids=("finding-1",),
        source_artifact_id="artifact-1",
        source_artifact_sha256="ab" * 32,
        evidence_type="http-response",
        timestamp="2026-01-02T03:04:05Z",
        clock_source="device-ntp",
        tool_name="curl",
        tool_version="8.5.0",
        tool_config_hash="cd" * 32,
        original_sha256="ef" * 32,
        sha256="12" * 32,
        redaction_state="redacted",
        custody_events=({"event": "collected"},),
        path="objects/12/12" + "12" * 30,
        access_classification="restricted",
        retention_metadata={"retain_until": "2027-01-01T00:00:00Z"},
    )
    assert artifact.collection_timestamp == artifact.timestamp
    assert artifact.derived_sha256 == artifact.sha256
    assert artifact.storage_location == artifact.path
    assert EvidenceArtifact.from_dict(artifact.to_dict()) == artifact


def test_legacy_record_still_loads_with_new_fields_defaulted() -> None:
    legacy = {"schema_version": "1.0", "evidence_id": "ev-1", "run_id": "run-1"}
    artifact = EvidenceArtifact.from_dict(legacy)
    assert artifact.evidence_type == ""
    assert artifact.source_artifact_id == ""
    assert artifact.clock_source == ""


# ------------------------------------------------------------------ tamper §7
def test_tampered_blob_is_detected(tmp_path: Path) -> None:
    store = _store(tmp_path)
    artifact = store.add(_artifact(), b"genuine bytes")
    path = store.root / artifact.path
    os.chmod(path, 0o600)
    path.write_bytes(b"attacker bytes")
    os.chmod(path, 0o444)
    assert store.verify("ev-1") is False
    assert store.verify_all() == ["ev-1"]


def test_tampered_manifest_is_detected(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.add(_artifact("ev-1"), b"one")
    assert store.verify_manifest() == []
    manifest = json.loads(store.manifest_path.read_text(encoding="utf-8"))
    manifest["artifacts"]["ev-1"] = "0" * 64
    store.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    assert store.verify_manifest() == ["ev-1"]


def test_manifest_hash_changes_when_evidence_changes(tmp_path: Path) -> None:
    store = _store(tmp_path)
    store.add(_artifact("ev-1"), b"one")
    before = store.manifest_sha256()
    store.add(_artifact("ev-2"), b"two")
    assert store.manifest_sha256() != before


# ------------------------------------------------------------------ export §7/§4
def test_signed_export_is_verified_and_imported(tmp_path: Path) -> None:
    source = _store(tmp_path, "source")
    source.add(_artifact("ev-1"), b"first payload")
    source.add(_artifact("ev-2", access_classification="restricted"), b"second payload")
    export_path = tmp_path / "engagement.json"
    signature = export_engagement(source, export_path, key_id=KEY_ID, hmac_key=KEY)
    assert signature.key_id == KEY_ID
    assert verify_engagement(export_path, hmac_key=KEY, expected_key_id=KEY_ID).key_id == KEY_ID

    target = _store(tmp_path, "target")
    result = import_engagement(export_path, target, hmac_key=KEY, expected_key_id=KEY_ID, operator="alice")
    assert result.imported == ("ev-1", "ev-2")
    assert target.read("ev-1") == b"first payload"
    assert target.get("ev-2").access_classification == "restricted"
    assert target.verify_all() == []


def test_import_with_wrong_key_is_rejected(tmp_path: Path) -> None:
    source = _store(tmp_path, "source")
    source.add(_artifact(), b"payload")
    export_path = tmp_path / "engagement.json"
    export_engagement(source, export_path, key_id=KEY_ID, hmac_key=KEY)
    target = _store(tmp_path, "target")
    with pytest.raises(EvidenceSignatureError):
        import_engagement(export_path, target, hmac_key="the-wrong-key")
    assert target.artifacts() == []


def test_import_without_key_or_with_wrong_key_identity_is_rejected(tmp_path: Path) -> None:
    source = _store(tmp_path, "source")
    source.add(_artifact(), b"payload")
    export_path = tmp_path / "engagement.json"
    export_engagement(source, export_path, key_id=KEY_ID, hmac_key=KEY)
    target = _store(tmp_path, "target")
    with pytest.raises(EvidenceSignatureError):
        import_engagement(export_path, target, hmac_key=None)
    with pytest.raises(EvidenceSignatureError, match="expected"):
        import_engagement(export_path, target, hmac_key=KEY, expected_key_id="other-key")
    assert target.artifacts() == []


def test_tampered_export_is_rejected_before_writing(tmp_path: Path) -> None:
    source = _store(tmp_path, "source")
    source.add(_artifact(), b"payload")
    export_path = tmp_path / "engagement.json"
    export_engagement(source, export_path, key_id=KEY_ID, hmac_key=KEY)
    document = json.loads(export_path.read_text(encoding="utf-8"))
    document["artifacts"][0]["access_classification"] = "public"
    export_path.write_text(json.dumps(document), encoding="utf-8")
    target = _store(tmp_path, "target")
    with pytest.raises(EvidenceSignatureError):
        import_engagement(export_path, target, hmac_key=KEY)
    assert target.artifacts() == []


def test_conflicting_content_becomes_a_new_version_not_an_overwrite(tmp_path: Path) -> None:
    first = _store(tmp_path, "first")
    first.add(_artifact("ev-1"), b"version one")
    second = _store(tmp_path, "second")
    second.add(_artifact("ev-1"), b"version two")

    export_path = tmp_path / "engagement.json"
    export_engagement(first, export_path, key_id=KEY_ID, hmac_key=KEY)
    result = import_engagement(export_path, second, hmac_key=KEY, operator="bob")

    assert result.versioned == ("ev-1-v1",)
    assert second.get("ev-1").sha256 == hashlib.sha256(b"version two").hexdigest()
    assert second.get("ev-1-v1").sha256 == hashlib.sha256(b"version one").hexdigest()
    assert len(second.corrections()) == 1
    correction = second.corrections()[0]
    assert correction.original_evidence_id == "ev-1"
    assert correction.new_evidence_id == "ev-1-v1"

    # re-importing the same export is idempotent: nothing is duplicated
    again = import_engagement(export_path, second, hmac_key=KEY)
    assert again.imported == () and again.versioned == ()


def test_retention_metadata_survives_export_and_import(tmp_path: Path) -> None:
    source = _store(tmp_path, "source")
    source.add(
        _artifact("ev-1", retention_metadata={"retain_until": "2027-06-01T00:00:00Z"}),
        b"payload",
    )
    export_path = tmp_path / "engagement.json"
    export_engagement(source, export_path, key_id=KEY_ID, hmac_key=KEY)
    target = _store(tmp_path, "target")
    import_engagement(export_path, target, hmac_key=KEY)
    assert target.get("ev-1").retention_metadata["retain_until"] == "2027-06-01T00:00:00Z"


def test_export_refuses_when_a_blob_no_longer_matches(tmp_path: Path) -> None:
    store = _store(tmp_path)
    artifact = store.add(_artifact(), b"payload")
    path = store.root / artifact.path
    os.chmod(path, 0o600)
    path.write_bytes(b"tampered")
    with pytest.raises(EvidenceIntegrityError):
        export_engagement(store, tmp_path / "out.json", key_id=KEY_ID, hmac_key=KEY)


# ------------------------------------------------------------------ media §8
def test_video_evidence_is_not_collected_unless_requested(tmp_path: Path) -> None:
    store = _store(tmp_path)
    with pytest.raises(EvidenceValidationError, match="video"):
        store.add(_artifact(mime_type="video/mp4"), b"fake video")
    allowed = _store(tmp_path, "allowed", allow_media=True)
    assert allowed.add(_artifact(mime_type="video/mp4"), b"fake video").size > 0


# ------------------------------------------------------------------ deletion §8
def test_deletion_removes_and_overwrites_the_blob(tmp_path: Path) -> None:
    store = _store(tmp_path)
    artifact = store.add(_artifact(), b"sensitive payload")
    path = store.root / artifact.path
    hardlink = tmp_path / "blob-hardlink"
    try:
        os.link(path, hardlink)
    except OSError:
        pytest.skip("hard links are not supported on this filesystem")
    store.delete("ev-1", force=True, reason="test", operator="alice")
    assert not path.exists()
    # the inode was overwritten before the directory entry was removed
    assert hardlink.read_bytes() != b"sensitive payload"
    assert set(hardlink.read_bytes()) <= {0}
    assert store.get("ev-1") is None
    reopened = _store(tmp_path)
    assert reopened.get("ev-1") is None


def test_stored_blob_permissions_stay_private(tmp_path: Path) -> None:
    if os.name != "posix":
        pytest.skip("POSIX permissions only")
    store = _store(tmp_path)
    artifact = store.add(_artifact(), b"payload")
    assert stat.S_IMODE((store.root / artifact.path).stat().st_mode) == 0o444
