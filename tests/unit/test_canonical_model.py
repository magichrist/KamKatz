"""Unit tests for the canonical model and canonical bundles.

Code behavior only: temporary files, no network, no subprocesses.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from kamkatz.storage.canonical import (
    CANONICAL_BUNDLE_FORMAT,
    SCHEMA_VERSION,
    Artifact,
    Asset,
    CanonicalBundleError,
    CanonicalIntegrityError,
    CanonicalSchemaError,
    CanonicalValidationError,
    Evidence,
    Relationship,
    Run,
    content_hash,
    derive_identity_key,
    export_canonical_bundle,
    import_canonical_bundle,
    new_id,
)

MAC = "aa:bb:cc:dd:ee:ff"
DIGEST = "ab" * 32
OTHER = "cd" * 32


def _document_digest(document: object) -> str:
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


# ------------------------------------------------------------------ identity
def test_identity_key_survives_address_change() -> None:
    before = derive_identity_key(mac=MAC, model="DS-2CD")
    after = derive_identity_key(mac=MAC, model="DS-2CD")
    assert before == after
    assert before.startswith("id-")
    # the key never embeds an address
    assert "10." not in before
    assert derive_identity_key(serial="SER-1") == derive_identity_key(serial="ser-1")


def test_identity_key_differs_for_different_hardware() -> None:
    assert derive_identity_key(mac=MAC) != derive_identity_key(mac="11:22:33:44:55:66")


def test_identity_key_requires_some_evidence() -> None:
    with pytest.raises(CanonicalValidationError):
        derive_identity_key()


def test_asset_rejects_an_ip_address_as_identity() -> None:
    with pytest.raises(CanonicalValidationError, match="IP address"):
        Asset(asset_id="asset-1", identity_key="10.0.0.5")
    # an address is allowed as an observed address, just never as identity
    asset = Asset(asset_id="asset-1", identity_key=derive_identity_key(mac=MAC), addresses=("10.0.0.5",))
    assert asset.addresses == ("10.0.0.5",)


def test_new_id_is_opaque_and_unique() -> None:
    first, second = new_id("asset"), new_id("asset")
    assert first.startswith("asset-") and second.startswith("asset-")
    assert first != second
    assert "10." not in first


def test_content_hash_identifies_content_not_asset() -> None:
    assert content_hash(b"same") == content_hash("same")
    assert content_hash(b"same") != content_hash(b"different")


# ------------------------------------------------------------------ schema
def test_from_dict_rejects_a_newer_schema_with_a_clear_message() -> None:
    with pytest.raises(CanonicalSchemaError, match="newer"):
        Asset.from_dict({"asset_id": "asset-1", "identity_key": "id-x", "schema_version": 99})


def test_record_round_trip_carries_schema_version() -> None:
    asset = Asset(asset_id="asset-1", identity_key=derive_identity_key(mac=MAC))
    document = asset.to_dict()
    assert document["schema_version"] == SCHEMA_VERSION
    assert Asset.from_dict(document) == asset


def test_artifact_requires_a_content_hash_and_lineage() -> None:
    with pytest.raises(CanonicalValidationError, match="sha256"):
        Artifact(artifact_id="art-1", artifact_type="capture", sha256="")
    derived = Artifact(
        artifact_id="art-2",
        artifact_type="media",
        sha256=DIGEST,
        source_artifact_sha256s=(OTHER,),
        transformation={"tool": "ffmpeg", "version": "6.0"},
    )
    assert derived.source_artifact_sha256s == (OTHER,)
    assert derived.transformation["tool"] == "ffmpeg"


def test_relationship_rejects_self_links() -> None:
    with pytest.raises(CanonicalValidationError):
        Relationship(
            relationship_id="rel-1",
            source_asset_id="asset-1",
            target_asset_id="asset-1",
            relation_type="peer",
        )


# ------------------------------------------------------------------ bundle
def _records() -> dict[str, list]:
    asset_a = Asset(asset_id="asset-1", identity_key=derive_identity_key(mac=MAC), addresses=("10.0.0.1",))
    asset_b = Asset(
        asset_id="asset-2", identity_key=derive_identity_key(serial="SER-2"), addresses=("10.0.0.2",)
    )
    relationship = Relationship(
        relationship_id="rel-1",
        source_asset_id="asset-1",
        target_asset_id="asset-2",
        relation_type="streams_to",
        confidence=0.8,
        evidence_ids=("ev-1",),
    )
    artifact = Artifact(
        artifact_id="art-1",
        artifact_type="capture",
        sha256=DIGEST,
        size=128,
        object_key=f"objects/{DIGEST[:2]}/{DIGEST}",
    )
    evidence = Evidence(
        evidence_id="ev-1",
        evidence_type="capture-manifest",
        source_artifact_sha256=DIGEST,
        asset_id="asset-1",
        derived_sha256=OTHER,
        tool_name="dumpcap",
        tool_version="4.2.0",
        storage_location=f"objects/{DIGEST[:2]}/{DIGEST}",
    )
    run = Run(run_id="run-1", action_class="capture", status="completed")
    return {
        "assets": [asset_a, asset_b],
        "relationships": [relationship],
        "artifacts": [artifact],
        "evidence": [evidence],
        "runs": [run],
    }


def test_bundle_round_trip_preserves_relationships_hashes_and_versions(tmp_path: Path) -> None:
    path = tmp_path / "bundle.json"
    export_canonical_bundle(_records(), path, app_version="0.1.0")
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw["format"] == CANONICAL_BUNDLE_FORMAT
    assert raw["app_version"] == "0.1.0"
    assert raw["schema_version"] == SCHEMA_VERSION

    bundle = import_canonical_bundle(path)
    assert bundle.app_version == "0.1.0"
    assert bundle.schema_version == SCHEMA_VERSION
    relationship = bundle.relationships()[0]
    assert relationship["relationship_id"] == "rel-1"
    assert relationship["evidence_ids"] == ["ev-1"]
    assert bundle.section("artifacts")[0]["sha256"] == DIGEST
    assert bundle.section("evidence")[0]["source_artifact_sha256"] == DIGEST
    assert bundle.counts()["relationships"] == 1


def test_bundle_detects_tampering(tmp_path: Path) -> None:
    path = tmp_path / "bundle.json"
    export_canonical_bundle(_records(), path)
    document = json.loads(path.read_text(encoding="utf-8"))
    document["sections"]["relationships"][0]["confidence"] = 0.99
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(CanonicalIntegrityError, match="modified after export"):
        import_canonical_bundle(path)


def _rewrite_with_manifest(path: Path, mutate) -> None:
    document = json.loads(path.read_text(encoding="utf-8"))
    mutate(document)
    for entry in document["manifest"]["records"]:
        section, index = entry["section"], entry["index"]
        entry["sha256"] = _document_digest(document["sections"][section][index])
    path.write_text(json.dumps(document), encoding="utf-8")


def test_import_rejects_path_traversal_even_with_a_valid_manifest(tmp_path: Path) -> None:
    path = tmp_path / "bundle.json"
    export_canonical_bundle(_records(), path)

    def mutate(document: dict) -> None:
        document["sections"]["artifacts"][0]["object_key"] = "../../etc/passwd"

    _rewrite_with_manifest(path, mutate)
    with pytest.raises(CanonicalBundleError, match="traversal"):
        import_canonical_bundle(path)


def test_export_rejects_path_traversal(tmp_path: Path) -> None:
    artifact = Artifact(
        artifact_id="art-1", artifact_type="capture", sha256=DIGEST, object_key="/etc/passwd"
    )
    with pytest.raises(CanonicalBundleError, match="traversal"):
        export_canonical_bundle({"artifacts": [artifact]}, tmp_path / "bundle.json")


def test_import_rejects_a_newer_bundle_schema(tmp_path: Path) -> None:
    path = tmp_path / "bundle.json"
    export_canonical_bundle(_records(), path)
    document = json.loads(path.read_text(encoding="utf-8"))
    document["schema_version"] = 99
    document["manifest"]["schema_version"] = 99
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(CanonicalSchemaError, match="newer"):
        import_canonical_bundle(path)


def test_import_rejects_a_non_canonical_document(tmp_path: Path) -> None:
    path = tmp_path / "plain.json"
    path.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
    with pytest.raises(CanonicalBundleError, match="not a KAMKATZ canonical bundle"):
        import_canonical_bundle(path)
