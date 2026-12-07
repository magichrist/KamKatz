"""Unit tests for kamkatz.storage.migrations.

Code behavior only: no documentation files are read and no network is used.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from kamkatz.storage.migrations import (
    BUNDLE_FORMAT,
    CURRENT_SCHEMA_VERSION,
    SCHEMA_MIGRATIONS,
    Bundle,
    BundleError,
    SchemaVersionError,
    export_bundle,
    import_bundle,
    migrate_document,
    validate_document,
)

RUN_V1 = {
    "operator": "alice",
    "targets": ["10.0.0.0/24"],
    "target_count": 256,
    "started_at": 1000.0,
}
REPORT_V1 = {"tool": "kamkatz", "devices": [{"host": "10.0.0.1"}]}
SUPPRESSION_V1 = {
    "suppression_id": "sup-legacy",
    "finding_key": "10.0.0.1/80/-/x",
    "reason": "legacy",
    "operator": "bob",
    "created_at": 1000.0,
}


# ------------------------------------------------------------------ migration table
def test_current_schema_has_a_registered_upgrade_path() -> None:
    assert CURRENT_SCHEMA_VERSION == 2
    assert (1, 2) in SCHEMA_MIGRATIONS


def test_migrate_run_adds_stable_id_and_defaults() -> None:
    migrated = migrate_document(RUN_V1, 2, kind="run")
    assert migrated["schema_version"] == 2
    assert migrated["kind"] == "run"
    assert migrated["operator"] == "alice"
    assert migrated["targets"] == ["10.0.0.0/24"]
    assert migrated["run_id"].startswith("run-")
    # deterministic and idempotent
    assert migrate_document(RUN_V1, 2, kind="run")["run_id"] == migrated["run_id"]
    assert migrate_document(migrated, 2, kind="run") == migrated
    # the input is never mutated
    assert "schema_version" not in RUN_V1


def test_migrate_report_and_inventory_defaults() -> None:
    report = migrate_document(REPORT_V1, 2, kind="report")
    assert report["schema_version"] == 2
    assert report["tool"] == "kamkatz"
    assert report["devices"] == REPORT_V1["devices"]
    asset = migrate_document({"asset_id": "cam-1"}, 2, kind="inventory")
    assert asset["kind"] == "asset"


def test_migrate_suppression_registry_and_single_entry() -> None:
    registry = migrate_document(
        {"schema_version": 1, "suppressions": [dict(SUPPRESSION_V1)]}, 2, kind="suppression"
    )
    entry = registry["suppressions"][0]
    assert entry["scope_id"] == ""
    assert entry["accepted_risk"] is True
    assert entry["expires_at"] is None
    single = migrate_document(dict(SUPPRESSION_V1), 2, kind="suppression")
    assert single["scope_id"] == ""
    assert single["accepted_risk"] is True


def test_migrate_refuses_downgrade_and_unknown_target() -> None:
    with pytest.raises(SchemaVersionError, match="downgrade"):
        migrate_document({"schema_version": 2}, 1)
    with pytest.raises(SchemaVersionError, match="unsupported target"):
        migrate_document({"schema_version": 1}, 99)
    with pytest.raises(SchemaVersionError, match="unsupported schema_version"):
        migrate_document({"schema_version": 99}, 2)


def test_migrate_to_same_version_is_a_copy() -> None:
    document = {"schema_version": 2, "devices": []}
    migrated = migrate_document(document, 2)
    assert migrated == document
    migrated["devices"].append("x")
    assert document["devices"] == []


def test_unrelated_version_field_is_not_a_schema_version() -> None:
    # inventory documents legitimately carry a firmware "version" field
    asset = {"asset_id": "cam-1", "version": "5.5.0"}
    migrated = migrate_document(asset, 2, kind="inventory")
    assert migrated["schema_version"] == 2
    assert migrated["version"] == "5.5.0"


# ------------------------------------------------------------------ validation
def test_validate_document_reports_problems() -> None:
    assert validate_document({"schema_version": 1}) == []
    assert validate_document("not a document") == ["document is not a mapping"]
    problems = validate_document(
        {"schema_version": 2, "suppressions": [{"finding_key": "a/1/-/x"}]}, kind="suppression"
    )
    assert any("reason is required" in problem for problem in problems)
    assert any("operator is required" in problem for problem in problems)
    assert validate_document({"schema_version": 2}, target_version=1)


# ------------------------------------------------------------------ export / import
def test_export_v1_import_migrate_and_validate(tmp_path: Path) -> None:
    path = tmp_path / "bundle-v1.json"
    written = export_bundle(
        [RUN_V1],
        [{"asset_id": "cam-1", "host": "10.0.0.1"}],
        [{"evidence_id": "ev-1", "sha256": "ab" * 32}],
        [SUPPRESSION_V1],
        path,
        schema_version=1,
    )
    assert written == path
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw["format"] == BUNDLE_FORMAT
    assert raw["schema_version"] == 1
    assert raw["manifest"]["counts"] == {
        "runs": 1,
        "assets": 1,
        "evidence_manifest": 1,
        "suppressions": 1,
    }
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600

    bundle = import_bundle(path)
    assert isinstance(bundle, Bundle)
    assert bundle.schema_version == 1
    assert bundle.counts() == {"runs": 1, "assets": 1, "evidence": 1, "suppressions": 1}
    # v1 documents are unversioned on import...
    assert "schema_version" not in bundle.runs[0]

    migrated = bundle.migrate_to(2)
    assert migrated.schema_version == 2
    assert migrated.runs[0]["schema_version"] == 2
    assert migrated.runs[0]["run_id"].startswith("run-")
    assert migrated.suppressions[0]["accepted_risk"] is True
    assert migrated.validate() == []
    assert bundle.schema_version == 1  # the original bundle is untouched


def test_export_current_version_round_trip(tmp_path: Path) -> None:
    report = {"schema_version": 2, "tool": "kamkatz", "devices": [{"host": "10.0.0.1"}]}
    evidence = {"schema_version": 2, "evidence_id": "ev-1", "sha256": "cd" * 32}
    path = tmp_path / "bundle.json"
    export_bundle([report], [], evidence, [], path)
    bundle = import_bundle(path)
    assert bundle.schema_version == 2
    assert bundle.runs == [report]
    assert bundle.evidence_manifest == evidence
    assert bundle.validate() == []


def test_export_rejects_a_newer_document_than_the_bundle(tmp_path: Path) -> None:
    with pytest.raises(SchemaVersionError, match="v2"):
        export_bundle([{"schema_version": 2}], [], [], [], tmp_path / "b.json", schema_version=1)


def test_import_detects_manifest_tampering(tmp_path: Path) -> None:
    path = tmp_path / "bundle.json"
    export_bundle([RUN_V1], [], [], [], path, schema_version=1)
    document = json.loads(path.read_text(encoding="utf-8"))
    document["runs"][0]["operator"] = "mallory"
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(BundleError, match="manifest mismatch"):
        import_bundle(path)


def test_import_rejects_non_bundle_and_future_versions(tmp_path: Path) -> None:
    plain = tmp_path / "plain.json"
    plain.write_text(json.dumps({"hello": "world"}), encoding="utf-8")
    with pytest.raises(BundleError, match="not a KAMKATZ bundle"):
        import_bundle(plain)

    future = tmp_path / "future.json"
    future.write_text(
        json.dumps({"format": BUNDLE_FORMAT, "schema_version": 99}), encoding="utf-8"
    )
    with pytest.raises(SchemaVersionError, match="unsupported"):
        import_bundle(future)


def test_import_rejects_malformed_sections(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text(
        json.dumps({"format": BUNDLE_FORMAT, "schema_version": 1, "runs": "nope"}),
        encoding="utf-8",
    )
    with pytest.raises(BundleError, match="runs must be a list"):
        import_bundle(path)


def test_export_accepts_objects_with_to_dict(tmp_path: Path) -> None:
    class Record:
        def to_dict(self) -> dict:
            return {"run_id": "run-1", "targets": []}

    path = tmp_path / "bundle.json"
    export_bundle([Record()], [], [], [], path, schema_version=2)
    bundle = import_bundle(path)
    assert bundle.runs[0]["run_id"] == "run-1"


def test_export_rejects_non_document_items(tmp_path: Path) -> None:
    with pytest.raises(BundleError, match="must be a mapping"):
        export_bundle(["not-a-doc"], [], [], [], tmp_path / "b.json")
