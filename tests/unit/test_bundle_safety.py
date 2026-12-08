"""Unit tests for bundle import safety and migration data preservation.

Code behavior only: temporary files, no network, no subprocesses.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kamkatz.storage.migrations import (
    BUNDLE_FORMAT,
    BundleError,
    SchemaVersionError,
    export_bundle,
    import_bundle,
    migrate_document,
)


def test_migration_preserves_existing_user_data() -> None:
    original = {
        "operator": "alice",
        "targets": ["10.0.0.0/24"],
        "notes": "customer-owned NVR, maintenance window 02:00",
        "custom": {"ticket": "SEC-42"},
        "started_at": 1000.0,
    }
    migrated = migrate_document(original, 2, kind="run")
    assert migrated["operator"] == "alice"
    assert migrated["targets"] == ["10.0.0.0/24"]
    assert migrated["notes"] == original["notes"]
    assert migrated["custom"] == {"ticket": "SEC-42"}
    assert migrated["started_at"] == 1000.0
    # the source document is untouched
    assert "schema_version" not in original


def test_newer_schema_fails_with_a_clear_message() -> None:
    with pytest.raises(SchemaVersionError, match="newer"):
        migrate_document({"schema_version": 99}, 2)


def test_import_rejects_path_traversal_in_the_evidence_manifest(tmp_path: Path) -> None:
    path = tmp_path / "bundle.json"
    path.write_text(
        json.dumps(
            {
                "format": BUNDLE_FORMAT,
                "schema_version": 1,
                "runs": [],
                "assets": [],
                "suppressions": [],
                "evidence_manifest": [
                    {"evidence_id": "ev-1", "path": "../../etc/passwd", "sha256": "ab" * 32}
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(BundleError, match="traversal"):
        import_bundle(path)


def test_import_accepts_a_normal_relative_evidence_path(tmp_path: Path) -> None:
    digest = "ab" * 32
    path = tmp_path / "bundle.json"
    path.write_text(
        json.dumps(
            {
                "format": BUNDLE_FORMAT,
                "schema_version": 1,
                "runs": [],
                "assets": [],
                "suppressions": [],
                "evidence_manifest": [
                    {"evidence_id": "ev-1", "path": f"objects/{digest[:2]}/{digest}", "sha256": digest}
                ],
            }
        ),
        encoding="utf-8",
    )
    bundle = import_bundle(path)
    assert bundle.counts()["evidence"] == 1


def test_export_import_preserves_document_hashes_and_fields(tmp_path: Path) -> None:
    run = {"schema_version": 2, "run_id": "run-1", "operator": "alice", "targets": []}
    path = tmp_path / "bundle.json"
    export_bundle([run], [], [], [], path, tool_version="0.1.0")
    bundle = import_bundle(path)
    assert bundle.tool_version == "0.1.0"
    assert bundle.runs == [run]
