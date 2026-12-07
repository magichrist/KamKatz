"""Unit tests for the versioned report schema and migration hook.

Code behavior only: no documentation files are read and no output is rendered
to a terminal.
"""

from __future__ import annotations

import json

import pytest

from kamkatz.reporting.schema import (
    REPORT_SCHEMA_VERSION,
    ReportDocument,
    ReportMigrationError,
    ReportValidationError,
    migrate_report,
    register_migration,
    validate_report,
)
from kamkatz.storage.database import RunRecord


def _run(**kwargs) -> RunRecord:
    defaults = {
        "run_id": "run-1",
        "started_at": "2026-01-01T00:00:00Z",
        "finished_at": "2026-01-01T00:01:00Z",
        "status": "completed",
    }
    defaults.update(kwargs)
    return RunRecord(**defaults)


def _doc(**kwargs) -> ReportDocument:
    defaults = {
        "run": _run(),
        "findings": [
            {
                "finding_id": "f-1",
                "title": "Exposed login",
                "severity": "high",
                "evidence_ids": ["ev-1"],
            }
        ],
        "evidence_refs": ["ev-1"],
        "generated_at": "2026-01-02T00:00:00Z",
    }
    defaults.update(kwargs)
    return ReportDocument(**defaults)


def test_schema_version_constant() -> None:
    assert REPORT_SCHEMA_VERSION == "2.0"


def test_valid_document_has_no_errors() -> None:
    assert validate_report(_doc()) == []


def test_missing_required_fields_are_reported() -> None:
    errors = validate_report({"schema_version": "2.0"})
    assert any("run" in error for error in errors)
    assert any("generated_at" in error for error in errors)


def test_unsupported_schema_version_is_reported() -> None:
    errors = validate_report(
        {"schema_version": "1.0", "run": _run().to_dict(), "generated_at": "now"}
    )
    assert any("schema_version" in error for error in errors)


def test_unknown_evidence_reference_is_reported() -> None:
    doc = _doc(findings=[{"finding_id": "f-1", "title": "t", "evidence_ids": ["ev-404"]}])
    assert any("ev-404" in error for error in validate_report(doc))


def test_duplicate_evidence_references_are_reported() -> None:
    payload = _doc().raw_dict()
    payload["evidence_refs"] = ["ev-1", "ev-1"]
    assert any("duplicates" in error for error in validate_report(payload))
    # constructing a document dedupes instead
    assert _doc(evidence_refs=["ev-1", "ev-1"]).evidence_refs == ("ev-1",)


def test_invalid_run_status_is_reported() -> None:
    payload = _doc().raw_dict()
    payload["run"]["status"] = "exploded"
    assert any("run.status" in error for error in validate_report(payload))


def test_non_mapping_entries_are_rejected_at_construction() -> None:
    with pytest.raises(ReportValidationError):
        _doc(findings=["not-a-mapping"])
    with pytest.raises(ReportValidationError):
        _doc(assets=["not-a-mapping"])


def test_invalid_attribute_types_are_rejected_at_construction() -> None:
    with pytest.raises(ReportValidationError):
        _doc(generated_at="")
    with pytest.raises(ReportValidationError):
        _doc(stats="not-a-mapping")
    with pytest.raises(ReportValidationError):
        _doc(schema_version="v2")


def test_to_dict_is_redacted_and_stably_ordered() -> None:
    doc = _doc(
        findings=[
            {"finding_id": "f-2", "title": "b", "severity": "low", "password": "hunter2"},
            {"finding_id": "f-1", "title": "a", "severity": "critical"},
        ],
        assets=[{"asset_id": "a-2"}, {"asset_id": "a-1"}],
    )
    payload = doc.to_dict()
    assert [finding["finding_id"] for finding in payload["findings"]] == ["f-1", "f-2"]
    assert [asset["asset_id"] for asset in payload["assets"]] == ["a-1", "a-2"]
    assert payload["findings"][1]["password"] == "[REDACTED]"
    assert json.dumps(payload, sort_keys=True) == json.dumps(doc.to_dict(), sort_keys=True)


def test_migration_hook_rewrites_legacy_shape() -> None:
    legacy = {"devices": [{"host": "10.0.0.1"}], "findings": []}
    migrated = migrate_report(legacy, "1.0", "2.0")
    assert migrated["schema_version"] == "2.0"
    assert migrated["assets"] == [{"host": "10.0.0.1"}]
    assert "devices" not in migrated
    assert migrated["generated_at"]
    # the input document is never modified
    assert "schema_version" not in legacy
    assert "devices" in legacy


def test_migration_without_a_path_is_rejected() -> None:
    with pytest.raises(ReportMigrationError):
        migrate_report({"a": 1}, "0.9", "2.0")
    with pytest.raises(ReportMigrationError):
        migrate_report({"a": 1}, "2.0", "3.0")
    with pytest.raises(ReportMigrationError):
        migrate_report({"a": 1}, "2.0", "not-a-version")


def test_register_migration_extends_the_chain() -> None:
    @register_migration("9.0", "9.1")
    def _bump(doc: dict) -> dict:
        updated = dict(doc)
        updated["extra"] = True
        return updated

    migrated = migrate_report({"schema_version": "9.0"}, "9.0", "9.1")
    assert migrated["schema_version"] == "9.1"
    assert migrated["extra"] is True
