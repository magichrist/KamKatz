"""Unit tests for vendor data-pack quality auditing.

Code only: every profile is an in-memory dict or a temporary YAML file.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from kamkatz.fingerprint.pack_quality import (
    ProfileQuality,
    QualityIssue,
    audit_directory,
    profile_quality,
)
from kamkatz.fingerprint.vendor import bundled_vendor_dir


def _fingerprint(
    observation_type: str = "http_title",
    pattern: str = "Acme",
    weight: float = 0.9,
    confidence: str = "high",
) -> dict[str, Any]:
    return {
        "observation_type": observation_type,
        "pattern": pattern,
        "weight": weight,
        "confidence": confidence,
        "source": "fixture:acme",
        "last_verified": "2026-01-01",
    }


def _profile(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "schema_version": 1,
        "profile_id": "acme",
        "kind": "manufacturer",
        "names": {"canonical": "Acme", "aliases": []},
        "fingerprints": [_fingerprint()],
        "rule_fixtures": [
            {
                "observation_type": "http_title",
                "pattern": "Acme",
                "positive": "Welcome to Acme",
                "negative": "Welcome to Other",
            }
        ],
        "review": {"status": "provisional", "reviewer": "audit", "rationale": "checked"},
        "version_history": [{"version": 1, "change": "initial", "source": "test"}],
        "status": "research",
    }
    data.update(overrides)
    return data


def _codes(report: ProfileQuality) -> set[str]:
    return {issue.code for issue in report.issues}


# --------------------------------------------------------------------- single profile


def test_clean_profile_has_no_issues() -> None:
    report = profile_quality(_profile())
    assert report.profile_id == "acme"
    assert report.errors == []
    assert report.warnings == []


def test_high_confidence_rule_requires_fixtures() -> None:
    report = profile_quality(_profile(rule_fixtures=[]))
    assert "missing-fixtures" in _codes(report)
    assert any(issue.severity == "error" for issue in report.issues)


def test_positive_fixture_must_match() -> None:
    data = _profile(
        rule_fixtures=[
            {
                "observation_type": "http_title",
                "pattern": "Acme",
                "positive": "Nothing relevant",
                "negative": "Other",
            }
        ]
    )
    assert "positive-fixture-mismatch" in _codes(profile_quality(data))


def test_negative_fixture_must_not_match() -> None:
    data = _profile(
        rule_fixtures=[
            {
                "observation_type": "http_title",
                "pattern": "Acme",
                "positive": "Acme",
                "negative": "Acme Corporation",  # still contains the pattern
            }
        ]
    )
    assert "negative-fixture-match" in _codes(profile_quality(data))


def test_fixture_for_undeclared_rule_is_a_schema_error() -> None:
    data = _profile(
        rule_fixtures=[
            {
                "observation_type": "onvif",
                "pattern": "Ghost",
                "positive": "Ghost",
                "negative": "Other",
            }
        ]
    )
    report = profile_quality(data)
    assert any("undeclared fingerprint" in issue.message for issue in report.issues)


def test_duplicate_fingerprint_is_reported() -> None:
    data = _profile(fingerprints=[_fingerprint(), _fingerprint()])
    assert "duplicate-fingerprint" in _codes(profile_quality(data))


def test_missing_source_is_an_error() -> None:
    fingerprint = _fingerprint()
    fingerprint["source"] = ""
    assert "missing-source" in _codes(profile_quality(_profile(fingerprints=[fingerprint])))


def test_missing_review_and_version_history_warn() -> None:
    data = _profile()
    data.pop("review")
    data.pop("version_history")
    codes = _codes(profile_quality(data))
    assert {"missing-review", "missing-version-history"} <= codes


def test_invalid_review_status_is_an_error() -> None:
    data = _profile(review={"status": "approved-by-nobody"})
    assert "bad-review-status" in _codes(profile_quality(data))


def test_verified_status_requires_fixtures() -> None:
    data = _profile(status="verified", fixtures=[])
    assert "verified-without-fixtures" in _codes(profile_quality(data))


def test_non_mapping_profile_is_rejected() -> None:
    report = profile_quality(["not", "a", "profile"])
    assert report.issues[0].code == "schema"


def test_quality_issue_severity_is_validated() -> None:
    import pytest

    with pytest.raises(ValueError):
        QualityIssue("fatal", "x", "message")


# --------------------------------------------------------------------- directory


def _write(directory: Path, name: str, data: dict[str, Any]) -> None:
    (directory / name).write_text(yaml.safe_dump(data), encoding="utf-8")


def test_duplicate_profile_ids_are_detected(tmp_path: Path) -> None:
    _write(tmp_path, "a.yaml", _profile(profile_id="same"))
    _write(tmp_path, "b.yaml", _profile(profile_id="same"))
    audit = audit_directory(tmp_path)
    assert "same" in audit.duplicate_ids
    assert any(issue.code == "duplicate-profile-id" for issue in audit.errors)


def test_audit_directory_reports_unreadable_yaml(tmp_path: Path) -> None:
    (tmp_path / "broken.yaml").write_text("not: [valid", encoding="utf-8")
    audit = audit_directory(tmp_path)
    assert any(issue.code == "unreadable" for issue in audit.errors)


# --------------------------------------------------------------------- bundled packs


def test_bundled_packs_are_unique_and_schema_clean() -> None:
    audit = audit_directory(bundled_vendor_dir())
    assert audit.duplicate_ids == {}
    assert audit.errors == []
    # The plan claimed 26 profiles; the repository honestly holds 22.
    assert len(audit.profiles) == 22


def test_bundled_high_confidence_rules_all_have_fixtures() -> None:
    audit = audit_directory(bundled_vendor_dir())
    missing = [
        issue
        for profile in audit.profiles
        for issue in profile.issues
        if issue.code in {"missing-fixtures", "positive-fixture-mismatch", "negative-fixture-match"}
    ]
    assert missing == []
