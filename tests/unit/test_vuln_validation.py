"""Unit tests for vulnerability catalog validation."""

from __future__ import annotations

from pathlib import Path

import yaml

from kamkatz.core.models import Severity
from kamkatz.firmware.version_parser import FirmwareRange, Version
from kamkatz.vuln.knowledge_base import VulnerabilityKnowledgeBase
from kamkatz.vuln.models import (
    AffectedProduct,
    CVSSScore,
    FindingConfidence,
    Reference,
    VulnerabilityEntry,
)
from kamkatz.vuln.validation import validate_catalog, validate_entry


def _entry(**overrides: object) -> VulnerabilityEntry:
    base: dict = {
        "entry_id": "acme-cam-bypass",
        "schema_version": "1.0",
        "title": "ACME camera bypass",
        "severity": Severity.HIGH,
        "confidence": FindingConfidence.POSSIBLE,
        "cves": ["CVE-2021-12345"],
        "cwe": ["CWE-287"],
        "cvss": [
            CVSSScore(
                "3.1",
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                9.8,
                "critical",
            )
        ],
        "references": [Reference("https://nvd.nist.gov/vuln/detail/CVE-2021-12345", "nvd")],
        "affected_products": [AffectedProduct(vendor="ACME")],
    }
    base.update(overrides)
    return VulnerabilityEntry(**base)  # type: ignore[arg-type]


# ------------------------------------------------------------- valid entries
def test_valid_entry_has_no_errors() -> None:
    assert validate_entry(_entry()) == []


def test_entry_without_optional_data_is_valid() -> None:
    entry = _entry(cvss=[], cwe=[], references=[], cves=[])
    assert validate_entry(entry) == []


# --------------------------------------------------------------- identity
def test_empty_entry_id_and_title_are_errors() -> None:
    errors = validate_entry(_entry(entry_id="", title=""))
    assert any("entry_id" in error for error in errors)
    assert any("title" in error for error in errors)


def test_entry_id_must_be_a_lowercase_slug() -> None:
    assert any("slug" in error for error in validate_entry(_entry(entry_id="ACME Cam!")))


def test_unsupported_schema_version_is_an_error() -> None:
    errors = validate_entry(_entry(schema_version="9.9"))
    assert any("schema_version" in error for error in errors)


# ------------------------------------------------------------------- ids
def test_invalid_cve_format_is_an_error() -> None:
    errors = validate_entry(_entry(cves=["CVE-21-1", "not-a-cve"]))
    assert sum("invalid CVE" in error for error in errors) == 2


def test_valid_cve_with_long_sequence_is_accepted() -> None:
    assert validate_entry(_entry(cves=["CVE-2024-1234567"])) == []


def test_invalid_cwe_format_is_an_error() -> None:
    assert any("invalid CWE" in error for error in validate_entry(_entry(cwe=["CWE-abc"])))


# ------------------------------------------------------------------ cvss
def test_cvss_base_score_outside_range_is_an_error() -> None:
    score = CVSSScore("3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 11.0)
    assert any("outside 0..10" in error for error in validate_entry(_entry(cvss=[score])))


def test_cvss_vector_version_mismatch_is_an_error() -> None:
    score = CVSSScore("3.0", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8)
    assert any("does not start with" in error for error in validate_entry(_entry(cvss=[score])))


def test_cvss2_vector_with_prefix_is_an_error() -> None:
    score = CVSSScore("2.0", "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P", 7.5)
    assert any("no 'CVSS:' prefix" in error for error in validate_entry(_entry(cvss=[score])))


def test_valid_cvss2_vector_is_accepted() -> None:
    score = CVSSScore("2.0", "AV:N/AC:L/Au:N/C:P/I:P/A:P", 7.5)
    assert validate_entry(_entry(cvss=[score])) == []


def test_unsupported_cvss_version_is_an_error() -> None:
    score = CVSSScore("1.0", "AV:N", 5.0)
    assert any("unsupported CVSS version" in error for error in validate_entry(_entry(cvss=[score])))


# ------------------------------------------------------------- references
def test_reference_url_and_source_are_validated() -> None:
    refs = [Reference("ftp://example.test/x", "vendor"), Reference("https://x", "rumour")]
    errors = validate_entry(_entry(references=refs))
    assert any("not an http(s) URL" in error for error in errors)
    assert any("unknown reference source" in error for error in errors)


# --------------------------------------------------------- firmware ranges
def _product(**range_fields: object) -> AffectedProduct:
    return AffectedProduct(
        vendor="ACME",
        firmware_range=FirmwareRange(**range_fields),  # type: ignore[arg-type]
    )


def test_affected_from_after_affected_to_is_an_error() -> None:
    product = _product(affected_from=Version(2, 0, 0), affected_to=Version(1, 0, 0))
    errors = validate_entry(_entry(affected_products=[product]))
    assert any("is after affected_to" in error for error in errors)


def test_fixed_from_must_be_after_affected_to() -> None:
    product = _product(affected_to=Version(1, 4, 2), fixed_from=Version(1, 4, 2))
    errors = validate_entry(_entry(affected_products=[product]))
    assert any("must be after affected_to" in error for error in errors)


def test_fixed_from_must_be_after_affected_from() -> None:
    product = _product(affected_from=Version(1, 0, 0), fixed_from=Version(1, 0, 0))
    errors = validate_entry(_entry(affected_products=[product]))
    assert any("must be after affected_from" in error for error in errors)


def test_consistent_firmware_range_is_valid() -> None:
    product = _product(
        affected_from=Version(1, 0, 0),
        affected_to=Version(1, 4, 2),
        fixed_from=Version(1, 4, 3),
    )
    assert validate_entry(_entry(affected_products=[product])) == []


def test_empty_affected_product_vendor_is_an_error() -> None:
    errors = validate_entry(_entry(affected_products=[AffectedProduct(vendor=" ")]))
    assert any("vendor is empty" in error for error in errors)


# ------------------------------------------------------------------ dates
def test_date_fields_must_be_iso_dates() -> None:
    entry = _entry(published_at="01/03/2021", kev_due_date="soon")
    errors = validate_entry(entry)
    assert sum("is not YYYY-MM-DD" in error for error in errors) == 2


# ------------------------------------------------------------ catalog summary
def _kb(tmp_path: Path, entries: list[dict]) -> VulnerabilityKnowledgeBase:
    path = tmp_path / "catalog.yaml"
    path.write_text(
        yaml.safe_dump({"schema_version": "1.0", "entries": entries}, sort_keys=False),
        encoding="utf-8",
    )
    kb = VulnerabilityKnowledgeBase()
    kb.load_yaml(path)
    return kb


def test_catalog_summary_counts_valid_and_invalid(tmp_path: Path) -> None:
    kb = _kb(
        tmp_path,
        [
            {"entry_id": "good-1", "title": "Good", "cves": ["CVE-2021-12345"]},
            {"entry_id": "bad-1", "title": "Bad", "cves": ["CVE-oops"]},
        ],
    )
    summary = validate_catalog(kb)
    assert summary["total"] == 2
    assert summary["valid"] == 1
    assert summary["invalid"] == 1
    assert list(summary["errors"]) == ["bad-1"]
    assert any("invalid CVE" in error for error in summary["errors"]["bad-1"])


def test_catalog_summary_of_empty_catalog() -> None:
    summary = validate_catalog(VulnerabilityKnowledgeBase())
    assert summary == {"total": 0, "valid": 0, "invalid": 0, "errors": {}}
