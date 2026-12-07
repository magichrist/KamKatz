"""Unit tests for the versioned vulnerability-intelligence models."""

from __future__ import annotations

import pytest

from kamkatz.core.models import Severity
from kamkatz.firmware.version_parser import FirmwareRange, Version
from kamkatz.vuln.models import (
    SCHEMA_VERSION,
    SUPPORTED_SCHEMA_VERSIONS,
    AffectedProduct,
    CVSSScore,
    FindingConfidence,
    Reference,
    VulnerabilityEntry,
    firmware_range_from_dict,
    firmware_range_to_dict,
)


def _entry(**overrides: object) -> VulnerabilityEntry:
    base: dict[str, object] = {"entry_id": "acme-cam-bypass", "title": "ACME bypass"}
    base.update(overrides)
    return VulnerabilityEntry(**base)  # type: ignore[arg-type]


# ------------------------------------------------------------------ schema
def test_schema_version_is_supported() -> None:
    assert SCHEMA_VERSION == "1.0"
    assert SCHEMA_VERSION in SUPPORTED_SCHEMA_VERSIONS


def test_entry_defaults_to_current_schema_version() -> None:
    assert _entry().schema_version == SCHEMA_VERSION


# ------------------------------------------------------------ confidence enum
def test_finding_confidence_has_the_six_documented_values() -> None:
    assert {item.value for item in FindingConfidence} == {
        "confirmed",
        "strongly-indicated",
        "possible",
        "not-affected",
        "inconclusive",
        "unsupported",
    }


def test_finding_confidence_rank_orders_strength() -> None:
    ordered = [
        FindingConfidence.CONFIRMED,
        FindingConfidence.STRONGLY_INDICATED,
        FindingConfidence.POSSIBLE,
        FindingConfidence.INCONCLUSIVE,
        FindingConfidence.NOT_AFFECTED,
        FindingConfidence.UNSUPPORTED,
    ]
    ranks = [item.rank for item in ordered]
    assert ranks == sorted(ranks, reverse=True)


def test_severity_and_confidence_are_separate_values() -> None:
    entry = _entry(severity=Severity.LOW, confidence=FindingConfidence.CONFIRMED)
    assert entry.severity is Severity.LOW
    assert entry.confidence is FindingConfidence.CONFIRMED


# ------------------------------------------------------------------ defaults
def test_default_lists_are_not_shared_between_entries() -> None:
    first = _entry()
    second = _entry(entry_id="other")
    first.cves.append("CVE-2020-0001")
    assert second.cves == []


# ------------------------------------------------------------------- models
def test_cvss_score_roundtrip() -> None:
    score = CVSSScore(
        version="3.1",
        vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        base_score=9.8,
        severity_label="critical",
    )
    assert CVSSScore.from_dict(score.to_dict()) == score


def test_reference_from_string_and_mapping() -> None:
    assert Reference.from_dict("https://example.test/x") == Reference(url="https://example.test/x")
    ref = Reference.from_dict({"url": "https://example.test/y", "source": "vendor", "tags": ["advisory"]})
    assert ref.source == "vendor"
    assert ref.tags == ["advisory"]


def test_affected_product_roundtrip() -> None:
    product = AffectedProduct(
        vendor="ACME",
        product="Camera",
        model_patterns=["ACME-\\d+"],
        firmware_range=FirmwareRange(
            affected_from=Version(1, 0, 0),
            affected_to=Version(1, 4, 2),
            fixed_from=Version(1, 4, 3),
        ),
        hardware_revisions=["A", "B"],
    )
    assert AffectedProduct.from_dict(product.to_dict()) == product


def test_firmware_range_roundtrip_keeps_versions() -> None:
    rng = FirmwareRange(
        affected_from=Version(5, 2, 0),
        affected_to=Version(5, 4, 41),
        fixed_from=Version(5, 4, 5),
    )
    back = firmware_range_from_dict(firmware_range_to_dict(rng))
    assert back is not None
    assert back.affected_from == Version(5, 2, 0)
    assert back.affected_to == Version(5, 4, 41)
    assert back.fixed_from == Version(5, 4, 5)


def test_firmware_range_empty_bounds_stay_none() -> None:
    assert firmware_range_to_dict(None) is None
    assert firmware_range_from_dict({}) is None
    rng = firmware_range_from_dict({"affected_to": "1.0.0"})
    assert rng is not None
    assert rng.affected_from is None
    assert rng.affected_to == Version(1, 0, 0)


def test_vulnerability_entry_roundtrip() -> None:
    entry = _entry(
        description="An ACME camera flaw.",
        severity=Severity.CRITICAL,
        confidence=FindingConfidence.STRONGLY_INDICATED,
        cves=["CVE-2021-12345"],
        cwe=["CWE-287"],
        cvss=[CVSSScore("3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical")],
        cpe_matches=["cpe:2.3:h:acme:camera:*"],
        affected_products=[AffectedProduct(vendor="ACME", product="Camera")],
        references=[Reference("https://nvd.nist.gov/vuln/detail/CVE-2021-12345", "nvd")],
        vendor_advisory_ids=["ACME-SA-2021-01"],
        published_at="2021-03-01",
        last_checked="2024-01-01",
        source_provenance="unit-test",
        remediation="Upgrade.",
        wild_exploited=True,
        kev_due_date="2021-11-17",
    )
    assert VulnerabilityEntry.from_dict(entry.to_dict()) == entry


def test_entry_from_dict_accepts_legacy_keys() -> None:
    entry = VulnerabilityEntry.from_dict(
        {
            "id": "legacy-entry",
            "title": "Legacy",
            "wild": True,
            "cves": "CVE-2020-0001",
            "references": ["https://example.test/x"],
        }
    )
    assert entry.entry_id == "legacy-entry"
    assert entry.cves == ["CVE-2020-0001"]
    assert entry.wild_exploited is True
    assert entry.references[0].url == "https://example.test/x"


def test_entry_from_dict_rejects_unknown_severity() -> None:
    with pytest.raises(ValueError):
        VulnerabilityEntry.from_dict({"entry_id": "x", "title": "T", "severity": "apocalyptic"})


def test_entry_from_dict_rejects_unknown_confidence() -> None:
    with pytest.raises(ValueError):
        VulnerabilityEntry.from_dict({"entry_id": "x", "title": "T", "confidence": "certain"})


def test_vendors_excludes_wildcard_products() -> None:
    entry = _entry(
        affected_products=[
            AffectedProduct(vendor="*", product="GoAhead"),
            AffectedProduct(vendor="ACME"),
            AffectedProduct(vendor="Other"),
        ]
    )
    assert entry.vendors() == ["ACME", "Other"]
