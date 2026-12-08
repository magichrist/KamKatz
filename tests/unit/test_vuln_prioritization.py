"""Unit tests for multi-signal prioritization and intelligence freshness."""

from __future__ import annotations

from datetime import datetime, timezone

from kamkatz.core.models import Severity
from kamkatz.vuln.findings import FindingState
from kamkatz.vuln.prioritization import (
    ApplicabilitySignal,
    AssetContext,
    EvidenceQuality,
    ExploitationSignal,
    PrioritizationInput,
    PriorityBand,
    RemediationAvailability,
    assess_freshness,
    prioritization_input_from_finding,
    prioritize,
)
from kamkatz.vuln.records import VulnerabilityRecord

NOW = datetime(2024, 1, 10, tzinfo=timezone.utc)


# --------------------------------------------------------------- freshness
def test_freshness_fresh_stale_and_missing() -> None:
    fresh = assess_freshness(
        "2024-01-09T00:00:00Z", now=NOW, max_age_seconds=7 * 86400, label="EPSS"
    )
    stale = assess_freshness(
        "2024-01-01T00:00:00Z", now=NOW, max_age_seconds=7 * 86400, label="EPSS"
    )
    missing = assess_freshness("", now=NOW, label="KEV")
    assert fresh.status.value == "fresh"
    assert stale.status.value == "stale"
    assert missing.status.value == "missing"
    assert "EPSS retrieved" in fresh.note
    assert "no KEV retrieval timestamp" in missing.note


def test_freshness_unparseable_timestamp_is_unknown() -> None:
    result = assess_freshness("not-a-date", now=NOW)
    assert result.status.value == "unknown"
    assert "unparseable" in result.note


# --------------------------------------------------------- exploitation signal
def _record(**overrides: object) -> VulnerabilityRecord:
    base: dict = {
        "reference_id": "cisa-kev:CVE-2021-12345",
        "provider": "cisa-kev",
        "cve": "CVE-2021-12345",
        "retrieved_at": "2024-01-05T00:00:00Z",
    }
    base.update(overrides)
    return VulnerabilityRecord(**base)  # type: ignore[arg-type]


def test_kev_freshness_is_shown() -> None:
    signal = ExploitationSignal.from_record(
        _record(kev=True, kev_due_date="2024-02-01"), now=NOW, max_age_seconds=7 * 86400
    )
    notes = "\n".join(signal.notes())
    assert "CISA KEV" in notes
    assert "2024-01-05T00:00:00Z" in notes
    assert "due 2024-02-01" in notes


def test_epss_freshness_is_shown() -> None:
    signal = ExploitationSignal.from_record(
        _record(epss=0.72, epss_retrieved_at="2024-01-08T00:00:00Z"),
        now=NOW,
        max_age_seconds=7 * 86400,
    )
    notes = "\n".join(signal.notes())
    assert "EPSS 0.7200" in notes
    assert "2024-01-08T00:00:00Z" in notes


def test_missing_epss_is_marked_not_invented() -> None:
    signal = ExploitationSignal.from_record(_record(), now=NOW)
    assert signal.epss is None
    assert "not available" in "\n".join(signal.notes())


def test_invalid_epss_is_ignored_not_clamped() -> None:
    signal = ExploitationSignal.from_record(_record(epss=1.5), now=NOW)
    assert signal.epss is None
    assert "ignored invalid EPSS" in "\n".join(signal.notes())


# ---------------------------------------------------------------- prioritize
def _input(**overrides: object) -> PrioritizationInput:
    base: dict = {
        "severity": Severity.MEDIUM,
        "severity_source": "NVD",
        "severity_score": 5.0,
        "applicability": ApplicabilitySignal(FindingState.LIKELY, "medium"),
    }
    base.update(overrides)
    return PrioritizationInput(**base)  # type: ignore[arg-type]


def test_prioritize_returns_inputs_and_explanation() -> None:
    item = prioritize(_input())
    assert isinstance(item.band, PriorityBand)
    assert item.inputs.severity is Severity.MEDIUM
    assert item.explanation
    document = item.to_dict()
    assert "inputs" in document and "explanation" in document and "contributing" in document
    assert "score" not in document  # no opaque single score


def test_kev_raises_band_when_applicable() -> None:
    kev = ExploitationSignal(kev=True, kev_due_date="2024-02-01")
    item = prioritize(_input(severity=Severity.HIGH, exploitation=kev))
    assert item.band is PriorityBand.CRITICAL
    assert "kev" in item.contributing


def test_kev_cannot_override_unknown_applicability() -> None:
    kev = ExploitationSignal(kev=True)
    item = prioritize(
        _input(
            severity=Severity.CRITICAL,
            applicability=ApplicabilitySignal(FindingState.UNKNOWN, "unknown"),
            exploitation=kev,
        )
    )
    assert item.band is PriorityBand.LOW
    assert any("capped at low" in caveat for caveat in item.caveats)


def test_not_applicable_is_informational() -> None:
    item = prioritize(
        _input(
            severity=Severity.CRITICAL,
            applicability=ApplicabilitySignal(FindingState.NOT_APPLICABLE, "medium"),
            exploitation=ExploitationSignal(kev=True),
        )
    )
    assert item.band is PriorityBand.INFORMATIONAL


def test_possible_applicability_caps_at_medium() -> None:
    item = prioritize(
        _input(
            severity=Severity.CRITICAL,
            applicability=ApplicabilitySignal(FindingState.POSSIBLE, "low"),
            exploitation=ExploitationSignal(kev=True),
            asset=AssetContext(exposure="internet"),
        )
    )
    assert item.band is PriorityBand.MEDIUM
    assert any("capped at medium" in caveat for caveat in item.caveats)


def test_internet_exposure_raises_band() -> None:
    item = prioritize(
        _input(
            severity=Severity.MEDIUM,
            applicability=ApplicabilitySignal(FindingState.LIKELY, "medium"),
            asset=AssetContext(exposure="internet"),
        )
    )
    assert item.band is PriorityBand.MEDIUM
    assert "exposure" in item.contributing


def test_business_criticality_raises_band() -> None:
    item = prioritize(
        _input(
            severity=Severity.LOW,
            applicability=ApplicabilitySignal(FindingState.LIKELY, "medium"),
            asset=AssetContext(business_criticality="critical"),
        )
    )
    assert item.band is PriorityBand.HIGH
    assert "business-criticality" in item.contributing


def test_remediation_and_evidence_are_explained() -> None:
    item = prioritize(
        _input(
            severity=Severity.HIGH,
            remediation=RemediationAvailability(available=True, fixed_version="2.0.0"),
            evidence=EvidenceQuality(band="strong", sources=("cpe", "range")),
        )
    )
    text = " ".join(item.explanation)
    assert "remediation is available" in text.lower()
    assert "evidence quality is strong" in text.lower()


def test_missing_remediation_is_a_caveat() -> None:
    item = prioritize(_input())
    assert any("No remediation" in caveat for caveat in item.caveats)


def test_mitigated_is_capped_low() -> None:
    item = prioritize(
        _input(
            severity=Severity.CRITICAL,
            applicability=ApplicabilitySignal(FindingState.MITIGATED, "medium"),
        )
    )
    assert item.band is PriorityBand.LOW


def test_prioritization_input_from_finding() -> None:
    from kamkatz.vuln.findings import build_finding
    from kamkatz.vuln.matching import AdvisorySpec, AssetSpec, run_staged_match

    asset = AssetSpec(asset_id="10.0.0.5", vendor="ACME", model="ACME-100")
    advisory = AdvisorySpec(
        advisory_id="adv-1", cve="CVE-2021-12345", vendor="ACME", models=("ACME-100",)
    )
    finding = build_finding(
        run_staged_match(asset, advisory),
        advisory,
        asset,
        severity=Severity.HIGH,
        severity_source="NVD",
        severity_score=8.0,
        kev=True,
        kev_due_date="2024-02-01",
        epss=0.4,
        epss_retrieved_at="2024-01-08T00:00:00Z",
        intel_retrieved_at="2024-01-05T00:00:00Z",
    )
    data = prioritization_input_from_finding(finding, now=NOW, max_age_seconds=7 * 86400)
    assert data.severity is Severity.HIGH
    assert data.severity_source == "NVD"
    assert data.exploitation.kev is True
    assert data.exploitation.epss == 0.4
    assert data.applicability.state is finding.technical_state
    assert data.exploitation.kev_freshness.retrieved_at == "2024-01-05T00:00:00Z"
