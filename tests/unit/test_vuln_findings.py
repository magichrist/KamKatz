"""Unit tests for finding-state derivation and the finding record."""

from __future__ import annotations

from kamkatz.core.models import Severity
from kamkatz.vuln.findings import FindingState, build_finding
from kamkatz.vuln.matching import (
    AdvisorySpec,
    AssetSpec,
    ComponentSpec,
    VersionRangeSpec,
    run_staged_match,
)

SEMVER_RANGE = VersionRangeSpec(
    affected_from="1.0.0",
    affected_to="1.4.2",
    fixed_from="1.4.3",
    scheme="semver",
    source="vendor-advisory",
)


def _asset(**overrides: object) -> AssetSpec:
    base: dict = {
        "asset_id": "10.0.0.5",
        "vendor": "ACME",
        "model": "ACME-100",
        "product": "ACME Camera",
        "firmware": "1.2.0",
    }
    base.update(overrides)
    return AssetSpec(**base)  # type: ignore[arg-type]


def _advisory(**overrides: object) -> AdvisorySpec:
    base: dict = {
        "advisory_id": "adv-1",
        "cve": "CVE-2021-12345",
        "vendor": "ACME",
        "product": "ACME Camera",
        "models": ("ACME-100",),
    }
    base.update(overrides)
    return AdvisorySpec(**base)  # type: ignore[arg-type]


def _finding(asset: AssetSpec, advisory: AdvisorySpec, **kwargs):
    result = run_staged_match(asset, advisory)
    return build_finding(
        result,
        advisory,
        asset,
        first_seen="2024-01-01T00:00:00Z",
        last_seen="2024-01-02T00:00:00Z",
        **kwargs,
    )


# ------------------------------------------------------------ state ladder
def test_product_string_match_alone_is_never_confirmed() -> None:
    finding = _finding(_asset(firmware=""), _advisory())
    assert finding.technical_state is FindingState.POSSIBLE
    assert finding.technical_state is not FindingState.CONFIRMED
    assert "string match alone" in finding.applicability_rationale


def test_keyword_only_match_is_unknown() -> None:
    asset = _asset(vendor="Other", model="X", product="Y", firmware="", text="camera bypass")
    advisory = _advisory(
        vendor="ACME",
        product="ACME Camera",
        models=(),
        keywords=("camera", "bypass"),
    )
    finding = _finding(asset, advisory)
    assert finding.technical_state is FindingState.UNKNOWN
    assert "discovery hint" in finding.applicability_rationale


def test_version_range_alone_caps_at_possible() -> None:
    advisory = _advisory(vendor="", product="", models=(), version_ranges=(SEMVER_RANGE,))
    finding = _finding(_asset(vendor="", model="", product=""), advisory)
    assert finding.technical_state is FindingState.POSSIBLE
    assert "no independent product identity" in finding.applicability_rationale


def test_range_plus_independent_signals_is_likely() -> None:
    asset = _asset(cpes=("cpe:2.3:a:acme:acme_camera:1.2.0:*:*:*:*:*:*:*",),
                   components=(ComponentSpec("openssl", "1.0.1"),))
    advisory = _advisory(
        cpes=("cpe:2.3:a:acme:acme_camera:1.2.0:*:*:*:*:*:*:*",),
        components=(ComponentSpec("openssl", "1.0.1"),),
        version_ranges=(SEMVER_RANGE,),
    )
    finding = _finding(asset, advisory)
    assert finding.technical_state is FindingState.LIKELY


def test_validated_check_confirms() -> None:
    finding = _finding(_asset(firmware=""), _advisory(), validated=True)
    assert finding.technical_state is FindingState.CONFIRMED
    assert finding.state is FindingState.CONFIRMED


def test_proven_version_exclusion_with_strong_identity_is_not_applicable() -> None:
    advisory = _advisory(
        version_ranges=(VersionRangeSpec(fixed_from="1.5.0", scheme="semver"),)
    )
    finding = _finding(_asset(firmware="1.5.0"), advisory)
    assert finding.technical_state is FindingState.NOT_APPLICABLE


def test_mitigated_overlay_keeps_technical_state() -> None:
    finding = _finding(_asset(firmware=""), _advisory(), mitigated=True)
    assert finding.state is FindingState.MITIGATED
    assert finding.technical_state is FindingState.POSSIBLE


def test_accepted_risk_overlay_keeps_technical_state() -> None:
    finding = _finding(_asset(firmware=""), _advisory(), accepted_risk=True)
    assert finding.state is FindingState.ACCEPTED_RISK
    assert finding.technical_state is FindingState.POSSIBLE


# --------------------------------------------------------------- record shape
def test_finding_carries_every_required_field() -> None:
    finding = _finding(
        _asset(cpes=("cpe:2.3:a:acme:acme_camera:1.2.0:*:*:*:*:*:*:*",)),
        _advisory(
            cpes=("cpe:2.3:a:acme:acme_camera:1.2.0:*:*:*:*:*:*:*",),
            version_ranges=(SEMVER_RANGE,),
            references=("https://example.test/adv-1",),
        ),
        severity=Severity.HIGH,
        severity_source="NVD",
        severity_score=8.8,
        severity_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        severity_label="high",
        remediation="Upgrade to 1.4.3.",
    )
    assert finding.asset_ref == "10.0.0.5"
    assert "CVE-2021-12345" in finding.advisory_refs
    assert "https://example.test/adv-1" in finding.advisory_refs
    assert finding.applicability_rationale
    assert finding.evidence_links
    assert finding.confidence.band in {"high", "medium", "low", "unknown"}
    assert finding.confidence.uncertainty
    assert finding.severity is Severity.HIGH
    assert finding.severity_provenance.source == "NVD"
    assert finding.severity_provenance.score == 8.8
    assert finding.match_basis
    assert finding.safe_validation_method
    assert finding.remediation == "Upgrade to 1.4.3."
    assert finding.false_positive_considerations
    assert finding.first_seen == "2024-01-01T00:00:00Z"
    assert finding.last_seen == "2024-01-02T00:00:00Z"
    assert finding.stage_details


def test_finding_serializes_to_dict() -> None:
    document = _finding(_asset(), _advisory()).to_dict()
    assert document["state"] == "possible"
    assert document["technical_state"] == "possible"
    assert isinstance(document["advisory_refs"], list)
    assert document["severity"] == "info"
    assert "confidence" in document
    assert "severity_provenance" in document


def test_finding_id_is_deterministic() -> None:
    first = _finding(_asset(), _advisory())
    second = _finding(_asset(), _advisory())
    assert first.finding_id == second.finding_id
