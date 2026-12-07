"""Unit tests for vulnerability correlation against reconnaissance evidence."""

from __future__ import annotations

from pathlib import Path

import yaml

from kamkatz.core.models import Device
from kamkatz.recon.planner import Observation
from kamkatz.vuln.correlation import (
    MatchBasis,
    VulnerabilityCorrelator,
    VulnerabilityMatch,
)
from kamkatz.vuln.knowledge_base import VulnerabilityKnowledgeBase
from kamkatz.vuln.models import FindingConfidence

FIRMWARE_RANGE = {
    "affected_from": "1.0.0",
    "affected_to": "1.4.2",
    "fixed_from": "1.4.3",
}


def _entry(entry_id: str = "acme-1", **overrides: object) -> dict:
    base: dict = {
        "entry_id": entry_id,
        "schema_version": "1.0",
        "title": "ACME camera authentication bypass",
        "severity": "critical",
        "confidence": "possible",
        "cves": ["CVE-2021-12345"],
        "affected_products": [
            {
                "vendor": "ACME",
                "product": "ACME Camera",
                "model_patterns": ["ACME-\\d+"],
                "firmware_range": dict(FIRMWARE_RANGE),
            }
        ],
    }
    base.update(overrides)
    return base


def _kb(tmp_path: Path, entries: list[dict]) -> VulnerabilityKnowledgeBase:
    path = tmp_path / "catalog.yaml"
    path.write_text(
        yaml.safe_dump({"schema_version": "1.0", "entries": entries}, sort_keys=False),
        encoding="utf-8",
    )
    kb = VulnerabilityKnowledgeBase()
    kb.load_yaml(path)
    return kb


def _device(**overrides: object) -> Device:
    base: dict = {
        "host": "10.0.0.5",
        "vendor": "ACME",
        "model": "ACME-100",
        "firmware": "1.2.0",
        "device_type": "camera",
    }
    base.update(overrides)
    return Device(**base)  # type: ignore[arg-type]


def _observation(**overrides: object) -> Observation:
    base: dict = {
        "id": "obs:http:80",
        "source": "http",
        "target": "10.0.0.5:80",
        "port": 80,
        "protocol": "http",
        "data": {"server": "ACME Web"},
    }
    base.update(overrides)
    return Observation(**base)  # type: ignore[arg-type]


def _match(tmp_path: Path, entries: list[dict], asset: object, observations=None,
           capabilities=None) -> list[VulnerabilityMatch]:
    correlator = VulnerabilityCorrelator(_kb(tmp_path, entries))
    return correlator.correlate(
        asset, observations or [_observation()], capabilities or ["http-get"]
    )


# ------------------------------------------------------- version-only limits
def test_version_only_match_is_never_confirmed(tmp_path: Path) -> None:
    entry = _entry()
    entry["affected_products"] = [
        {"vendor": "ACME", "firmware_range": dict(FIRMWARE_RANGE)}
    ]
    matches = _match(tmp_path, [entry], _device(model=""))
    assert len(matches) == 1
    match = matches[0]
    assert match.match_basis is MatchBasis.FIRMWARE
    assert match.confidence is FindingConfidence.POSSIBLE
    assert match.confidence is not FindingConfidence.CONFIRMED
    assert "inside the declared affected range" in match.affected_version_rationale


def test_vendor_plus_firmware_is_still_only_possible(tmp_path: Path) -> None:
    entry = _entry()
    entry["affected_products"] = [
        {"vendor": "ACME", "firmware_range": dict(FIRMWARE_RANGE)}
    ]
    matches = _match(tmp_path, [entry], _device(model=""))
    assert matches[0].confidence is FindingConfidence.POSSIBLE


def test_vendor_model_and_firmware_is_strongly_indicated(tmp_path: Path) -> None:
    matches = _match(tmp_path, [_entry()], _device())
    assert len(matches) == 1
    match = matches[0]
    assert match.confidence is FindingConfidence.STRONGLY_INDICATED
    assert match.match_basis is MatchBasis.MODEL
    assert match.asset_id == "10.0.0.5"
    assert match.evidence_refs
    assert "inside the declared affected range" in match.affected_version_rationale


def test_vendor_only_match_is_possible(tmp_path: Path) -> None:
    entry = _entry(affected_products=[{"vendor": "ACME"}])
    matches = _match(tmp_path, [entry], _device(model="", firmware=""))
    assert len(matches) == 1
    assert matches[0].match_basis is MatchBasis.VENDOR
    assert matches[0].confidence is FindingConfidence.POSSIBLE


# ------------------------------------------------------------ cve evidence
def test_cve_observed_in_banner_is_strongly_indicated(tmp_path: Path) -> None:
    observations = [_observation(data={"banner": "ACME 1.0 - CVE-2021-12345"})]
    matches = _match(tmp_path, [_entry()], _device(vendor="", model="", firmware=""),
                     observations=observations)
    assert len(matches) == 1
    assert matches[0].match_basis is MatchBasis.CVE_OBSERVED
    assert matches[0].confidence is FindingConfidence.STRONGLY_INDICATED


def test_verified_observation_naming_the_cve_confirms(tmp_path: Path) -> None:
    observations = [
        _observation(
            source="check",
            data={"verified": True, "cve": "CVE-2021-12345", "detail": "auth bypass exercised"},
        )
    ]
    matches = _match(tmp_path, [_entry()], _device(), observations=observations)
    assert matches[0].confidence is FindingConfidence.CONFIRMED


def test_verified_observation_naming_the_entry_id_confirms(tmp_path: Path) -> None:
    observations = [
        _observation(source="check", data={"verified": True, "entry_id": "acme-1"})
    ]
    matches = _match(tmp_path, [_entry()], _device(), observations=observations)
    assert matches[0].confidence is FindingConfidence.CONFIRMED


def test_unrelated_verified_observation_does_not_confirm(tmp_path: Path) -> None:
    observations = [
        _observation(source="check", data={"verified": True, "cve": "CVE-1999-0001"})
    ]
    matches = _match(tmp_path, [_entry()], _device(), observations=observations)
    assert matches[0].confidence is not FindingConfidence.CONFIRMED


def test_banner_naming_a_cve_without_verification_is_not_confirmed(
    tmp_path: Path,
) -> None:
    observations = [_observation(data={"banner": "CVE-2021-12345"})]
    matches = _match(tmp_path, [_entry()], _device(), observations=observations)
    assert matches[0].confidence is FindingConfidence.STRONGLY_INDICATED


# ------------------------------------------------------------ firmware states
def test_fixed_firmware_with_strong_identity_is_not_affected(tmp_path: Path) -> None:
    matches = _match(tmp_path, [_entry()], _device(firmware="1.5.0"))
    assert len(matches) == 1
    assert matches[0].confidence is FindingConfidence.NOT_AFFECTED
    assert "fixed release" in matches[0].affected_version_rationale


def test_firmware_below_range_with_strong_identity_stays_possible(
    tmp_path: Path,
) -> None:
    matches = _match(tmp_path, [_entry()], _device(firmware="0.9.0"))
    assert matches[0].confidence is FindingConfidence.POSSIBLE


def test_unparseable_firmware_keeps_rationale_honest(tmp_path: Path) -> None:
    matches = _match(tmp_path, [_entry()], _device(firmware="unknown"))
    assert "unparseable" in matches[0].affected_version_rationale


def test_firmware_version_from_observation_data(tmp_path: Path) -> None:
    entry = _entry()
    entry["affected_products"] = [
        {"vendor": "ACME", "firmware_range": dict(FIRMWARE_RANGE)}
    ]
    observations = [
        _observation(data={"firmware_version": "1.2.0"}),
    ]
    matches = _match(tmp_path, [entry], _device(firmware=""), observations=observations)
    assert matches[0].match_basis is MatchBasis.FIRMWARE
    assert "obs:http:80:firmware_version" in matches[0].evidence_refs


# --------------------------------------------------------- stack and protocol
def test_embedded_stack_evidence_matches(tmp_path: Path) -> None:
    entry = _entry(
        affected_products=[{"vendor": "*", "product": "GoAhead"}],
    )
    observations = [_observation(data={"server": "GoAhead-Webs/2.5"})]
    matches = _match(tmp_path, [entry], _device(vendor="", model="", firmware=""),
                     observations=observations)
    assert len(matches) == 1
    assert matches[0].match_basis is MatchBasis.STACK
    assert matches[0].confidence is FindingConfidence.POSSIBLE


def test_wildcard_vendor_alone_does_not_match(tmp_path: Path) -> None:
    entry = _entry(affected_products=[{"vendor": "*"}])
    assert _match(tmp_path, [entry], _device()) == []


def test_protocol_capability_matches_product_name(tmp_path: Path) -> None:
    entry = _entry(affected_products=[{"vendor": "*", "product": "onvif"}])
    matches = _match(tmp_path, [entry], _device(vendor="", model="", firmware=""),
                     observations=[_observation(data={})], capabilities=["onvif-probe"])
    assert len(matches) == 1
    assert matches[0].match_basis is MatchBasis.PROTOCOL


# ------------------------------------------------------------------ misc
def test_unrelated_asset_produces_no_matches(tmp_path: Path) -> None:
    neutral = _observation(data={"server": "SomeWeb"})
    assert (
        _match(tmp_path, [_entry()], _device(vendor="Other", model="X", firmware=""),
               observations=[neutral])
        == []
    )


def test_mapping_asset_is_accepted(tmp_path: Path) -> None:
    asset = {"host": "10.0.0.9", "vendor": "ACME", "model": "ACME-200", "firmware": "1.2.0"}
    matches = _match(tmp_path, [_entry()], asset)
    assert matches[0].asset_id == "10.0.0.9"


def test_one_match_per_entry_even_with_several_products(tmp_path: Path) -> None:
    entry = _entry(
        affected_products=[
            {"vendor": "ACME", "firmware_range": dict(FIRMWARE_RANGE)},
            {"vendor": "ACME", "model_patterns": ["ACME-\\d+"]},
        ]
    )
    matches = _match(tmp_path, [entry], _device())
    assert len(matches) == 1


def test_matches_are_sorted_by_confidence(tmp_path: Path) -> None:
    weak = _entry("weak", affected_products=[{"vendor": "ACME"}])
    strong = _entry("strong")
    matches = _match(tmp_path, [weak, strong], _device())
    assert [m.entry.entry_id for m in matches] == ["strong", "weak"]
    assert matches[0].confidence.rank >= matches[1].confidence.rank
