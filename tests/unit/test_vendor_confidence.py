"""Unit tests for the strengthened vendor hypothesis confidence model."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from kamkatz.core.models import Confidence
from kamkatz.fingerprint.vendor import (
    FINGERPRINT_RULE_ID,
    VendorHypothesis,
    VendorProfileRegistry,
)


def _profile_data(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "schema_version": 1,
        "profile_id": "acme",
        "kind": "manufacturer",
        "names": {"canonical": "Acme", "aliases": []},
        "fingerprints": [
            {
                "observation_type": "http_title",
                "pattern": "Acme",
                "weight": 0.9,
                "confidence": "high",
                "source": "fixture:acme",
                "last_verified": None,
            }
        ],
        "status": "research",
    }
    data.update(overrides)
    return data


def _write(tmp_path: Path, data: dict[str, Any], name: str = "p.yaml") -> Path:
    path = tmp_path / name
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def test_hypothesis_carries_rule_metadata_and_no_probability(tmp_path: Path) -> None:
    registry = VendorProfileRegistry()
    registry.load_profile(_write(tmp_path, _profile_data()))
    hypothesis = registry.match_fingerprints(
        [{"observation_type": "http_title", "value": "Acme", "observed_at": "2026-02-03"}]
    )[0]
    assert hypothesis.rule_id == FINGERPRINT_RULE_ID
    assert hypothesis.rule_version >= 1
    assert hypothesis.last_observed == "2026-02-03"
    assert hypothesis.confidence_band == "high"
    payload = hypothesis.to_dict()
    assert payload["score_is_probability"] is False
    assert payload["confidence_band"] == "high"
    assert "rule_id" in payload and "alternatives" in payload


def test_alternatives_list_other_candidates(tmp_path: Path) -> None:
    registry = VendorProfileRegistry()
    registry.load_profile(
        _write(
            tmp_path,
            _profile_data(
                profile_id="strong",
                names={"canonical": "Strong", "aliases": []},
                fingerprints=[
                    {
                        "observation_type": "http_title",
                        "pattern": "acme",
                        "weight": 0.9,
                        "confidence": "high",
                        "source": "fixture",
                        "last_verified": None,
                    }
                ],
            ),
            "strong.yaml",
        )
    )
    registry.load_profile(
        _write(
            tmp_path,
            _profile_data(
                profile_id="weak",
                names={"canonical": "Weak", "aliases": []},
                fingerprints=[
                    {
                        "observation_type": "http_title",
                        "pattern": "acme",
                        "weight": 0.3,
                        "confidence": "low",
                        "source": "fixture",
                        "last_verified": None,
                    }
                ],
            ),
            "weak.yaml",
        )
    )
    hypotheses = registry.match_fingerprints([{"observation_type": "http_title", "value": "acme"}])
    assert hypotheses[0].vendor_id == "strong"
    assert "weak" in hypotheses[0].alternatives
    assert "strong" in hypotheses[1].alternatives


def test_contradictory_evidence_forces_unknown_band() -> None:
    hypothesis = VendorHypothesis(
        vendor_id="acme",
        confidence=Confidence.CONFIRMED,
        contradictory_evidence=["http title says another vendor"],
    )
    assert hypothesis.confidence_band == "unknown"


def test_empty_hypothesis_is_unknown_band() -> None:
    assert VendorHypothesis(vendor_id="acme").confidence_band == "unknown"


def test_override_history_is_serialized() -> None:
    hypothesis = VendorHypothesis(vendor_id="acme", override_history=["analyst@2026-01-01: low->high"])
    assert hypothesis.to_dict()["override_history"] == ["analyst@2026-01-01: low->high"]


def test_band_mapping() -> None:
    assert VendorHypothesis(vendor_id="a").confidence_band == "unknown"
    assert (
        VendorHypothesis(vendor_id="a", confidence=Confidence.LIKELY).confidence_band == "high"
    )
    assert (
        VendorHypothesis(vendor_id="a", confidence=Confidence.CONFIRMED).confidence_band
        == "confirmed"
    )
