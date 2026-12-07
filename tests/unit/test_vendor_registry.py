"""Unit tests for the vendor profile registry and fingerprint matching.

Code behavior only: no sockets are opened and no documentation files are read.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from kamkatz.core.models import Confidence
from kamkatz.fingerprint.vendor import (
    VendorObservation,
    VendorProfileError,
    VendorProfileRegistry,
    validate_profile_data,
    validate_profile_file,
)


def _fingerprint(
    observation_type: str = "http_title",
    pattern: str = "Acme",
    weight: float = 0.9,
    confidence: str = "high",
    source: str = "fixture:acme",
    last_verified: str | None = None,
) -> dict[str, Any]:
    return {
        "observation_type": observation_type,
        "pattern": pattern,
        "weight": weight,
        "confidence": confidence,
        "source": source,
        "last_verified": last_verified,
    }


def _profile_data(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "schema_version": 1,
        "profile_id": "acme",
        "kind": "manufacturer",
        "names": {"canonical": "Acme", "aliases": ["AcmeCam"]},
        "relationships": {
            "parent_or_related_brands": [],
            "possible_oem_relationships": [],
            "caveats": [],
        },
        "products": {"device_roles": ["camera"], "model_patterns": []},
        "protocols": {"supported_candidates": ["onvif"], "vendor_adapters": []},
        "fingerprints": [_fingerprint()],
        "firmware": {"patterns": []},
        "soc_hints": [],
        "checks": [],
        "fixtures": [],
        "status": "research",
    }
    data.update(overrides)
    return data


def _write(tmp_path: Any, data: dict[str, Any], name: str = "profile.yaml") -> Any:
    path = tmp_path / name
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


# --------------------------------------------------------------------- loading
def test_load_profile_registers_and_returns_profile(tmp_path: Any) -> None:
    registry = VendorProfileRegistry()
    profile = registry.load_profile(_write(tmp_path, _profile_data()))
    assert profile.profile_id == "acme"
    assert profile.kind == "manufacturer"
    assert profile.canonical == "Acme"
    assert profile.aliases == ("AcmeCam",)
    assert len(profile.fingerprints) == 1
    assert profile.fingerprints[0].weight == 0.9
    assert len(registry) == 1


def test_all_profiles_is_sorted_by_id(tmp_path: Any) -> None:
    registry = VendorProfileRegistry()
    registry.load_profile(_write(tmp_path, _profile_data(profile_id="zeta"), "a.yaml"))
    registry.load_profile(_write(tmp_path, _profile_data(profile_id="alpha"), "b.yaml"))
    assert [p.profile_id for p in registry.all_profiles()] == ["alpha", "zeta"]


def test_load_directory_loads_every_yaml(tmp_path: Any) -> None:
    _write(tmp_path, _profile_data(profile_id="one"), "one.yaml")
    _write(tmp_path, _profile_data(profile_id="two"), "two.yml")
    (tmp_path / "notes.txt").write_text("ignored", encoding="utf-8")
    registry = VendorProfileRegistry()
    assert registry.load_directory(tmp_path) == 2
    assert {p.profile_id for p in registry.all_profiles()} == {"one", "two"}


def test_get_by_id_canonical_and_alias(tmp_path: Any) -> None:
    registry = VendorProfileRegistry()
    registry.load_profile(_write(tmp_path, _profile_data()))
    assert registry.get("acme") is not None
    assert registry.get("Acme") is not None
    assert registry.get("ACMECAM") is not None
    assert registry.get("unknown") is None
    assert "acme" in registry


def test_reloading_same_id_replaces_profile(tmp_path: Any) -> None:
    registry = VendorProfileRegistry()
    registry.load_profile(_write(tmp_path, _profile_data(status="research"), "a.yaml"))
    registry.load_profile(_write(tmp_path, _profile_data(status="experimental"), "b.yaml"))
    assert len(registry) == 1
    assert registry.get("acme").status == "experimental"


# --------------------------------------------------------------------- matching
def test_manufacturer_sets_brand_but_never_oem(tmp_path: Any) -> None:
    registry = VendorProfileRegistry()
    registry.load_profile(_write(tmp_path, _profile_data()))
    hypotheses = registry.match_fingerprints([{"observation_type": "http_title", "value": "Acme"}])
    assert len(hypotheses) == 1
    assert hypotheses[0].brand == "Acme"
    assert hypotheses[0].oem is None


def test_oem_platform_sets_oem_but_never_brand(tmp_path: Any) -> None:
    registry = VendorProfileRegistry()
    registry.load_profile(_write(tmp_path, _profile_data(kind="oem_platform")))
    hypotheses = registry.match_fingerprints([{"observation_type": "http_title", "value": "Acme"}])
    assert hypotheses[0].oem == "Acme"
    assert hypotheses[0].brand is None


def test_alias_alone_can_never_confirm_oem(tmp_path: Any) -> None:
    registry = VendorProfileRegistry()
    registry.load_profile(
        _write(
            tmp_path,
            _profile_data(
                kind="oem_platform",
                profile_id="platform",
                names={"canonical": "Platform", "aliases": ["RetailX"]},
                fingerprints=[_fingerprint(pattern="Sofia")],
            ),
        )
    )
    # The alias resolves as a lookup convenience...
    assert registry.get("RetailX") is not None
    # ...but it produces no identity hypothesis at all.
    assert registry.match_fingerprints([{"observation_type": "http_title", "value": "RetailX"}]) == []


def test_fingerprint_requires_matching_observation_type(tmp_path: Any) -> None:
    registry = VendorProfileRegistry()
    registry.load_profile(_write(tmp_path, _profile_data()))
    assert registry.match_fingerprints([{"observation_type": "onvif", "value": "Acme"}]) == []


def test_substring_match_is_case_insensitive(tmp_path: Any) -> None:
    registry = VendorProfileRegistry()
    registry.load_profile(_write(tmp_path, _profile_data()))
    hypotheses = registry.match_fingerprints(
        [{"observation_type": "http_title", "value": "Welcome to ACME camera"}]
    )
    assert hypotheses[0].matched_fingerprints[0].matched_value == "Welcome to ACME camera"


def test_port_fingerprint_requires_exact_value(tmp_path: Any) -> None:
    registry = VendorProfileRegistry()
    registry.load_profile(
        _write(
            tmp_path,
            _profile_data(fingerprints=[_fingerprint(observation_type="port", pattern="34567")]),
        )
    )
    assert registry.match_fingerprints([{"observation_type": "port", "value": "34567"}])
    assert registry.match_fingerprints([{"observation_type": "port", "value": "3456"}]) == []
    assert registry.match_fingerprints([{"observation_type": "port", "value": "134567"}]) == []


def test_same_fingerprint_counts_once_across_observations(tmp_path: Any) -> None:
    registry = VendorProfileRegistry()
    registry.load_profile(_write(tmp_path, _profile_data()))
    hypotheses = registry.match_fingerprints(
        [
            {"observation_type": "http_title", "value": "Acme"},
            {"observation_type": "http_title", "value": "Acme again"},
        ]
    )
    assert len(hypotheses[0].matched_fingerprints) == 1
    assert hypotheses[0].score == pytest.approx(0.9)


@pytest.mark.parametrize(
    ("weights", "expected"),
    [
        ([0.3], Confidence.POSSIBLE),
        ([0.9], Confidence.LIKELY),
        ([0.5, 0.4], Confidence.LIKELY),
        ([0.9, 0.5], Confidence.CONFIRMED),
    ],
)
def test_confidence_ladder(tmp_path: Any, weights: list[float], expected: Confidence) -> None:
    registry = VendorProfileRegistry()
    fingerprints = [
        _fingerprint(observation_type="http_body", pattern=f"token-{index}", weight=weight)
        for index, weight in enumerate(weights)
    ]
    registry.load_profile(_write(tmp_path, _profile_data(fingerprints=fingerprints)))
    observations = [
        {"observation_type": "http_body", "value": f"token-{index}"}
        for index in range(len(weights))
    ]
    assert registry.match_fingerprints(observations)[0].confidence is expected


def test_hypotheses_are_ranked_by_score(tmp_path: Any) -> None:
    registry = VendorProfileRegistry()
    registry.load_profile(
        _write(
            tmp_path,
            _profile_data(
                profile_id="weak",
                names={"canonical": "Weak", "aliases": []},
                fingerprints=[_fingerprint(pattern="weak-token", weight=0.3)],
            ),
            "weak.yaml",
        )
    )
    registry.load_profile(
        _write(
            tmp_path,
            _profile_data(
                profile_id="strong",
                names={"canonical": "Strong", "aliases": []},
                fingerprints=[_fingerprint(pattern="strong-token", weight=0.9)],
            ),
            "strong.yaml",
        )
    )
    observations = [
        {"observation_type": "http_title", "value": "weak-token"},
        {"observation_type": "http_title", "value": "strong-token"},
    ]
    assert [h.vendor_id for h in registry.match_fingerprints(observations)] == ["strong", "weak"]


def test_observation_coercion_accepts_dicts_and_objects() -> None:
    assert VendorObservation.coerce({"observation_type": "port", "value": "80"}) == VendorObservation(
        "port", "80"
    )
    assert VendorObservation.coerce({"kind": "onvif", "pattern": "Dahua"}) == VendorObservation(
        "onvif", "Dahua"
    )
    assert VendorObservation.coerce(
        SimpleNamespace(observation_type="http_title", value="Acme")
    ) == VendorObservation("http_title", "Acme")


def test_observation_coercion_skips_unusable_items() -> None:
    for item in (None, 42, {}, {"observation_type": "http_title"}, {"value": "Acme"}):
        assert VendorObservation.coerce(item) is None


def test_match_fingerprints_skips_unusable_observations(tmp_path: Any) -> None:
    registry = VendorProfileRegistry()
    registry.load_profile(_write(tmp_path, _profile_data()))
    hypotheses = registry.match_fingerprints(
        [None, {}, {"observation_type": "http_title", "value": "Acme"}]
    )
    assert len(hypotheses) == 1


def test_hypothesis_to_dict_is_serializable(tmp_path: Any) -> None:
    registry = VendorProfileRegistry()
    registry.load_profile(_write(tmp_path, _profile_data()))
    payload = registry.match_fingerprints(
        [{"observation_type": "http_title", "value": "Acme"}]
    )[0].to_dict()
    assert payload["vendor_id"] == "acme"
    assert payload["brand"] == "Acme"
    assert payload["oem"] is None
    assert payload["confidence"] == "likely"
    assert payload["score"] == pytest.approx(0.9)
    assert payload["evidence_refs"] == ["acme:http_title:Acme"]


# --------------------------------------------------------------------- validation
def test_invalid_profile_raises_with_all_errors(tmp_path: Any) -> None:
    registry = VendorProfileRegistry()
    path = _write(tmp_path, _profile_data(kind="not-a-kind", status="nope"))
    with pytest.raises(VendorProfileError) as excinfo:
        registry.load_profile(path)
    assert any("kind" in error for error in excinfo.value.errors)
    assert any("status" in error for error in excinfo.value.errors)
    assert len(registry) == 0


def test_validate_profile_data_reports_bad_fingerprint_weight() -> None:
    errors = validate_profile_data(_profile_data(fingerprints=[_fingerprint(weight=1.5)]))
    assert any("weight" in error for error in errors)


def test_validate_profile_data_reports_bad_last_verified() -> None:
    errors = validate_profile_data(
        _profile_data(fingerprints=[_fingerprint(last_verified="2024-13-40")])
    )
    assert any("last_verified" in error for error in errors)


def test_validate_profile_data_requires_fingerprint_source() -> None:
    fingerprint = _fingerprint()
    fingerprint["source"] = ""
    errors = validate_profile_data(_profile_data(fingerprints=[fingerprint]))
    assert any("source" in error for error in errors)


def test_validate_profile_data_requires_last_verified_key() -> None:
    fingerprint = _fingerprint()
    del fingerprint["last_verified"]
    errors = validate_profile_data(_profile_data(fingerprints=[fingerprint]))
    assert any("last_verified" in error for error in errors)


def test_validate_profile_data_rejects_non_mapping() -> None:
    assert validate_profile_data(["not", "a", "profile"]) == ["profile must be a mapping"]


def test_validate_profile_data_accepts_minimal_document() -> None:
    minimal = {
        "schema_version": 1,
        "profile_id": "minimal",
        "kind": "retail_brand",
        "names": {"canonical": "Minimal"},
        "status": "research",
    }
    assert validate_profile_data(minimal) == []


def test_validate_profile_file_missing_and_malformed(tmp_path: Any) -> None:
    assert validate_profile_file(tmp_path / "missing.yaml")
    bad = tmp_path / "bad.yaml"
    bad.write_text("schema_version: [unclosed", encoding="utf-8")
    assert any("invalid YAML" in error for error in validate_profile_file(bad))


def test_validate_profile_file_valid(tmp_path: Any) -> None:
    assert validate_profile_file(_write(tmp_path, _profile_data())) == []


def test_profile_to_dict_round_trips_schema_fields(tmp_path: Any) -> None:
    registry = VendorProfileRegistry()
    profile = registry.load_profile(_write(tmp_path, _profile_data()))
    payload = profile.to_dict()
    assert payload["schema_version"] == 1
    assert payload["profile_id"] == "acme"
    assert payload["names"] == {"canonical": "Acme", "aliases": ["AcmeCam"]}
    assert payload["fingerprints"][0]["observation_type"] == "http_title"
    assert validate_profile_data(payload) == []
