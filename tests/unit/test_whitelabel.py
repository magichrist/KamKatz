"""Tests for the Xiongmai white-label research hints (Phase 5b).

The alias list is research provenance, not identity.  These tests pin the
explicit ``hint_only`` confidence, the caveat, and the rule that an alias
observation alone can never produce an OEM hypothesis.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

CAVEAT = (
    "Historically reported Xiongmai-associated brand; verify exact model/firmware. "
    "This alias is not sufficient to classify a device."
)

EXPECTED_ALIASES = {
    "ANRAN",
    "ASECAM",
    "AZISHN",
    "A-ZONE",
    "BESDER",
    "BESDERSEC",
    "BOAVISION",
    "DIGOO",
    "FLOUREON",
    "Hiseeu",
    "IHOMEGUARD",
    "JENNOV",
    "Jooan",
    "KERUI",
    "KKMOON",
    "LOOSAFE",
    "MISECU",
    "SANNCE",
    "SANSCO",
    "SMTSEC",
    "SUNBA",
    "TECBOX",
    "Techage",
    "TMEZON",
    "Wistino",
    "Zmodo",
}


def _path() -> Path:
    from kamkatz.fingerprint.vendor import bundled_vendor_dir

    return bundled_vendor_dir() / "xiongmai_whitelabel.yaml"


@pytest.fixture(scope="module")
def profile() -> dict:
    return yaml.safe_load(_path().read_text(encoding="utf-8"))


def test_profile_identity(profile: dict) -> None:
    assert profile["schema_version"] == 1
    assert profile["profile_id"] == "xiongmai_whitelabel"
    assert profile["kind"] == "oem_platform"
    assert profile["status"] == "research"


def test_confidence_is_hint_only(profile: dict) -> None:
    assert profile["confidence"] == "hint_only"


def test_aliases_match_the_research_list(profile: dict) -> None:
    aliases = profile["names"]["aliases"]
    assert len(aliases) == len(set(aliases))
    assert set(aliases) == EXPECTED_ALIASES


def test_explicit_caveat_is_present(profile: dict) -> None:
    assert CAVEAT in profile["relationships"]["caveats"]
    assert CAVEAT in profile["coverage"]["known_limitations"]


def test_no_fingerprint_is_derived_from_an_alias(profile: dict) -> None:
    # Without fingerprints the profile can never match, no matter the alias.
    assert profile.get("fingerprints") == []


def test_oem_relationship_is_possible_not_confirmed(profile: dict) -> None:
    relationships = profile["relationships"]
    assert relationships["possible_oem_relationships"] == ["Xiongmai"]
    assert relationships["caveats"]


def test_profile_passes_the_vendor_schema_validator(profile: dict) -> None:
    from kamkatz.fingerprint.vendor import validate_profile_data

    assert validate_profile_data(profile) == []


def test_coverage_claims_no_measured_accuracy(profile: dict) -> None:
    coverage = profile["coverage"]
    assert coverage["tested_models"] == []
    assert coverage["tested_firmware"] == []
    assert coverage["precision"] is None
    assert coverage["recall"] is None
    assert coverage["last_verified"] is None


def test_alias_lookup_never_yields_an_oem_hypothesis(profile: dict) -> None:
    from kamkatz.fingerprint.vendor import VendorProfileRegistry

    registry = VendorProfileRegistry()
    registry.load_profile(_path())
    for alias in profile["names"]["aliases"]:
        assert registry.get(alias) is not None, f"alias {alias!r} should resolve for humans"
        # Even an observation whose value *is* the alias must not match:
        # aliases are lookup conveniences, never scored evidence.
        observations = [
            {"observation_type": "http_server", "value": alias},
            {"observation_type": "http_title", "value": alias},
            {"observation_type": "onvif", "value": alias},
        ]
        hypotheses = registry.match_fingerprints(observations)
        assert all(h.oem is None for h in hypotheses), f"alias {alias!r} alone produced an OEM hypothesis"
