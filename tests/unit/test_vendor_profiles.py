"""Unit tests for the bundled vendor/OEM profile data.

These tests read the shipped YAML data (not documentation) and enforce the
honesty rules: brand families stay distinct, aliases are hints only, and no
profile claims verification without a fixture.
"""

from __future__ import annotations

from collections import Counter

import pytest

from kamkatz.fingerprint.vendor import (
    FINGERPRINT_CONFIDENCES,
    OBSERVATION_TYPES,
    PROFILE_KINDS,
    PROFILE_STATUSES,
    SCHEMA_VERSION,
    bundled_registry,
    bundled_vendor_dir,
    load_schema,
    validate_profile_file,
)

#: Profiles owned by Phase 5a (Chinese manufacturers + the Xiongmai OEM platform).
PHASE_5A_PROFILES = {
    "hikvision",
    "dahua",
    "uniview",
    "tiandy",
    "tvt",
    "xiongmai_sofia",
    "longse",
    "sunell",
    "jovision",
    "kedacom",
    "milesight",
    "reolink",
}


@pytest.fixture(scope="module")
def registry():
    return bundled_registry()


def test_all_phase_5a_profiles_are_bundled(registry) -> None:
    loaded = {profile.profile_id for profile in registry.all_profiles()}
    assert loaded >= PHASE_5A_PROFILES


def test_every_bundled_profile_uses_known_enums(registry) -> None:
    for profile in registry.all_profiles():
        assert profile.kind in PROFILE_KINDS, profile.profile_id
        assert profile.status in PROFILE_STATUSES, profile.profile_id
        assert profile.canonical.strip(), profile.profile_id
        for fingerprint in profile.fingerprints:
            assert fingerprint.observation_type in OBSERVATION_TYPES, profile.profile_id
            assert fingerprint.confidence in FINGERPRINT_CONFIDENCES, profile.profile_id
            assert 0.0 <= fingerprint.weight <= 1.0, profile.profile_id


def test_every_bundled_profile_file_validates() -> None:
    paths = sorted(bundled_vendor_dir().glob("*.y*ml"))
    assert paths
    for path in paths:
        assert validate_profile_file(path) == [], path.name


def test_no_profile_claims_verification_without_fixtures(registry) -> None:
    for profile in registry.all_profiles():
        if profile.status == "verified":
            assert profile.fixtures, f"{profile.profile_id} claims verified without fixtures"


def test_no_duplicate_fingerprints_within_a_profile(registry) -> None:
    for profile in registry.all_profiles():
        keys = [(fp.observation_type, fp.pattern) for fp in profile.fingerprints]
        duplicates = [key for key, count in Counter(keys).items() if count > 1]
        assert not duplicates, f"{profile.profile_id}: {duplicates}"


def test_every_fingerprint_has_provenance(registry) -> None:
    for profile in registry.all_profiles():
        for fingerprint in profile.fingerprints:
            assert fingerprint.source.strip(), f"{profile.profile_id}: {fingerprint.pattern}"


# --------------------------------------------------------------------- Hikvision
def test_hikvision_keeps_related_brands_distinct(registry) -> None:
    profile = registry.get("hikvision")
    assert profile is not None
    assert profile.kind == "manufacturer"
    assert {"HiLook", "EZVIZ"} <= set(profile.related_brands)
    # Related brands are relationships, never aliases that would merge identity.
    assert "HiLook" not in profile.aliases
    assert "EZVIZ" not in profile.aliases


def test_hikvision_declares_roles_protocols_and_isapi(registry) -> None:
    profile = registry.get("hikvision")
    assert {"camera", "ptz", "encoder", "dvr", "nvr", "vms"} <= set(profile.device_roles)
    assert {"onvif", "rtsp", "isapi", "http", "https"} <= set(profile.protocol_candidates)
    patterns = {(fp.observation_type, fp.pattern) for fp in profile.fingerprints}
    assert ("http_body", "ISAPI") in patterns
    assert ("path", "/ISAPI/System/deviceInfo") in patterns
    assert any(pattern.startswith("DS-2CD") for pattern in profile.model_patterns)
    assert any(pattern.startswith("DS-2DE") for pattern in profile.model_patterns)


# --------------------------------------------------------------------- Dahua
def test_dahua_imou_is_related_not_aliased(registry) -> None:
    profile = registry.get("dahua")
    assert profile is not None
    assert "Imou" in profile.related_brands
    assert "Imou" not in profile.aliases


def test_dahua_declares_api_family(registry) -> None:
    profile = registry.get("dahua")
    assert {"onvif", "rtsp", "dahua_http_api", "dahua_cgi", "dhip", "netsdk"} <= set(
        profile.protocol_candidates
    )
    assert any(fp.observation_type == "port" and fp.pattern == "37777" for fp in profile.fingerprints)


# --------------------------------------------------------------------- Xiongmai
def test_xiongmai_is_an_oem_platform_with_port_hint(registry) -> None:
    profile = registry.get("xiongmai_sofia")
    assert profile is not None
    assert profile.kind == "oem_platform"
    assert profile.is_oem_platform is True
    assert any(fp.observation_type == "port" and fp.pattern == "34567" for fp in profile.fingerprints)


def test_xiongmai_port_is_a_clue_not_proof(registry) -> None:
    profile = registry.get("xiongmai_sofia")
    caveats = " ".join(profile.caveats).lower()
    assert "34567" in caveats
    assert "not proof" in caveats


def test_xiongmai_whitelabel_aliases_are_hint_only(registry) -> None:
    profile = registry.get("xiongmai_sofia")
    assert "Zmodo" in profile.aliases
    caveats = " ".join(profile.caveats).lower()
    assert "not sufficient" in caveats
    # An alias-looking observation produces no OEM hypothesis on its own.
    assert registry.match_fingerprints([{"observation_type": "http_title", "value": "Zmodo"}]) == []


def test_xiongmai_fingerprints_can_raise_oem(registry) -> None:
    hypotheses = registry.match_fingerprints(
        [
            {"observation_type": "http_title", "value": "NetSurveillance"},
            {"observation_type": "port", "value": "34567"},
        ]
    )
    by_id = {hypothesis.vendor_id: hypothesis for hypothesis in hypotheses}
    assert by_id["xiongmai_sofia"].oem == "Xiongmai / XM / Sofia"
    assert by_id["xiongmai_sofia"].brand is None


# --------------------------------------------------------------------- others
@pytest.mark.parametrize(
    ("profile_id", "protocol"),
    [
        ("uniview", "netdevsdk"),
        ("tiandy", "tiandy_sdk"),
        ("tvt", "tvt_api"),
        ("tvt", "nvms"),
    ],
)
def test_vendor_protocol_candidates(registry, profile_id: str, protocol: str) -> None:
    profile = registry.get(profile_id)
    assert profile is not None
    assert protocol in profile.protocol_candidates


def test_manufacturer_profiles_are_not_oem_platforms(registry) -> None:
    for profile_id in PHASE_5A_PROFILES - {"xiongmai_sofia"}:
        profile = registry.get(profile_id)
        assert profile.kind == "manufacturer", profile_id
        assert profile.is_brand is True


# --------------------------------------------------------------------- schema sync
def test_schema_document_matches_code_enums() -> None:
    schema = load_schema()
    assert schema["schema_version"] == SCHEMA_VERSION
    assert set(schema["enums"]["kind"]) == set(PROFILE_KINDS)
    assert set(schema["enums"]["status"]) == set(PROFILE_STATUSES)
    assert set(schema["enums"]["fingerprint_confidence"]) == set(FINGERPRINT_CONFIDENCES)
    assert set(schema["enums"]["observation_type"]) == set(OBSERVATION_TYPES)


def test_schema_document_declares_required_fields() -> None:
    schema = load_schema()
    assert {"schema_version", "profile_id", "kind", "names", "status"} <= set(
        schema["required_fields"]
    )
    assert set(schema["required_fields"]) <= set(schema["fields"])
