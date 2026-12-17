"""Tests for the global manufacturer vendor profiles (Phase 5b).

Each profile is a declarative YAML document; these tests pin the required
identity, roles and protocol candidates and enforce the honesty rules: no
verified claim without fixtures, no OEM relationship without a caveat and no
measured precision/recall without tested models or firmware.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from kamkatz.firmware.coverage import load_vendor_profiles, vendor_data_dir

# profile id -> (canonical name, required protocol candidates)
GLOBAL_PROFILES = {
    "axis": ("Axis Communications", {"onvif", "rtsp", "vapix", "http", "https"}),
    "hanwha": ("Hanwha Vision / Wisenet", {"onvif", "rtsp", "sunapi", "http", "https"}),
    "bosch": ("Bosch Security", {"onvif", "rtsp", "vendor_api"}),
    "vivotek": ("Vivotek", {"onvif", "rtsp", "vendor_api"}),
    "ipro": ("i-PRO", {"onvif", "rtsp", "ipro_cgi", "vendor_api"}),
    "avigilon": ("Avigilon / Motorola Solutions", {"onvif", "rtsp", "vendor_api"}),
    "mobotix": ("Mobotix", {"onvif", "rtsp", "vendor_api"}),
    "dlink": ("D-Link", {"onvif", "rtsp", "http"}),
    "foscam": ("Foscam", {"onvif", "rtsp", "cgi", "http"}),
}

KNOWN_ROLES = {
    "camera",
    "ptz",
    "encoder",
    "recorder",
    "dvr",
    "nvr",
    "vms",
    "intercom",
    "gateway",
    "video_appliance",
    "doorbell",
    "access-control",
}


def _profile_path(profile_id: str) -> Path:
    return vendor_data_dir() / f"{profile_id}.yaml"


def _load(profile_id: str) -> dict:
    return yaml.safe_load(_profile_path(profile_id).read_text(encoding="utf-8"))


@pytest.mark.parametrize("profile_id", sorted(GLOBAL_PROFILES))
def test_global_profile_exists_and_is_a_manufacturer(profile_id: str) -> None:
    data = _load(profile_id)
    assert data["schema_version"] == 1
    assert data["profile_id"] == profile_id
    assert data["kind"] == "manufacturer"
    assert data["status"] in {"research", "experimental", "verified", "deprecated"}


@pytest.mark.parametrize("profile_id", sorted(GLOBAL_PROFILES))
def test_global_profile_canonical_name(profile_id: str) -> None:
    canonical, _ = GLOBAL_PROFILES[profile_id]
    assert _load(profile_id)["names"]["canonical"] == canonical


@pytest.mark.parametrize("profile_id", sorted(GLOBAL_PROFILES))
def test_global_profile_declares_required_protocol_candidates(profile_id: str) -> None:
    _, required = GLOBAL_PROFILES[profile_id]
    protocols = _load(profile_id)["protocols"]["supported_candidates"]
    assert required <= set(protocols)
    assert len(protocols) == len(set(protocols)), "protocol candidates must be unique"


@pytest.mark.parametrize("profile_id", sorted(GLOBAL_PROFILES))
def test_global_profile_roles_are_known_and_non_empty(profile_id: str) -> None:
    roles = _load(profile_id)["products"]["device_roles"]
    assert roles
    assert set(roles) <= KNOWN_ROLES


def test_axis_declares_every_documented_role() -> None:
    roles = _load("axis")["products"]["device_roles"]
    assert {"camera", "ptz", "encoder", "recorder", "vms"} <= set(roles)


@pytest.mark.parametrize("profile_id", sorted(GLOBAL_PROFILES))
def test_global_profile_passes_the_vendor_schema_validator(profile_id: str) -> None:
    from kamkatz.fingerprint.vendor import validate_profile_file

    assert validate_profile_file(_profile_path(profile_id)) == []


@pytest.mark.parametrize("profile_id", sorted(GLOBAL_PROFILES))
def test_verified_status_requires_fixtures(profile_id: str) -> None:
    data = _load(profile_id)
    if data["status"] == "verified":
        assert data.get("fixtures"), "a verified profile must cite exercised fixtures"
    for fingerprint in data.get("fingerprints") or []:
        assert fingerprint.get("source"), "every fingerprint needs provenance"


@pytest.mark.parametrize("profile_id", sorted(GLOBAL_PROFILES))
def test_oem_relationships_always_carry_a_caveat(profile_id: str) -> None:
    relationships = _load(profile_id).get("relationships") or {}
    if relationships.get("possible_oem_relationships"):
        assert relationships.get("caveats"), "an OEM relationship is a hypothesis and must be caveated"


@pytest.mark.parametrize("profile_id", sorted(GLOBAL_PROFILES))
def test_coverage_numbers_are_evidence_backed(profile_id: str) -> None:
    coverage = _load(profile_id).get("coverage") or {}
    precision, recall = coverage.get("precision"), coverage.get("recall")
    for value in (precision, recall):
        assert value is None or 0.0 <= float(value) <= 1.0
    if precision is not None or recall is not None:
        assert coverage.get("tested_models") or coverage.get("tested_firmware")
    else:
        assert coverage.get("known_limitations"), (
            "unmeasured precision/recall must be explained as a limitation"
        )


def test_vendor_profile_ids_are_unique() -> None:
    profiles = load_vendor_profiles()
    ids = [profile["profile_id"] for profile in profiles]
    assert len(ids) == len(set(ids))
    assert set(GLOBAL_PROFILES) <= set(ids)
