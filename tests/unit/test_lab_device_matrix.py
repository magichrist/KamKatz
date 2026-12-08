"""Unit tests for the typed real-device matrix and its coverage validation."""

from __future__ import annotations

import pytest

from kamkatz.recon.adapters.registry import all_adapters
from kamkatz.recon.lab.device_matrix import (
    ADAPTER_PROTOCOL_FAMILIES,
    DEVICE_MATRIX,
    SUPPORTED_PROTOCOL_FAMILIES,
    DeviceMatrixEntry,
    DeviceMatrixError,
    DeviceRole,
    ProtocolFamily,
    ValidationSource,
    assert_device_matrix_valid,
    covered_families,
    matrix_entries_for,
    validate_device_matrix,
)


def test_default_matrix_is_valid() -> None:
    assert validate_device_matrix() == []
    assert_device_matrix_valid()


def test_every_supported_family_is_covered() -> None:
    covered = covered_families(DEVICE_MATRIX)
    assert covered == set(SUPPORTED_PROTOCOL_FAMILIES)
    for family in SUPPORTED_PROTOCOL_FAMILIES:
        assert matrix_entries_for(family), family


def test_validation_fails_when_a_supported_family_has_no_entry() -> None:
    entries = [
        entry for entry in DEVICE_MATRIX if ProtocolFamily.TIANDY_API not in entry.protocols
    ]
    issues = validate_device_matrix(entries)
    assert any("tiandy-api" in issue and "no device or simulator entry" in issue for issue in issues)
    with pytest.raises(DeviceMatrixError):
        assert_device_matrix_valid(entries)


def test_validation_only_checks_claimed_families() -> None:
    entries = [
        entry for entry in DEVICE_MATRIX if ProtocolFamily.TIANDY_API not in entry.protocols
    ]
    assert validate_device_matrix(
        entries, supported_families=(ProtocolFamily.ONVIF, ProtocolFamily.RTSP)
    ) == []


def test_simulator_only_entries_are_marked() -> None:
    assert DEVICE_MATRIX
    for entry in DEVICE_MATRIX:
        assert entry.source is ValidationSource.LAB_SIMULATOR
        assert entry.simulator_validated_only is True
        assert entry.physical_device is False
        assert entry.limitations
        assert any("simulator" in limitation for limitation in entry.limitations)
        data = entry.to_dict()
        assert data["simulator_validated_only"] is True
        assert data["source"] == "lab-simulator"


def test_simulator_entry_without_limitations_is_rejected() -> None:
    entry = DeviceMatrixEntry(
        vendor="Lab",
        model="Model",
        hardware_revision="",
        firmware="",
        role=DeviceRole.CAMERA,
        protocols=(ProtocolFamily.ONVIF,),
        capabilities_tested=("discovery",),
        tests_passed=1,
        tests_failed=0,
        tested_on="2026-12-08",
        lab_setup="in-process",
        limitations=(),
    )
    issues = validate_device_matrix([entry])
    assert any("must state its limitations" in issue for issue in issues)


def test_physical_entry_must_name_its_identity() -> None:
    entry = DeviceMatrixEntry(
        vendor="Lab",
        model="",
        hardware_revision="",
        firmware="",
        role=DeviceRole.CAMERA,
        protocols=tuple(SUPPORTED_PROTOCOL_FAMILIES),
        capabilities_tested=("discovery",),
        tests_passed=1,
        tests_failed=0,
        tested_on="",
        lab_setup="rack",
        limitations=("none",),
        source=ValidationSource.PHYSICAL_DEVICE,
    )
    issues = validate_device_matrix([entry])
    for name in ("model", "hardware_revision", "firmware", "tested_on"):
        assert any(name in issue for issue in issues)


def test_unapproved_device_is_rejected() -> None:
    entry = DeviceMatrixEntry(
        vendor="Production",
        model="P-1",
        hardware_revision="A",
        firmware="1.0",
        role=DeviceRole.CAMERA,
        protocols=(ProtocolFamily.ONVIF,),
        capabilities_tested=("discovery",),
        tests_passed=1,
        tests_failed=0,
        tested_on="2026-12-08",
        lab_setup="production network",
        limitations=("not approved",),
        source=ValidationSource.PHYSICAL_DEVICE,
        approved_lab=False,
    )
    issues = validate_device_matrix([entry])
    assert any("unapproved device" in issue for issue in issues)


def test_adapter_protocol_families_cover_the_registry() -> None:
    registered = set(all_adapters())
    assert registered <= set(ADAPTER_PROTOCOL_FAMILIES)
    for family in ADAPTER_PROTOCOL_FAMILIES.values():
        assert family in SUPPORTED_PROTOCOL_FAMILIES


def test_matrix_entries_are_deterministic() -> None:
    first = [entry.to_dict() for entry in DEVICE_MATRIX]
    second = [entry.to_dict() for entry in DEVICE_MATRIX]
    assert first == second
