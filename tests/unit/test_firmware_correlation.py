"""Tests for exact-evidence firmware-to-asset correlation."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from kamkatz.firmware.correlation import FirmwareCorrelation, correlate_firmware_to_asset

HASH = "a" * 64
ANALYSIS = {
    "artifact_id": "fw-0001",
    "sha256": HASH,
    "version": "3.4.5",
    "model": "IPC-HDW2831T",
    "stack": "lighttpd/1.4.35",
    "vendor": "Acme",
}


def _analysis(**overrides):
    return {**ANALYSIS, **overrides}


def _live(**overrides):
    return {"asset_id": "asset-1", **overrides}


# ------------------------------------------------------------------ exact evidence
def test_hash_match_is_confirmed():
    result = correlate_firmware_to_asset(_analysis(), _live(sha256=HASH.upper()))
    assert result is not None
    assert result.match_basis == "hash"
    assert result.confidence == "confirmed"
    assert result.asset_id == "asset-1"
    assert result.artifact_id == "fw-0001"


def test_exact_version_match_is_confirmed():
    result = correlate_firmware_to_asset(
        _analysis(), _live(firmware="3.4.5", model="other", banner="nothing")
    )
    assert result is not None
    assert result.match_basis == "version"
    assert result.confidence == "confirmed"


def test_version_in_banner_is_likely():
    result = correlate_firmware_to_asset(
        _analysis(version="3.4.5"),
        _live(banner="ACME web server 3.4.5 build 2020"),
    )
    assert result is not None
    assert result.match_basis == "version"
    assert result.confidence == "likely"


def test_exact_model_match_is_likely():
    result = correlate_firmware_to_asset(
        _analysis(), _live(model="IPC-HDW2831T")
    )
    assert result is not None
    assert result.match_basis == "model_string"
    assert result.confidence == "likely"


def test_model_in_onvif_response_is_possible():
    result = correlate_firmware_to_asset(
        _analysis(),
        _live(onvif={"device": {"manufacturer": "Acme", "model": "IPC-HDW2831T"}}),
    )
    assert result is not None
    assert result.match_basis == "model_string"
    assert result.confidence == "possible"


def test_stack_match_is_possible():
    result = correlate_firmware_to_asset(
        {"artifact_id": "fw-2", "stack": "lighttpd/1.4.35"},
        _live(banner="HTTP/1.1 200 OK\r\nServer: lighttpd/1.4.35\r\n"),
    )
    assert result is not None
    assert result.match_basis == "stack"
    assert result.confidence == "possible"


# ------------------------------------------------------------------ no weak correlations
def test_vendor_name_alone_never_correlates():
    result = correlate_firmware_to_asset(
        {"artifact_id": "fw-3", "vendor": "Acme"},
        _live(vendor="Acme", banner="Acme camera"),
    )
    assert result is None


def test_model_string_equal_to_vendor_is_not_evidence():
    result = correlate_firmware_to_asset(
        {"artifact_id": "fw-4", "model": "Acme", "vendor": "Acme"},
        _live(vendor="Acme", banner="Acme camera"),
    )
    assert result is None


def test_empty_versions_never_match():
    result = correlate_firmware_to_asset(
        {"artifact_id": "fw-5", "version": ""}, _live(firmware="")
    )
    assert result is None


def test_short_strings_are_not_evidence():
    result = correlate_firmware_to_asset(
        {"artifact_id": "fw-6", "model": "IPC"}, _live(banner="IPC")
    )
    assert result is None


def test_unrelated_inputs_do_not_correlate():
    assert correlate_firmware_to_asset(_analysis(), _live()) is None
    assert correlate_firmware_to_asset({}, {}) is None
    assert correlate_firmware_to_asset(None, _live()) is None


# ------------------------------------------------------------------ duck typing
def test_objects_with_attributes_correlate_too():
    analysis = SimpleNamespace(artifact_id="fw-7", sha256=HASH, vendor="Acme")
    live = SimpleNamespace(asset_id="asset-7", firmware_sha256=HASH)
    result = correlate_firmware_to_asset(analysis, live)
    assert result is not None
    assert result.match_basis == "hash"
    assert result.asset_id == "asset-7"


def test_nested_artifact_hash_is_found():
    result = correlate_firmware_to_asset(
        {"artifact_id": "fw-8", "artifact": {"sha256": HASH}},
        {"asset_id": "asset-8", "firmware": {"sha256": HASH}},
    )
    assert result is not None
    assert result.match_basis == "hash"


# ------------------------------------------------------------------ model
def test_correlation_validates_its_basis():
    with pytest.raises(ValueError):
        FirmwareCorrelation(
            asset_id="a",
            artifact_id="b",
            match_basis="vibes",
            confidence="confirmed",
            evidence_refs=(),
            rationale="no",
        )


def test_correlation_to_dict_round_trips_fields():
    result = correlate_firmware_to_asset(_analysis(), _live(sha256=HASH))
    data = result.to_dict()
    assert data["match_basis"] == "hash"
    assert isinstance(data["evidence_refs"], list)
    assert data["rationale"]
