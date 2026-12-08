"""Unit tests for the ONVIF conformance credibility model.

A WS-Discovery response proves compatible behaviour, never official
conformance.
"""

from __future__ import annotations

import pytest

from kamkatz.fingerprint.onvif_conformance import (
    ConformanceListing,
    ConformanceState,
    from_listing,
    from_local_test,
    from_ws_discovery,
    resolve,
)


def _listing(**overrides) -> ConformanceListing:
    data = dict(
        manufacturer="Acme",
        model="ACME-1",
        firmware="1.2.3",
        source="https://www.onvif.org/conformant-products/",
        profiles=("S", "T"),
    )
    data.update(overrides)
    return ConformanceListing(**data)


# --------------------------------------------------------------------- behaviour vs conformance


def test_ws_discovery_response_is_behaviour_not_conformance() -> None:
    conformance = from_ws_discovery(True, xaddr="http://10.0.0.5/onvif/device_service")
    assert conformance.state is ConformanceState.COMPATIBLE_BEHAVIOR
    assert conformance.is_officially_conformant is False
    assert "not conformance" in conformance.evidence[0]


def test_no_ws_discovery_response_is_unknown() -> None:
    conformance = from_ws_discovery(False)
    assert conformance.state is ConformanceState.UNKNOWN
    assert conformance.is_officially_conformant is False


def test_local_test_pass_is_not_official_conformance() -> None:
    conformance = from_local_test(True, model="ACME-1", firmware="1.2.3")
    assert conformance.state is ConformanceState.LOCAL_TEST_PASSED
    assert conformance.is_officially_conformant is False
    assert conformance.model == "ACME-1"


def test_resolve_discovery_only_never_claims_conformance() -> None:
    conformance = resolve(discovery_responded=True, discovery_xaddr="http://10.0.0.5/x")
    assert conformance.state is ConformanceState.COMPATIBLE_BEHAVIOR
    assert conformance.is_officially_conformant is False


# --------------------------------------------------------------------- listings


def test_exact_listing_is_the_only_official_conformance() -> None:
    conformance = from_listing(
        _listing(), device_model="ACME-1", device_firmware="1.2.3", device_manufacturer="Acme"
    )
    assert conformance.state is ConformanceState.LISTED_CONFORMANT
    assert conformance.is_officially_conformant is True
    assert conformance.source.startswith("https://")
    assert conformance.profiles == ("S", "T")


def test_listing_for_another_firmware_does_not_apply() -> None:
    conformance = from_listing(_listing(), device_model="ACME-1", device_firmware="9.9.9")
    assert conformance.state is ConformanceState.UNKNOWN
    assert conformance.is_officially_conformant is False
    assert "does not match" in conformance.evidence[0]


def test_listing_for_another_model_does_not_apply() -> None:
    conformance = from_listing(
        _listing(), device_model="OTHER-9", device_firmware="1.2.3"
    )
    assert conformance.state is ConformanceState.UNKNOWN


def test_listing_requires_firmware_and_source() -> None:
    with pytest.raises(ValueError):
        ConformanceListing(manufacturer="Acme", model="ACME-1", firmware="", source="x")
    with pytest.raises(ValueError):
        ConformanceListing(manufacturer="Acme", model="ACME-1", firmware="1.2.3", source="")


def test_resolve_keeps_the_strongest_state() -> None:
    conformance = resolve(
        discovery_responded=True,
        local_test_passed=True,
        listing=_listing(),
        device_manufacturer="Acme",
        device_model="ACME-1",
        device_firmware="1.2.3",
        software_version="1.2.3-build7",
    )
    assert conformance.state is ConformanceState.LISTED_CONFORMANT
    assert conformance.is_officially_conformant is True
    assert conformance.software_version == "1.2.3-build7"


def test_a_listing_mismatch_never_downgrades_observed_behaviour() -> None:
    conformance = resolve(
        discovery_responded=True,
        listing=_listing(),
        device_model="ACME-1",
        device_firmware="0.0.1",
    )
    assert conformance.state is ConformanceState.COMPATIBLE_BEHAVIOR


def test_state_ranking_is_monotonic() -> None:
    order = [
        ConformanceState.UNKNOWN,
        ConformanceState.COMPATIBLE_BEHAVIOR,
        ConformanceState.LOCAL_TEST_PASSED,
        ConformanceState.LISTED_CONFORMANT,
    ]
    assert [state.rank for state in order] == sorted(state.rank for state in order)


def test_to_dict_records_source_and_versions() -> None:
    conformance = from_listing(
        _listing(), device_model="ACME-1", device_firmware="1.2.3", device_manufacturer="Acme"
    )
    payload = conformance.to_dict()
    assert payload["state"] == "listed-conformant"
    assert payload["officially_conformant"] is True
    assert payload["firmware"] == "1.2.3"
    assert payload["source"]
