"""ONVIF service capability declaration and conformance honesty.

WS-Discovery (or any SOAP answer) is compatible behaviour, never official
conformance.  Services are declared per ONVIF service with supported and
explicitly refused operations.  No socket is opened.
"""

from __future__ import annotations

import pytest

from kamkatz.fingerprint.onvif_conformance import ConformanceListing, ConformanceState
from kamkatz.recon.adapters.base import AdapterUnsupportedOperation
from kamkatz.recon.onvif_adapter import (
    SERVICE_CAPABILITIES,
    SUPPORTED_OPERATIONS,
    UNSUPPORTED_OPERATIONS,
    ONVIFAdapter,
)


def test_services_distinguish_device_media_ptz_imaging() -> None:
    services = ONVIFAdapter.service_capabilities()
    assert {"device", "media", "ptz", "imaging", "events", "analytics"} <= set(services)
    assert "get_device_information" in services["device"]["supported"]
    assert "get_profiles" in services["media"]["supported"]
    assert "get_status" in services["ptz"]["supported"]
    assert "get_imaging_options" in services["imaging"]["supported"]
    # PTZ movement is declared but refused.
    assert "continuous_move" in services["ptz"]["unsupported"]


def test_supported_and_unsupported_operations_are_disjoint() -> None:
    assert SUPPORTED_OPERATIONS
    assert UNSUPPORTED_OPERATIONS
    assert set(SUPPORTED_OPERATIONS).isdisjoint(UNSUPPORTED_OPERATIONS)
    for service in SERVICE_CAPABILITIES.values():
        assert set(service["supported"]).isdisjoint(service["unsupported"])


def test_ws_discovery_is_compatible_behavior_not_conformance() -> None:
    record = ONVIFAdapter.discovery_conformance(
        True, xaddr="http://10.0.0.10:80/onvif/device_service"
    )
    assert record["state"] == ConformanceState.COMPATIBLE_BEHAVIOR.value
    assert record["officially_conformant"] is False
    assert "not conformance" in " ".join(record["evidence"])


def test_no_discovery_response_is_unknown() -> None:
    record = ONVIFAdapter.discovery_conformance(False)
    assert record["state"] == ConformanceState.UNKNOWN.value
    assert record["officially_conformant"] is False


def test_official_conformance_requires_an_exact_listing() -> None:
    without_listing = ONVIFAdapter.conformance(
        discovery_responded=True, device_model="ACME-1", device_firmware="1.2.3"
    )
    assert without_listing["officially_conformant"] is False

    listing = ConformanceListing(
        manufacturer="Acme",
        model="ACME-1",
        firmware="1.2.3",
        source="https://www.onvif.org/conformant-products/",
        profiles=("S", "T"),
    )
    with_listing = ONVIFAdapter.conformance(
        discovery_responded=True,
        listing=listing,
        device_manufacturer="Acme",
        device_model="ACME-1",
        device_firmware="1.2.3",
    )
    assert with_listing["officially_conformant"] is True
    assert with_listing["state"] == ConformanceState.LISTED_CONFORMANT.value


def test_listing_for_another_firmware_does_not_apply() -> None:
    listing = ConformanceListing(
        manufacturer="Acme", model="ACME-1", firmware="9.9.9", source="https://www.onvif.org/"
    )
    record = ONVIFAdapter.conformance(
        listing=listing, device_model="ACME-1", device_firmware="1.2.3"
    )
    assert record["officially_conformant"] is False


def test_supported_operations_are_accepted() -> None:
    for operation in SUPPORTED_OPERATIONS:
        ONVIFAdapter.require_supported_operation(operation)


@pytest.mark.parametrize("operation", UNSUPPORTED_OPERATIONS)
def test_unsupported_operations_are_rejected_explicitly(operation: str) -> None:
    with pytest.raises(AdapterUnsupportedOperation) as excinfo:
        ONVIFAdapter.require_supported_operation(operation)
    assert "explicitly unsupported" in str(excinfo.value)


def test_unknown_operation_is_rejected() -> None:
    with pytest.raises(AdapterUnsupportedOperation):
        ONVIFAdapter.require_supported_operation("make_me_a_sandwich")


def test_contract_reports_conformance_honestly() -> None:
    contract = ONVIFAdapter.contract()
    assert contract["conformance"]["officially_conformant"] is False
    assert contract["conformance"]["ws_discovery_implies"] == "compatible-behavior-observed"
    assert contract["read_only"] is True
    assert contract["intrusive_enabled"] is False
    assert contract["physical_devices_tested"] == []
    assert contract["fixtures"]
