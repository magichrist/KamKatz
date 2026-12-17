"""Every shipped vendor adapter declares the complete, honest contract.

Code-only: adapters are declared and validated as classes; no transport is
constructed and no socket is opened.
"""

from __future__ import annotations

import pytest

from kamkatz.recon.adapters.base import (
    AUTH_MODE_VOCAB,
    AdapterUnsupportedOperation,
    VendorAdapter,
)
from kamkatz.recon.adapters.registry import all_adapters

ADAPTERS: list[tuple[str, type[VendorAdapter]]] = sorted(all_adapters().items())
IDS = [protocol_id for protocol_id, _ in ADAPTERS]

REQUIRED_CONTRACT_FIELDS = (
    "protocol_id",
    "schema_version",
    "vendors",
    "oem_family",
    "device_roles",
    "transport_requirements",
    "model_families",
    "firmware_families",
    "physical_devices_tested",
    "discovery_operations",
    "fingerprint_operations",
    "capability_extraction",
    "safe_read_only_operations",
    "authenticated_operations",
    "intrusive_operations",
    "read_only_operations",
    "state_changing_operations",
    "auth_modes",
    "capability_map",
    "evidence_emitted",
    "unsupported_operations",
    "rate_timeout_requirements",
    "result_evidence_schema",
    "fixtures",
    "unknowns",
)


def test_all_eleven_vendor_adapters_are_registered() -> None:
    assert len(ADAPTERS) == 11
    assert {
        "axis_vapix",
        "dahua_http_api",
        "hanwha_sunapi",
        "hikvision_isapi",
        "ipro_cgi",
        "reolink_cgi",
        "tiandy_sdk",
        "tvt_api",
        "uniview_netdevsdk",
        "vivotek_cgi",
        "xiongmai_dvrip",
    } == set(IDS)


@pytest.mark.parametrize("protocol_id,adapter_cls", ADAPTERS, ids=IDS)
def test_adapter_declares_every_required_field(protocol_id: str, adapter_cls: type[VendorAdapter]) -> None:
    contract = adapter_cls.contract()
    for field_name in REQUIRED_CONTRACT_FIELDS:
        assert field_name in contract, f"{protocol_id} missing {field_name}"
    assert contract["protocol_id"] == protocol_id
    assert contract["oem_family"] == contract["oem_family"].lower()
    assert contract["intrusive_enabled"] is False
    assert contract["safe_by_default"] is True
    assert contract["read_only_default"] is True


@pytest.mark.parametrize("protocol_id,adapter_cls", ADAPTERS, ids=IDS)
def test_adapter_contract_is_internally_consistent(
    protocol_id: str, adapter_cls: type[VendorAdapter]
) -> None:
    contract = adapter_cls.contract()
    assert contract["read_only_operations"] == (
        contract["safe_read_only_operations"]
        + [
            op
            for op in contract["authenticated_operations"]
            if op not in contract["safe_read_only_operations"]
        ]
    )
    assert set(contract["read_only_operations"]).isdisjoint(contract["state_changing_operations"])
    assert set(contract["unsupported_operations"]).isdisjoint(
        set(contract["read_only_operations"])
        | set(contract["state_changing_operations"])
        | set(contract["discovery_operations"])
        | set(contract["fingerprint_operations"])
        | set(contract["capability_extraction"])
    )


@pytest.mark.parametrize("protocol_id,adapter_cls", ADAPTERS, ids=IDS)
def test_adapter_declares_explicit_refusals(protocol_id: str, adapter_cls: type[VendorAdapter]) -> None:
    unsupported = adapter_cls.unsupported_operations()
    assert unsupported, f"{protocol_id} must declare explicitly unsupported operations"
    for operation in unsupported:
        assert adapter_cls.rejects_operation(operation) is True
        with pytest.raises(AdapterUnsupportedOperation):
            adapter_cls.require_supported_operation(operation)
        # Even with intrusive work enabled, an explicit refusal still raises.
        with pytest.raises(AdapterUnsupportedOperation):
            adapter_cls.require_supported_operation(operation, allow_intrusive=True)


@pytest.mark.parametrize("protocol_id,adapter_cls", ADAPTERS, ids=IDS)
def test_state_changing_operations_are_never_enabled_by_default(
    protocol_id: str, adapter_cls: type[VendorAdapter]
) -> None:
    for operation in adapter_cls.intrusive_operations():
        with pytest.raises(AdapterUnsupportedOperation):
            adapter_cls.require_supported_operation(operation)
        adapter_cls.require_supported_operation(operation, allow_intrusive=True)


@pytest.mark.parametrize("protocol_id,adapter_cls", ADAPTERS, ids=IDS)
def test_safe_operations_are_callable_and_authenticated_ones_are_gated(
    protocol_id: str, adapter_cls: type[VendorAdapter]
) -> None:
    for operation in adapter_cls.safe_read_only_operations():
        adapter_cls.require_supported_operation(operation)
    for operation in adapter_cls.authenticated_operations():
        if operation in adapter_cls.safe_read_only_operations():
            continue
        with pytest.raises(AdapterUnsupportedOperation):
            adapter_cls.require_supported_operation(operation)
        adapter_cls.require_supported_operation(operation, authenticated=True)


@pytest.mark.parametrize("protocol_id,adapter_cls", ADAPTERS, ids=IDS)
def test_adapter_declares_auth_timeouts_rates_and_evidence(
    protocol_id: str, adapter_cls: type[VendorAdapter]
) -> None:
    contract = adapter_cls.contract()
    assert contract["auth_modes"]
    assert set(contract["auth_modes"]) <= AUTH_MODE_VOCAB
    requirements = contract["rate_timeout_requirements"]
    assert requirements["request_timeout_seconds"] > 0
    assert requirements["max_requests_per_host"] >= 1
    assert requirements["credential_lockout_aware"] is True
    assert requirements["retry_policy"]
    assert contract["capability_map"]
    assert contract["evidence_emitted"]
    assert contract["fixtures"]


@pytest.mark.parametrize("protocol_id,adapter_cls", ADAPTERS, ids=IDS)
def test_physical_devices_tested_is_honest(protocol_id: str, adapter_cls: type[VendorAdapter]) -> None:
    # No physical device testing is recorded for these adapters.  If one is ever
    # added it must name a model and firmware, never a bare vendor label.
    for record in adapter_cls.physical_devices_tested:
        assert len(record.split()) >= 2, f"{protocol_id} device record needs model+firmware: {record!r}"


@pytest.mark.parametrize("protocol_id,adapter_cls", ADAPTERS, ids=IDS)
def test_model_family_gate_never_excludes_an_unknown_model(
    protocol_id: str, adapter_cls: type[VendorAdapter]
) -> None:
    assert adapter_cls.supports_model("") is True
    for family in adapter_cls.model_families:
        assert adapter_cls.supports_model(f"{family}-X") is True
    # Firmware gate mirrors model gate: unknown firmware is never excluded.
    assert adapter_cls.supports_firmware("") is True
    for family in adapter_cls.firmware_families:
        assert adapter_cls.supports_firmware(family) is True
