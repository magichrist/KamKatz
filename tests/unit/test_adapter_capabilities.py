"""Unit tests for the adapter capability declaration and explicit refusal.

No socket is opened: the adapter is only declared, validated and asked which
operations it supports.
"""

from __future__ import annotations

from typing import Any

import pytest

from kamkatz.recon.adapters.base import (
    AUTH_MODE_VOCAB,
    AdapterCredentials,
    AdapterResult,
    AdapterTarget,
    AdapterUnsupportedOperation,
    VendorAdapter,
)


class CapabilityAdapter(VendorAdapter):
    protocol_id = "capability_demo"
    schema_version = 1
    device_roles = ("camera",)
    transport_requirements = ("http",)

    @classmethod
    def safe_read_only_operations(cls) -> list[str]:
        return ["get_device_info"]

    @classmethod
    def authenticated_operations(cls) -> list[str]:
        return ["get_device_info_authenticated"]

    @classmethod
    def intrusive_operations(cls) -> list[str]:
        return ["set_device_time"]

    @classmethod
    def auth_modes(cls) -> list[str]:
        return ["none", "digest"]

    @classmethod
    def capability_map(cls) -> dict[str, Any]:
        return {"device_info": "/info", "stream_uri": "unknown"}

    @classmethod
    def evidence_emitted(cls) -> list[str]:
        return ["paths", "fingerprint"]

    @classmethod
    def unsupported_operations(cls) -> list[str]:
        return ["reboot_device"]

    async def inspect(
        self, target: AdapterTarget, credentials: AdapterCredentials | None = None
    ) -> AdapterResult:
        return AdapterResult(protocol_id=self.protocol_id, host=target.host, port=target.port)


def _subclass(**overrides: Any) -> type[CapabilityAdapter]:
    return type("OverriddenCapabilityAdapter", (CapabilityAdapter,), dict(overrides))


# --------------------------------------------------------------------- declaration


def test_contract_includes_capability_declaration() -> None:
    contract = CapabilityAdapter.contract()
    for key in (
        "read_only_operations",
        "state_changing_operations",
        "auth_modes",
        "capability_map",
        "evidence_emitted",
        "unsupported_operations",
        "rate_timeout_requirements",
    ):
        assert key in contract, key
    assert contract["read_only_operations"] == [
        "get_device_info",
        "get_device_info_authenticated",
    ]
    assert contract["state_changing_operations"] == ["set_device_time"]
    assert contract["unsupported_operations"] == ["reboot_device"]
    assert contract["auth_modes"] == ["none", "digest"]
    assert contract["capability_map"]["device_info"] == "/info"


def test_capability_declaration_exposes_timeouts_and_rate_limits() -> None:
    declaration = CapabilityAdapter.capability_declaration()
    assert declaration["timeouts"]["request_timeout_seconds"] > 0
    assert declaration["rate_limits"]["max_requests_per_host"] >= 1
    assert declaration["rate_limits"]["credential_lockout_aware"] is True
    assert declaration["evidence_emitted"] == ["paths", "fingerprint"]


def test_auth_mode_vocabulary_is_declared() -> None:
    assert {"none", "basic", "digest"} <= AUTH_MODE_VOCAB


# --------------------------------------------------------------------- explicit refusal


def test_supported_safe_operation_is_allowed() -> None:
    CapabilityAdapter.require_supported_operation("get_device_info")


def test_authenticated_operation_requires_the_authenticated_posture() -> None:
    with pytest.raises(AdapterUnsupportedOperation):
        CapabilityAdapter.require_supported_operation("get_device_info_authenticated")
    CapabilityAdapter.require_supported_operation(
        "get_device_info_authenticated", authenticated=True
    )


def test_intrusive_operation_requires_explicit_opt_in() -> None:
    with pytest.raises(AdapterUnsupportedOperation):
        CapabilityAdapter.require_supported_operation("set_device_time")
    CapabilityAdapter.require_supported_operation("set_device_time", allow_intrusive=True)


def test_explicitly_unsupported_operation_is_rejected_even_with_opt_in() -> None:
    with pytest.raises(AdapterUnsupportedOperation) as excinfo:
        CapabilityAdapter.require_supported_operation("reboot_device", allow_intrusive=True)
    assert "explicitly unsupported" in str(excinfo.value)
    assert CapabilityAdapter.rejects_operation("reboot_device")
    assert not CapabilityAdapter.rejects_operation("get_device_info")


def test_unknown_operation_is_rejected() -> None:
    with pytest.raises(AdapterUnsupportedOperation):
        CapabilityAdapter.require_supported_operation("nonexistent_op")


# --------------------------------------------------------------------- validation


def test_unknown_auth_mode_fails_contract_validation() -> None:
    errors = _subclass(auth_modes=lambda: ["kerberos-fancy"]).contract_errors()
    assert any("unknown auth modes" in error for error in errors)


def test_empty_auth_modes_fail_contract_validation() -> None:
    errors = _subclass(auth_modes=lambda: []).contract_errors()
    assert any("auth_modes must not be empty" in error for error in errors)


def test_operation_cannot_be_both_supported_and_unsupported() -> None:
    errors = _subclass(unsupported_operations=lambda: ["get_device_info"]).contract_errors()
    assert any("both supported and unsupported" in error for error in errors)


def test_capability_map_must_be_a_mapping() -> None:
    errors = _subclass(capability_map=lambda: ["not", "a", "mapping"]).contract_errors()
    assert any("capability_map must be a mapping" in error for error in errors)


def test_evidence_keys_must_be_identifiers() -> None:
    errors = _subclass(evidence_emitted=lambda: ["not a key!"]).contract_errors()
    assert any("evidence key" in error for error in errors)
