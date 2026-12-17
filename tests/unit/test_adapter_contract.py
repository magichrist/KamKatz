"""Unit tests for the vendor adapter contract framework.

Code behavior only: contracts are declared, validated and registered without
opening a socket or constructing a transport.
"""

from __future__ import annotations

from typing import Any

import pytest

from kamkatz.recon.adapters.base import (
    CONTRACT_SCHEMA_VERSION,
    SUPPORTED_ADAPTER_SCHEMA_VERSIONS,
    AdapterContractError,
    AdapterCredentials,
    AdapterHttpResponse,
    AdapterObservation,
    AdapterRegistry,
    AdapterResult,
    AdapterTarget,
    AuthScheme,
    VendorAdapter,
    describe_auth_challenge,
    parse_auth_schemes,
    preferred_auth_scheme,
    redact_mapping,
)


class DemoAdapter(VendorAdapter):
    """Minimal valid adapter used to exercise the framework."""

    protocol_id = "demo_vendor"
    schema_version = 1
    device_roles = ("camera",)
    transport_requirements = ("http",)
    vendors = ("DemoCam",)
    model_families = ("DC-",)

    @classmethod
    def discovery_operations(cls) -> list[str]:
        return ["probe_http_root"]

    @classmethod
    def fingerprint_operations(cls) -> list[str]:
        return ["server_header"]

    @classmethod
    def capability_extraction(cls) -> list[str]:
        return ["codec_inventory"]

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
    def fixtures(cls) -> list[str]:
        return ["demo_device_info"]

    async def inspect(
        self, target: AdapterTarget, credentials: AdapterCredentials | None = None
    ) -> AdapterResult:
        return AdapterResult(protocol_id=self.protocol_id, host=target.host, port=target.port)


def _adapter_class(**overrides: Any) -> type[VendorAdapter]:
    """A DemoAdapter subclass with class attributes overridden."""
    return type("OverriddenAdapter", (DemoAdapter,), dict(overrides))


# ------------------------------------------------------------------ contract declaration


def test_contract_declares_every_required_field() -> None:
    contract = DemoAdapter.contract()
    for key in (
        "protocol_id",
        "schema_version",
        "contract_schema_version",
        "device_roles",
        "transport_requirements",
        "discovery_operations",
        "fingerprint_operations",
        "capability_extraction",
        "safe_read_only_operations",
        "authenticated_operations",
        "intrusive_operations",
        "rate_timeout_requirements",
        "result_evidence_schema",
        "fixtures",
    ):
        assert key in contract, key
    assert contract["protocol_id"] == "demo_vendor"
    assert contract["schema_version"] == 1
    assert contract["contract_schema_version"] == CONTRACT_SCHEMA_VERSION
    assert contract["device_roles"] == ["camera"]
    assert contract["transport_requirements"] == ["http"]


def test_contract_is_safe_by_default() -> None:
    contract = DemoAdapter.contract()
    assert contract["safe_by_default"] is True
    assert contract["read_only_default"] is True
    assert contract["intrusive_enabled"] is False
    # intrusive operations are declared for planning, never enabled
    assert contract["intrusive_operations"] == ["set_device_time"]


def test_contract_operations_come_from_the_declarations() -> None:
    contract = DemoAdapter.contract()
    assert contract["safe_read_only_operations"] == ["get_device_info"]
    assert contract["authenticated_operations"] == ["get_device_info_authenticated"]
    assert contract["discovery_operations"] == ["probe_http_root"]
    assert contract["fixtures"] == ["demo_device_info"]


def test_schema_version_gate_rejects_unknown_versions() -> None:
    adapter_cls = _adapter_class(schema_version=99)
    errors = adapter_cls.contract_errors()
    assert any("unsupported adapter schema_version" in error for error in errors)
    with pytest.raises(AdapterContractError):
        adapter_cls.contract()
    registry = AdapterRegistry()
    with pytest.raises(AdapterContractError):
        registry.register(adapter_cls)
    assert len(registry) == 0


def test_supports_schema_version() -> None:
    for version in SUPPORTED_ADAPTER_SCHEMA_VERSIONS:
        assert DemoAdapter.supports_schema_version(version)
    assert not DemoAdapter.supports_schema_version(99)
    assert not DemoAdapter.supports_schema_version(True)  # bool is not a version


def test_invalid_protocol_id_is_rejected() -> None:
    adapter_cls = _adapter_class(protocol_id="Demo Vendor!")
    assert any("protocol_id" in error for error in adapter_cls.contract_errors())


def test_empty_declarations_are_rejected() -> None:
    adapter_cls = _adapter_class(device_roles=(), transport_requirements=())
    errors = adapter_cls.contract_errors()
    assert any("device_roles" in error for error in errors)
    assert any("transport_requirements" in error for error in errors)


def test_unknown_device_roles_are_rejected() -> None:
    adapter_cls = _adapter_class(device_roles=("camera", "toaster"))
    assert any("unknown device roles" in error for error in adapter_cls.contract_errors())


def test_intrusive_operation_cannot_be_declared_safe() -> None:
    class UnsafeAdapter(DemoAdapter):
        @classmethod
        def safe_read_only_operations(cls) -> list[str]:
            return ["get_device_info", "set_device_time"]

    errors = UnsafeAdapter.contract_errors()
    assert any("both safe and intrusive" in error for error in errors)
    with pytest.raises(AdapterContractError):
        UnsafeAdapter.contract()


def test_state_changing_verb_in_safe_operation_is_rejected() -> None:
    class SneakyAdapter(DemoAdapter):
        @classmethod
        def safe_read_only_operations(cls) -> list[str]:
            return ["reboot_device"]

    assert any("state-changing" in error for error in SneakyAdapter.contract_errors())


def test_require_safe_operation_guards_the_runtime() -> None:
    DemoAdapter.require_safe_operation("get_device_info")
    DemoAdapter.require_safe_operation("get_device_info_authenticated")
    with pytest.raises(AdapterContractError):
        DemoAdapter.require_safe_operation("set_device_time")
    with pytest.raises(AdapterContractError):
        DemoAdapter.require_safe_operation("undeclared_operation")


def test_enabled_operations_are_safe_by_default() -> None:
    assert DemoAdapter.enabled_operations() == ["get_device_info"]
    assert DemoAdapter.enabled_operations(authenticated=True) == [
        "get_device_info",
        "get_device_info_authenticated",
    ]
    with_intrusive = DemoAdapter.enabled_operations(allow_intrusive=True)
    assert "set_device_time" in with_intrusive


# ------------------------------------------------------------------ model awareness


def test_model_aware_matching() -> None:
    assert DemoAdapter.supports_model("DC-1234") is True
    assert DemoAdapter.supports_model("dc-1234") is True
    assert DemoAdapter.supports_model("OTHER-1") is False
    # no model evidence yet: never exclude the adapter
    assert DemoAdapter.supports_model("") is True


def test_family_agnostic_adapter_supports_anything() -> None:
    class AgnosticAdapter(DemoAdapter):
        model_families = ()

    assert AgnosticAdapter.supports_model("ANY-MODEL") is True


# ------------------------------------------------------------------ registry


def test_registry_register_get_and_list() -> None:
    registry = AdapterRegistry()
    registry.register(DemoAdapter)
    assert registry.get("demo_vendor") is DemoAdapter
    assert registry.get("missing") is None
    assert registry.all_adapters() == [DemoAdapter]
    assert registry.protocol_ids() == ["demo_vendor"]
    assert "demo_vendor" in registry
    assert len(registry) == 1


def test_registry_rejects_duplicate_protocol_ids() -> None:
    registry = AdapterRegistry()
    registry.register(DemoAdapter)
    with pytest.raises(AdapterContractError):
        registry.register(DemoAdapter)


def test_registry_for_vendor_matching() -> None:
    registry = AdapterRegistry()
    registry.register(DemoAdapter)
    assert registry.for_vendor("DemoCam") == [DemoAdapter]
    assert registry.for_vendor("democam") == [DemoAdapter]
    assert registry.for_vendor("DemoCam Technology") == [DemoAdapter]
    assert registry.for_vendor("") == []
    # a two-letter token must not match half the registry
    registry_short = AdapterRegistry()

    class TwoLetterAdapter(DemoAdapter):
        protocol_id = "two_letter"
        vendors = ("XM",)

    registry_short.register(TwoLetterAdapter)
    assert registry_short.for_vendor("X") == []


def test_registry_version_view() -> None:
    registry = AdapterRegistry()
    registry.register(DemoAdapter)
    assert registry.for_schema_version(1) == [DemoAdapter]
    assert registry.for_schema_version(2) == []


# ------------------------------------------------------------------ auth helpers


def test_parse_auth_schemes() -> None:
    assert parse_auth_schemes('Basic realm="Cam"') == [AuthScheme.BASIC]
    assert parse_auth_schemes('Digest realm="Login", nonce="abc", qop="auth", Basic realm="Cam"') == [
        AuthScheme.DIGEST,
        AuthScheme.BASIC,
    ]
    assert parse_auth_schemes("") == []


def test_preferred_auth_scheme_prefers_digest() -> None:
    assert preferred_auth_scheme('Basic realm="Cam"') is AuthScheme.BASIC
    assert preferred_auth_scheme('Digest realm="Login", nonce="n", Basic') is AuthScheme.DIGEST
    assert preferred_auth_scheme("") is AuthScheme.NONE


def test_describe_auth_challenge_has_no_secrets() -> None:
    summary = describe_auth_challenge('Digest realm="Login to IPC", nonce="deadbeef"')
    assert summary["schemes"] == ["digest"]
    assert summary["realm"] == "Login to IPC"
    assert "deadbeef" not in str(summary)


# ------------------------------------------------------------------ result / credentials


def test_credentials_require_a_username_and_redact() -> None:
    creds = AdapterCredentials("admin", "secret")
    assert creds.redacted() == "admin:***"
    with pytest.raises(ValueError):
        AdapterCredentials("", "secret")


def test_redact_mapping_masks_secret_keys() -> None:
    redacted = redact_mapping({"Password": "hunter2", "Port": 80, "apiKey": "abc"})
    assert redacted == {"Password": "***", "Port": "80", "apiKey": "***"}


def test_adapter_result_observations_serialize() -> None:
    result = AdapterResult(protocol_id="demo_vendor", host="10.0.0.1", port=80)
    observation = result.observe(
        "Demo observation",
        severity="low",
        confidence="confirmed",
        evidence="proof",
        tags=["demo"],
        extra={"k": "v"},
        matched_at="http://10.0.0.1:80/x",
    )
    assert isinstance(observation, AdapterObservation)
    data = result.to_dict()
    assert data["observations"][0]["title"] == "Demo observation"
    assert data["observations"][0]["extra"] == {"k": "v"}


def test_http_response_helpers() -> None:
    response = AdapterHttpResponse(
        status_code=401, headers={"WWW-Authenticate": 'Basic realm="Cam"'}, body=""
    )
    assert response.ok is False
    assert response.www_authenticate == 'Basic realm="Cam"'
    assert response.header("missing") == ""


def test_target_base_url() -> None:
    assert AdapterTarget("10.0.0.1", 80, "http").base_url == "http://10.0.0.1:80"
    assert AdapterTarget("10.0.0.1", 34567, "tcp").base_url == "tcp://10.0.0.1:34567"


# ------------------------------------------------------------------ shipped adapters


def test_shipped_vendor_adapters_satisfy_the_contract() -> None:
    from kamkatz.recon.adapters.dahua import DahuaAdapter
    from kamkatz.recon.adapters.hikvision_isapi import HikvisionISAPIAdapter
    from kamkatz.recon.adapters.xiongmai_dvrip import XiongmaiDVRIPAdapter

    registry = AdapterRegistry()
    for adapter in (HikvisionISAPIAdapter, DahuaAdapter, XiongmaiDVRIPAdapter):
        registry.register(adapter)
        contract = adapter.contract()
        assert contract["intrusive_enabled"] is False
        assert contract["safe_by_default"] is True
        assert set(contract["safe_read_only_operations"]).isdisjoint(contract["intrusive_operations"])
        assert contract["fixtures"], f"{adapter.protocol_id} must name its fixtures"
    assert registry.protocol_ids() == [
        "hikvision_isapi",
        "dahua_http_api",
        "xiongmai_dvrip",
    ]
