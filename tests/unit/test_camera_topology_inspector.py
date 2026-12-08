"""Code-only tests for read-only recorder inspection and gated state changes."""

from __future__ import annotations

import pytest

from kamkatz.app.audit import AuditLog
from kamkatz.camera.topology.errors import (
    PolicyRequiredError,
    ReadOnlyViolationError,
    ScopeDeniedError,
    UnsupportedProductError,
)
from kamkatz.camera.topology.inspector import RecorderInspector
from kamkatz.camera.topology.inventory import (
    AuthPosture,
    Channel,
    ExposedService,
    ExternalDestination,
    ManagementEndpoint,
    ProductInfo,
    StorageConfig,
    TlsPosture,
    UpdateLifecycle,
)
from kamkatz.camera.topology.products import ProductKind, ProductProfile, ProductProfileRegistry
from kamkatz.camera.topology.provider import StaticRecorderProvider, build_static_provider
from kamkatz.scope.models import ActionClass, Approval, Scope
from kamkatz.scope.policy import ScopePolicy

HOST = "192.0.2.10"


def _registry(product: str = "Test VMS", version: str = "1.2.3") -> ProductProfileRegistry:
    return ProductProfileRegistry(
        [
            ProductProfile(
                product_id="test-vms",
                vendor="Test",
                product=product,
                version=version,
                kind=ProductKind.VMS,
                validated=True,
                validation_record="tests/unit/test_camera_topology_inspector.py",
            )
        ]
    )


def _scope(
    *,
    action_classes: frozenset[ActionClass] = frozenset(
        {ActionClass.READ_ONLY_NETWORK, ActionClass.STATE_CHANGING}
    ),
    approvals: tuple[Approval, ...] = (Approval(approver="tester"),),
) -> Scope:
    return Scope(
        schema_version=1,
        scope_id="scope-1",
        operator="tester",
        engagement="unit-test",
        authorized=(HOST,),
        exclusions=(),
        allowed_interfaces=("test0",),
        discovery_methods=("manual",),
        allowed_action_classes=action_classes,
        allowed_ports=frozenset({443}),
        allowed_protocols=frozenset({"https"}),
        credentials=(),
        external_services=(),
        time_window=None,
        max_hosts=10,
        max_requests=100,
        rate_limit=10.0,
        concurrency=1,
        max_response_bytes=1024,
        max_duration_seconds=60.0,
        approvals=approvals,
    )


def _provider(
    *,
    writable: bool = True,
    product: str = "Test VMS",
    version: str = "1.2.3",
    handler=None,
) -> StaticRecorderProvider:
    return build_static_provider(
        asset_id="vms-1",
        host=HOST,
        product=ProductInfo(
            vendor="Test",
            product=product,
            version=version,
            firmware_version="fw-9",
            evidence="about page",
        ),
        endpoints=[
            ManagementEndpoint(
                scheme="https",
                host=HOST,
                port=443,
                path="/login",
                service="https",
                tls=True,
                auth_required=True,
                evidence="HTTP 401 login challenge",
            )
        ],
        services=[
            ExposedService(
                port=443,
                protocol="tcp",
                service="https",
                product=product,
                version=version,
                evidence="TLS banner",
            )
        ],
        channels=[
            Channel(
                index=1,
                channel_id="ch-1",
                name="Front door",
                camera_asset_id="cam-1",
                mapping_confidence=0.8,
                mapping_evidence="RTSP source matched camera profile",
            ),
            Channel(index=2, channel_id="ch-2", name="Unused"),
        ],
        storage=StorageConfig(
            total_gb=4000,
            used_gb=1200,
            retention_days=30,
            recording_mode="continuous",
            disks=2,
            raid_level="RAID1",
            health="ok",
            evidence="storage page",
        ),
        auth=AuthPosture(
            auth_required=True,
            methods=("digest",),
            mfa=False,
            lockout=True,
            anonymous_access=False,
            evidence="401 challenge",
        ),
        tls=TlsPosture(
            enabled=True,
            min_version="TLSv1.2",
            certificate_subject="CN=recorder",
            certificate_issuer="CN=internal-ca",
            verified=False,
            evidence="handshake",
        ),
        update=UpdateLifecycle(
            current_version=version,
            update_channel="stable",
            auto_update=False,
            supported=True,
            evidence="about page",
        ),
        destinations=[
            ExternalDestination("update.vendor.example", 443, "https", "vendor update", True),
            ExternalDestination("update.vendor.example", 443, "https", "duplicate entry", True),
            ExternalDestination("203.0.113.9", 8000, "tcp", "unknown upload", False),
        ],
        writable=writable,
        state_change_handler=handler,
    )


# ------------------------------------------------------------------ reads


def test_management_endpoint_never_exposes_userinfo_or_query_tokens() -> None:
    endpoint = ManagementEndpoint(
        scheme="https", host=HOST, port=443, path="/login?token=super-secret"
    )
    assert endpoint.redacted_url == f"https://{HOST}:443/login"
    assert "super-secret" not in endpoint.redacted_url
    with pytest.raises(ValueError, match="userinfo"):
        ManagementEndpoint(scheme="https", host="user:pass@192.0.2.10", port=443)


def test_inspection_returns_versions_endpoints_and_config() -> None:
    inventory = RecorderInspector(_provider(), registry=_registry()).inspect()

    assert inventory.read_only is True
    assert inventory.product_profile.version == "1.2.3"
    assert inventory.management_endpoints[0].port == 443
    assert inventory.management_endpoints[0].redacted_url == f"https://{HOST}:443/login"
    assert inventory.exposed_services[0].version == "1.2.3"
    assert inventory.channels[0].camera_asset_id == "cam-1"
    assert inventory.channels[0].mapping_confidence == pytest.approx(0.8)
    assert inventory.channels[1].camera_asset_id is None
    assert inventory.storage is not None and inventory.storage.retention_days == 30
    assert inventory.auth_posture.methods == ("digest",)
    assert inventory.tls_posture.min_version == "TLSv1.2"
    assert inventory.update_lifecycle.current_version == "1.2.3"
    assert [d.destination for d in inventory.unexpected_destinations()] == ["203.0.113.9"]
    assert inventory.duplicate_destinations() == ("update.vendor.example:443",)
    assert inventory.channel_camera_map() == {1: "cam-1", 2: None}


def test_read_only_inspection_does_not_mutate() -> None:
    handler_calls: list[tuple[str, object]] = []
    provider = _provider(handler=lambda action, value: handler_calls.append((action, value)))
    RecorderInspector(provider, registry=_registry()).inspect()
    assert provider.state_changes == []
    assert handler_calls == []


def test_inspection_of_unvalidated_product_is_refused() -> None:
    provider = _provider()
    with pytest.raises(UnsupportedProductError, match="no versioned test profile"):
        RecorderInspector(provider, registry=ProductProfileRegistry()).inspect()


def test_inspection_honors_read_only_scope_policy() -> None:
    allowed = ScopePolicy(
        _scope(action_classes=frozenset({ActionClass.READ_ONLY_NETWORK}))
    )
    inventory = RecorderInspector(
        _provider(), registry=_registry(), policy=allowed
    ).inspect()
    assert inventory.asset_id == "vms-1"


def test_inspection_is_denied_when_scope_lacks_read_only_class() -> None:
    denied = ScopePolicy(_scope(action_classes=frozenset({ActionClass.STATE_CHANGING})))
    with pytest.raises(ScopeDeniedError, match="scope denied"):
        RecorderInspector(_provider(), registry=_registry(), policy=denied).inspect()


# ------------------------------------------------------------ state changes


def test_state_change_without_policy_is_refused() -> None:
    provider = _provider()
    inspector = RecorderInspector(provider, registry=_registry())
    with pytest.raises(PolicyRequiredError, match="scope policy"):
        inspector.apply_state_change("set_recording", "on", confirm=True)
    assert provider.state_changes == []


def test_state_change_without_approval_is_refused() -> None:
    provider = _provider()
    policy = ScopePolicy(_scope(approvals=()))
    inspector = RecorderInspector(provider, registry=_registry(), policy=policy)
    with pytest.raises(ScopeDeniedError, match="explicit approval"):
        inspector.apply_state_change("set_recording", "on", confirm=True)
    assert provider.state_changes == []


def test_state_change_without_confirmation_is_refused() -> None:
    provider = _provider()
    policy = ScopePolicy(_scope())
    inspector = RecorderInspector(provider, registry=_registry(), policy=policy)
    with pytest.raises(ScopeDeniedError, match="confirmation"):
        inspector.apply_state_change("set_recording", "on", confirm=False)
    assert provider.state_changes == []


def test_approved_and_confirmed_state_change_is_applied() -> None:
    provider = _provider(handler=lambda action, value: "on")
    policy = ScopePolicy(_scope())
    inspector = RecorderInspector(provider, registry=_registry(), policy=policy)
    result = inspector.apply_state_change("set_recording", "on", confirm=True)
    assert result.applied
    assert result.readback == "on"
    assert provider.state_changes == [("set_recording", "on")]


def test_read_only_provider_refuses_approved_state_change() -> None:
    provider = _provider(writable=False)
    policy = ScopePolicy(_scope())
    inspector = RecorderInspector(provider, registry=_registry(), policy=policy)
    with pytest.raises(ReadOnlyViolationError):
        inspector.apply_state_change("set_recording", "on", confirm=True)
    assert provider.state_changes == []


def test_state_change_on_unvalidated_product_is_refused_before_policy() -> None:
    provider = _provider()
    policy = ScopePolicy(_scope())
    inspector = RecorderInspector(provider, registry=ProductProfileRegistry(), policy=policy)
    with pytest.raises(UnsupportedProductError):
        inspector.apply_state_change("set_recording", "on", confirm=True)
    assert provider.state_changes == []


def test_audit_records_read_and_gated_write() -> None:
    audit = AuditLog()
    provider = _provider(handler=lambda action, value: "on")
    inspector = RecorderInspector(
        provider, registry=_registry(), policy=ScopePolicy(_scope()), audit=audit
    )
    inspector.inspect()
    inspector.apply_state_change("set_recording", "on", confirm=True)
    assert [event.decision for event in audit.events] == ["allow", "allow"]
    assert audit.events[-1].metadata["action"] == "set_recording"
