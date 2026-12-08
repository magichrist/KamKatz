"""Code-only tests for CCTV asset-role classification.

No sockets and no documentation files are touched.
"""

from __future__ import annotations

import pytest

from kamkatz.camera.topology.roles import AssetRole, AssetRoleClassifier
from kamkatz.recon.models import (
    Capability,
    CapabilityState,
    CapabilityType,
    Service,
    ServiceState,
)


def _svc(port: int, name: str = "", product: str = "") -> Service:
    return Service(
        service_id="s",
        host="192.0.2.10",
        port=port,
        service_name=name,
        product=product,
        state=ServiceState.OPEN,
    )


def _cap(ctype: CapabilityType) -> Capability:
    return Capability(
        capability_id="c",
        asset_id="a",
        capability_type=ctype,
        state=CapabilityState.OBSERVED,
        evidence="observed",
        confidence=1.0,
    )


@pytest.mark.parametrize(
    ("services", "capabilities", "hints", "expected"),
    [
        ([_svc(554, "rtsp")], [], ["camera"], AssetRole.IP_CAMERA),
        ([], [_cap(CapabilityType.PTZ)], ["ptz"], AssetRole.PTZ_CAMERA),
        ([_svc(554, "rtsp")], [], ["thermal camera"], AssetRole.THERMAL_CAMERA),
        ([], [], ["video encoder"], AssetRole.ENCODER),
        ([], [], ["video decoder"], AssetRole.DECODER),
        ([_svc(37777, "dahua-dvrip")], [], ["dvr"], AssetRole.DVR_XVR),
        ([_svc(34567, "nvr")], [], ["nvr"], AssetRole.NVR),
        ([_svc(443, "https")], [], ["Milestone XProtect"], AssetRole.VMS_SERVER),
        ([], [], ["storage appliance"], AssetRole.STORAGE_APPLIANCE),
        ([], [], ["video gateway"], AssetRole.VIDEO_GATEWAY),
        ([_svc(5060, "sip")], [], ["intercom door station"], AssetRole.INTERCOM_ACCESS_CONTROL),
        ([_svc(9999, "unknown")], [], [], AssetRole.UNKNOWN_CAMERA_CLASS),
    ],
)
def test_each_asset_role_is_classified(services, capabilities, hints, expected) -> None:
    result = AssetRoleClassifier().classify(services, capabilities, [], text_hints=hints)
    assert result.role is expected
    assert 0.0 <= result.confidence <= 1.0
    assert result.evidence


def test_unknown_is_a_valid_zero_confidence_outcome() -> None:
    result = AssetRoleClassifier().classify([], [], [])
    assert result.role is AssetRole.UNKNOWN_CAMERA_CLASS
    assert result.confidence == 0.0
    assert result.is_unknown


def test_thermal_beats_generic_camera_hint() -> None:
    result = AssetRoleClassifier().classify(
        [_svc(554, "rtsp")], [], [], text_hints=["thermal camera"]
    )
    assert result.role is AssetRole.THERMAL_CAMERA
    assert AssetRole.IP_CAMERA in result.competing


def test_role_helpers() -> None:
    assert AssetRole.NVR.is_recorder
    assert AssetRole.THERMAL_CAMERA.is_camera
    assert not AssetRole.UNKNOWN_CAMERA_CLASS.is_known


def test_classification_serializes() -> None:
    result = AssetRoleClassifier().classify([_svc(554, "rtsp")], [], [])
    data = result.to_dict()
    assert data["role"] == AssetRole.IP_CAMERA.value
    assert isinstance(data["competing"], list)
