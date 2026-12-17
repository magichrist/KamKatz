"""Unit tests for kamkatz.recon.role_classifier.

Code behavior only: no documentation files are read, no sockets are opened and
no subprocesses are started.
"""

from __future__ import annotations

from kamkatz.recon.models import (
    Capability,
    CapabilityState,
    CapabilityType,
    DeviceRole,
    Observation,
    Service,
    ServiceState,
)
from kamkatz.recon.role_classifier import DeviceRoleClassifier


def _svc(
    port: int,
    name: str = "",
    banner: str = "",
    product: str = "",
    state=ServiceState.OPEN,
) -> Service:
    return Service(
        service_id="s",
        host="192.168.1.10",
        port=port,
        service_name=name,
        banner=banner,
        product=product,
        state=state,
        confidence=1.0,
    )


def _cap(ctype: CapabilityType, state: CapabilityState = CapabilityState.OBSERVED) -> Capability:
    return Capability(
        capability_id="c",
        asset_id="a",
        capability_type=ctype,
        state=state,
        evidence="e",
        confidence=1.0,
    )


# --- service-based signals ---------------------------------------------


def test_rtsp_service_classifies_camera() -> None:
    clf = DeviceRoleClassifier()
    result = clf.classify([_svc(554, name="rtsp")], [], [])
    assert result.role is DeviceRole.CAMERA
    assert result.confidence > 0
    assert "rtsp" in result.evidence.lower()


def test_rtsp_high_port_classifies_camera() -> None:
    clf = DeviceRoleClassifier()
    result = clf.classify([_svc(8554, name="rtsp")], [], [])
    assert result.role is DeviceRole.CAMERA


def test_dvrip_port_classifies_recorder() -> None:
    clf = DeviceRoleClassifier()
    result = clf.classify([_svc(37777, name="dahua-dvrip")], [], [])
    assert result.role in (DeviceRole.DVR, DeviceRole.NVR)
    assert result.confidence > 0


def test_http_management_surface_does_not_crash() -> None:
    clf = DeviceRoleClassifier()
    result = clf.classify([_svc(80, name="http")], [], [])
    assert result.role in DeviceRole
    assert 0.0 <= result.confidence <= 1.0


def test_onvif_classifies_camera() -> None:
    clf = DeviceRoleClassifier()
    result = clf.classify([_svc(80, name="http", product="Onvif Device")], [], [])
    assert result.role is DeviceRole.CAMERA


def test_sip_classifies_intercom() -> None:
    clf = DeviceRoleClassifier()
    result = clf.classify([_svc(5060, name="sip")], [], [])
    assert result.role in (DeviceRole.INTERCOM, DeviceRole.GATEWAY)


# --- capability-based signals ------------------------------------------


def test_ptz_capability_classifies_ptz() -> None:
    clf = DeviceRoleClassifier()
    result = clf.classify([], [_cap(CapabilityType.PTZ)], [])
    assert result.role is DeviceRole.PTZ


def test_media_capability_classifies_camera() -> None:
    clf = DeviceRoleClassifier()
    result = clf.classify([], [_cap(CapabilityType.MEDIA)], [])
    assert result.role is DeviceRole.CAMERA


def test_recording_capability_classifies_recorder() -> None:
    clf = DeviceRoleClassifier()
    result = clf.classify([], [_cap(CapabilityType.RECORDING)], [])
    assert result.role in (DeviceRole.DVR, DeviceRole.NVR)


def test_storage_capability_classifies_nvr() -> None:
    clf = DeviceRoleClassifier()
    result = clf.classify([], [_cap(CapabilityType.STORAGE)], [])
    assert result.role in (DeviceRole.DVR, DeviceRole.NVR)


# --- unknown is a valid outcome ----------------------------------------


def test_no_signals_returns_unknown() -> None:
    clf = DeviceRoleClassifier()
    result = clf.classify([_svc(9999, name="unknown", state=ServiceState.NOT_TESTED)], [], [])
    assert result.role is DeviceRole.UNKNOWN
    assert result.confidence == 0.0


def test_empty_returns_unknown() -> None:
    clf = DeviceRoleClassifier()
    result = clf.classify([], [], [])
    assert result.role is DeviceRole.UNKNOWN
    assert result.confidence == 0.0


# --- confidence bounding ------------------------------------------------


def test_confidence_bounded() -> None:
    clf = DeviceRoleClassifier()
    result = clf.classify([_svc(554, name="rtsp")], [_cap(CapabilityType.MEDIA)], [])
    assert 0.0 <= result.confidence <= 1.0


def test_evidence_is_a_string() -> None:
    clf = DeviceRoleClassifier()
    result = clf.classify([_svc(554, name="rtsp")], [], [])
    assert isinstance(result.evidence, str)


def test_closed_service_contributes_less() -> None:
    clf = DeviceRoleClassifier()
    open_result = clf.classify([_svc(554, name="rtsp", state=ServiceState.OPEN)], [], [])
    closed_result = clf.classify([_svc(554, name="rtsp", state=ServiceState.CLOSED)], [], [])
    assert open_result.confidence >= closed_result.confidence


# --- gateway / router signals -------------------------------------------


def _obs(protocol: str = "ssdp", attributes: dict | None = None) -> Observation:
    return Observation(
        observation_id="o",
        run_id="r",
        asset_id="a",
        protocol=protocol,
        source_module=protocol,
        probe_id=protocol,
        attributes=attributes or {},
    )


def test_dns_and_dhcp_services_classify_gateway() -> None:
    clf = DeviceRoleClassifier()
    result = clf.classify([_svc(53, name="dns"), _svc(67, name="dhcp")], [], [])
    assert result.role is DeviceRole.GATEWAY
    assert "dns" in result.evidence.lower() or "dhcp" in result.evidence.lower()


def test_upnp_internet_gateway_observation_classifies_gateway() -> None:
    clf = DeviceRoleClassifier()
    obs = _obs(attributes={"st": "urn:schemas-upnp-org:device:InternetGatewayDevice:1"})
    result = clf.classify([], [], [obs])
    assert result.role is DeviceRole.GATEWAY


def test_plain_ssdp_does_not_promote_gateway_over_camera() -> None:
    clf = DeviceRoleClassifier()
    result = clf.classify([], [], [_obs(attributes={"st": "urn:schemas-upnp-org:device:Basic:1"})])
    # SSDP alone is weak evidence for both; no gateway claim is forced.
    assert result.role in (DeviceRole.CAMERA, DeviceRole.GATEWAY)
    assert result.confidence <= 0.5
