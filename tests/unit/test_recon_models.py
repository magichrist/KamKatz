"""Unit tests for kamkatz.recon.models.

Code behavior only: no documentation files are read, no sockets are opened and
no subprocesses are started.
"""

from __future__ import annotations

from datetime import datetime

import pytest

from kamkatz.recon import models


def test_asset_defaults() -> None:
    asset = models.Asset(asset_id="cam-1", host="192.168.1.10")
    assert asset.asset_id == "cam-1"
    assert asset.host == "192.168.1.10"
    assert asset.mac == ""
    assert asset.ip == ""
    assert asset.interfaces == []
    assert asset.role is models.DeviceRole.UNKNOWN
    assert asset.confidence == 0.0
    assert asset.status is models.AssetStatus.NEW
    assert asset.vendor_hypotheses == []
    assert asset.oem_hypotheses == []
    assert asset.model == ""
    assert asset.firmware == ""
    assert asset.soc_family == ""
    assert asset.embedded_stack == ""
    assert asset.services == []
    assert asset.capabilities == []
    assert asset.relationships == []
    assert asset.evidence_refs == []
    assert asset.scope_id == ""
    assert isinstance(asset.first_seen, datetime)
    assert isinstance(asset.last_seen, datetime)


def test_asset_custom_values() -> None:
    asset = models.Asset(
        asset_id="cam-1",
        host="192.168.1.10",
        mac="aa:bb:cc:dd:ee:ff",
        ip="192.168.1.10",
        interfaces=["eth0"],
        role=models.DeviceRole.CAMERA,
        confidence=0.9,
        status=models.AssetStatus.KNOWN,
        vendor_hypotheses=["Hikvision"],
        oem_hypotheses=["Hikvision"],
        model="DS-2CD2042WD-I",
        firmware="V5.4.0",
        soc_family="Hi3516",
        embedded_stack="Linux",
        scope_id="lab-01",
    )
    assert asset.role is models.DeviceRole.CAMERA
    assert asset.confidence == 0.9
    assert asset.status is models.AssetStatus.KNOWN
    assert asset.vendor_hypotheses == ["Hikvision"]
    assert asset.oem_hypotheses == ["Hikvision"]
    assert asset.model == "DS-2CD2042WD-I"
    assert asset.firmware == "V5.4.0"
    assert asset.soc_family == "Hi3516"
    assert asset.embedded_stack == "Linux"
    assert asset.scope_id == "lab-01"


def test_asset_to_dict_serializes_enums_and_datetimes() -> None:
    asset = models.Asset(asset_id="cam-1", host="192.168.1.10", role=models.DeviceRole.NVR)
    data = asset.to_dict()
    assert data["asset_id"] == "cam-1"
    assert data["host"] == "192.168.1.10"
    assert data["role"] == "nvr"
    assert data["status"] == "new"
    assert isinstance(data["first_seen"], str)
    assert isinstance(data["last_seen"], str)


def test_service_defaults_and_state_enum() -> None:
    svc = models.Service(service_id="s-1", host="192.168.1.10", port=554)
    assert svc.service_id == "s-1"
    assert svc.host == "192.168.1.10"
    assert svc.port == 554
    assert svc.protocol == "tcp"
    assert svc.transport == "tcp"
    assert svc.state is models.ServiceState.NOT_TESTED
    assert svc.banner == ""
    assert svc.service_name == ""
    assert svc.version == ""
    assert svc.product == ""
    assert svc.confidence == 0.0
    assert svc.evidence_refs == []


def test_service_to_dict() -> None:
    svc = models.Service(
        service_id="s-1",
        host="192.168.1.10",
        port=554,
        state=models.ServiceState.OPEN,
        service_name="rtsp",
        confidence=1.0,
        evidence_refs=["obs-1"],
    )
    data = svc.to_dict()
    assert data["state"] == "open"
    assert data["service_name"] == "rtsp"
    assert data["port"] == 554
    assert data["evidence_refs"] == ["obs-1"]


def test_observation_fields() -> None:
    obs = models.Observation(
        observation_id="obs-1",
        run_id="run-1",
        asset_id="cam-1",
        protocol="rtsp",
        source_module="recon.stage6",
        probe_id="rtsp-describe",
        source="192.168.1.10:554",
        destination="192.168.1.10:554",
        transport="tcp",
        request_metadata={},
        response_status=200,
        response_fault=None,
        attributes={"stream": "main"},
        scope_decision_ref=None,
        confidence=0.8,
        evidence_quality="confirmed",
        data_set_version="v1",
    )
    assert obs.timestamp is not None
    assert obs.scope_decision_ref is None
    data = obs.to_dict()
    assert data["response_status"] == 200
    assert data["scope_decision_ref"] is None
    assert data["evidence_quality"] == "confirmed"


def test_observation_defaults() -> None:
    obs = models.Observation(
        observation_id="obs-1",
        run_id="run-1",
        asset_id="cam-1",
        protocol="tcp",
        source_module="recon.stage1",
        probe_id="passive-discovery",
    )
    assert obs.source == ""
    assert obs.destination == ""
    assert obs.duration == 0.0
    assert obs.confidence == 0.0
    assert obs.evidence_quality == ""


def test_capability_states_and_types() -> None:
    cap = models.Capability(
        capability_id="cap-1",
        asset_id="cam-1",
        capability_type=models.CapabilityType.PTZ,
        state=models.CapabilityState.OBSERVED,
        evidence="PTZ command accepted",
        confidence=0.9,
        evidence_refs=["obs-2"],
    )
    assert cap.capability_type is models.CapabilityType.PTZ
    assert cap.state is models.CapabilityState.OBSERVED
    data = cap.to_dict()
    assert data["capability_type"] == "ptz"
    assert data["state"] == "observed"
    assert data["evidence_refs"] == ["obs-2"]


def test_relationship() -> None:
    rel = models.Relationship(
        relationship_id="rel-1",
        source_asset_id="cam-1",
        target_asset_id="nvr-1",
        relationship_type=models.RelationshipType.CAMERA_TO_NVR,
        evidence="ONVIF media link",
        confidence=0.7,
    )
    assert rel.to_dict()["relationship_type"] == "camera-to-nvr"
    assert rel.confidence == 0.7


def test_evidence_redaction_state() -> None:
    ev = models.Evidence(
        evidence_id="ev-1",
        run_id="run-1",
        asset_id="cam-1",
        check_id="onvif-anonymous",
        source_module="recon.stage5",
        target_id="192.168.1.10:80",
        sha256="abc123",
        redaction_state="redacted",
        retention_metadata={"ttl_days": 90},
        secret_reference="env:cam-cred",
    )
    assert ev.redaction_state == "redacted"
    assert ev.secret_reference == "env:cam-cred"
    assert ev.to_dict()["sha256"] == "abc123"


def test_evidence_defaults() -> None:
    ev = models.Evidence(evidence_id="ev-1", run_id="run-1", asset_id="cam-1")
    assert ev.check_id == ""
    assert ev.source_module == ""
    assert ev.target_id == ""
    assert ev.sha256 == ""
    assert ev.redaction_state == "redacted"
    assert ev.secret_reference is None
    assert isinstance(ev.timestamp, datetime)


def test_scope_decision() -> None:
    dec = models.ScopeDecision(
        decision_id="dec-1",
        scope_id="lab-01",
        target="192.168.1.10",
        action_class="safe-read-only",
        allowed=True,
        reason="allowed",
        port=554,
        protocol="rtsp",
    )
    assert dec.allowed is True
    assert dec.port == 554
    assert dec.protocol == "rtsp"
    data = dec.to_dict()
    assert data["action_class"] == "safe-read-only"
    assert data["allowed"] is True


def test_device_role_unknown_is_valid() -> None:
    assert models.DeviceRole.UNKNOWN.value == "unknown"
    assert models.DeviceRole.UNKNOWN is not models.DeviceRole.CAMERA


def test_slots_reject_unknown_attribute() -> None:
    asset = models.Asset(asset_id="a", host="h")
    with pytest.raises(AttributeError):
        asset.whatever = 1  # type: ignore[attr-defined]


def test_all_status_values() -> None:
    assert {s.value for s in models.AssetStatus} == {
        "new",
        "known",
        "changed",
        "moved",
        "retired",
        "unknown",
    }


def test_all_service_states() -> None:
    assert {s.value for s in models.ServiceState} == {
        "open",
        "closed",
        "filtered",
        "unknown-protocol",
        "timeout",
        "unreachable",
        "not-tested",
    }


def test_all_capability_types() -> None:
    assert {c.value for c in models.CapabilityType} == {
        "media",
        "ptz",
        "audio",
        "events",
        "analytics",
        "recording",
        "storage",
        "io",
        "update",
        "cloud",
        "management",
    }


def test_all_capability_states() -> None:
    assert {s.value for s in models.CapabilityState} == {
        "observed",
        "not-observed",
        "unsupported",
        "unknown",
        "not-tested",
    }


def test_all_relationship_types() -> None:
    assert {r.value for r in models.RelationshipType} == {
        "camera-to-nvr",
        "encoder-to-camera",
        "vms-to-recorder",
        "nvr-to-camera",
        "peer",
        "unknown",
    }


def test_all_roles() -> None:
    assert {r.value for r in models.DeviceRole} == {
        "camera",
        "ptz",
        "encoder",
        "dvr",
        "nvr",
        "vms",
        "intercom",
        "gateway",
        "unknown",
    }
