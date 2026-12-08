"""Code-only tests for the CCTV topology graph and relationship invariants."""

from __future__ import annotations

import pytest

from kamkatz.camera.topology.graph import TopologyGraph
from kamkatz.camera.topology.inventory import (
    Channel,
    ManagementEndpoint,
    ProductInfo,
    RecorderInventory,
    TlsPosture,
)
from kamkatz.camera.topology.products import ProductKind, ProductProfile
from kamkatz.camera.topology.roles import AssetRole
from kamkatz.recon.service_graph import RelationshipType


def _profile() -> ProductProfile:
    return ProductProfile(
        product_id="nvr-test",
        vendor="Test",
        product="Test NVR",
        version="2.0.0",
        kind=ProductKind.NVR,
        validated=True,
        validation_record="tests/unit/test_camera_topology_graph.py",
    )


def test_plan_relationship_vocabulary_is_present() -> None:
    expected = {
        "streams-to",
        "managed-by",
        "records-to",
        "connected-via",
        "same-firmware-family",
        "same-oem-platform",
        "member-of-site",
        "channel-of",
        "depends-on",
    }
    assert expected <= {relationship.value for relationship in RelationshipType}


def test_every_relationship_type_carries_evidence_confidence_and_time() -> None:
    graph = TopologyGraph()
    graph.add_asset("cam-1", AssetRole.IP_CAMERA, host="192.0.2.10")
    graph.add_asset("nvr-1", AssetRole.NVR, host="192.0.2.20")
    for index, rel in enumerate(RelationshipType):
        edge = graph.add_relationship(
            "cam-1",
            "nvr-1",
            rel,
            evidence=f"observed {rel.value}",
            confidence=0.5 + (index % 5) / 10,
            observed_at="2026-12-08T10:00:00Z",
        )
        assert edge.evidence
        assert 0.0 < edge.confidence <= 1.0
        assert edge.observed_at == "2026-12-08T10:00:00Z"

    for edge in graph.edges():
        assert edge.evidence.strip()
        assert edge.confidence > 0.0
        assert edge.observed_at.strip()


def test_missing_evidence_is_rejected() -> None:
    graph = TopologyGraph()
    with pytest.raises(ValueError, match="evidence"):
        graph.add_relationship("a", "b", RelationshipType.STREAMS_TO, evidence=" ", confidence=0.5)


@pytest.mark.parametrize("confidence", [0.0, -0.1, 1.1])
def test_confidence_must_be_in_range(confidence: float) -> None:
    graph = TopologyGraph()
    with pytest.raises(ValueError, match="confidence"):
        graph.add_relationship(
            "a", "b", RelationshipType.STREAMS_TO, evidence="e", confidence=confidence
        )


def test_invalid_observation_time_is_rejected() -> None:
    graph = TopologyGraph()
    with pytest.raises(ValueError, match="ISO-8601"):
        graph.add_relationship(
            "a",
            "b",
            RelationshipType.STREAMS_TO,
            evidence="e",
            confidence=0.5,
            observed_at="not-a-time",
        )


def test_omitted_observation_time_is_stamped() -> None:
    graph = TopologyGraph()
    edge = graph.add_relationship("a", "b", RelationshipType.DEPENDS_ON, evidence="e", confidence=0.4)
    assert edge.observed_at


def test_channel_to_camera_mapping_preserves_confidence() -> None:
    graph = TopologyGraph()
    graph.add_asset("nvr-1", AssetRole.NVR)
    channel = Channel(
        index=3,
        channel_id="ch-3",
        camera_asset_id="cam-1",
        mapping_confidence=0.82,
        mapping_evidence="RTSP source matched camera profile",
        observed_at="2026-12-08T11:00:00Z",
    )
    edges = graph.add_channel_mapping("nvr-1", channel)
    channel_edges = [e for e in edges if e.relationship is RelationshipType.CHANNEL_OF]
    stream_edges = [e for e in edges if e.relationship is RelationshipType.STREAMS_TO]
    assert channel_edges[0].confidence == pytest.approx(0.82)
    assert stream_edges[0].confidence == pytest.approx(0.82 * 0.9)
    assert all(e.observed_at == "2026-12-08T11:00:00Z" for e in edges)
    assert graph.related("cam-1", RelationshipType.CHANNEL_OF)[0].id == "nvr-1"


def test_unmapped_channel_produces_no_relationship() -> None:
    graph = TopologyGraph()
    graph.add_asset("nvr-1", AssetRole.NVR)
    assert graph.add_channel_mapping("nvr-1", Channel(index=1, channel_id="ch-1")) == []


def test_recorder_inventory_adds_management_endpoint_and_channels() -> None:
    graph = TopologyGraph()
    inventory = RecorderInventory(
        asset_id="nvr-1",
        host="192.0.2.20",
        role=AssetRole.NVR,
        product_profile=_profile(),
        management_endpoints=(
            ManagementEndpoint(
                scheme="https",
                host="192.0.2.20",
                port=443,
                service="https",
                tls=True,
                evidence="login page",
            ),
        ),
        channels=(
            Channel(
                index=1,
                channel_id="ch-1",
                camera_asset_id="cam-1",
                mapping_confidence=0.7,
                mapping_evidence="channel source URL",
            ),
        ),
        tls_posture=TlsPosture(enabled=True, min_version="TLSv1.2"),
    )
    graph.add_recorder_inventory(inventory)
    assert graph.service_graph.get_node("nvr-1") is not None
    assert graph.service_graph.get_node("nvr-1:443/https") is not None
    assert graph.edges_of_type(RelationshipType.CHANNEL_OF)
    assert graph.edges_of_type(RelationshipType.HOSTS_SERVICE)


def test_serialization_keeps_relationship_provenance() -> None:
    graph = TopologyGraph()
    graph.add_relationship(
        "a",
        "b",
        RelationshipType.MANAGED_BY,
        evidence="VMS management API",
        confidence=0.9,
        observed_at="2026-12-08T12:00:00Z",
    )
    edge = graph.to_dict()["edges"][0]
    assert edge["confidence"] == pytest.approx(0.9)
    assert edge["observed_at"] == "2026-12-08T12:00:00Z"
    assert edge["evidence"] == "VMS management API"
