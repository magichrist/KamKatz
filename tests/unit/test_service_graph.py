"""Unit tests for the service graph and asset relationship model.

No sockets are opened.
"""

from __future__ import annotations

from kamkatz.recon.service_graph import (
    Asset,
    Edge,
    Node,
    NodeKind,
    Relationship,
    RelationshipType,
    Service,
    ServiceGraph,
)


def _graph() -> ServiceGraph:
    return ServiceGraph()


def test_add_asset_and_node_lookup() -> None:
    g = _graph()
    cam = Asset(id="cam-1", type="camera", host="10.0.0.1")
    node = g.add_asset(cam)
    assert node.kind is NodeKind.ASSET
    assert g.get_node("cam-1") is node
    assert g.get_node("nope") is None


def test_add_service_linked_to_asset() -> None:
    g = _graph()
    g.add_asset(Asset(id="cam-1", type="camera", host="10.0.0.1"))
    svc = Service(id="cam-1:80", asset_id="cam-1", port=80, protocol="tcp", name="http")
    g.add_service(svc)
    services = g.get_services_for_asset("cam-1")
    assert len(services) == 1
    assert services[0].attributes["port"] == 80
    assert g.get_services_for_asset("cam-2") == []


def test_add_relationship_and_related_assets() -> None:
    g = _graph()
    g.add_asset(Asset(id="cam-1", type="camera", host="10.0.0.1"))
    g.add_asset(Asset(id="nvr-1", type="nvr", host="10.0.0.2"))
    g.add_relationship(
        Relationship(
            source="cam-1",
            target="nvr-1",
            relationship=RelationshipType.CHANNEL_OF,
            evidence="RTSP stream mapped to NVR channel 3",
        )
    )
    related = g.get_related_assets("cam-1", RelationshipType.CHANNEL_OF)
    assert [n.id for n in related] == ["nvr-1"]
    assert g.get_related_assets("cam-1", RelationshipType.RECORDING_SERVICE_OF) == []


def test_stream_profile_to_stream_uri_mapping() -> None:
    g = _graph()
    g.add_asset(Asset(id="cam-1", type="camera", host="10.0.0.1"))
    g.add_service(
        Service(
            id="cam-1:profile-1",
            asset_id="cam-1",
            port=554,
            protocol="rtsp",
            name="stream-profile-1",
            attributes={"profile": "main", "uri": "rtsp://10.0.0.1:554/stream1"},
        )
    )
    g.add_relationship(
        Relationship(
            source="cam-1",
            target="cam-1:profile-1",
            relationship=RelationshipType.STREAM_PROFILE_OF,
            evidence="ONVIF GetProfiles returned main profile",
        )
    )
    g.add_relationship(
        Relationship(
            source="cam-1:profile-1",
            target="cam-1:profile-1",
            relationship=RelationshipType.STREAM_URI_OF,
            evidence="profile media URI",
        )
    )
    profiles = g.get_related_assets("cam-1", RelationshipType.STREAM_PROFILE_OF)
    assert len(profiles) == 1
    assert profiles[0].attributes["uri"] == "rtsp://10.0.0.1:554/stream1"


def test_camera_to_nvr_channel_to_recording_service() -> None:
    g = _graph()
    g.add_asset(Asset(id="cam-1", type="camera", host="10.0.0.1"))
    g.add_asset(Asset(id="nvr-1", type="nvr", host="10.0.0.2"))
    g.add_service(Service(id="nvr-1:record", asset_id="nvr-1", port=80, protocol="http", name="recording"))
    g.add_relationship(
        Relationship(
            source="cam-1",
            target="nvr-1",
            relationship=RelationshipType.CHANNEL_OF,
            evidence="camera on NVR channel 2",
        )
    )
    g.add_relationship(
        Relationship(
            source="nvr-1",
            target="nvr-1:record",
            relationship=RelationshipType.RECORDING_SERVICE_OF,
            evidence="recording service on NVR",
        )
    )
    assert g.get_related_assets("cam-1", RelationshipType.CHANNEL_OF)[0].id == "nvr-1"
    services = g.get_services_for_asset("nvr-1")
    assert any(s.attributes.get("name") == "recording" for s in services)


def test_oem_firmware_soc_family_evidence_linking() -> None:
    g = _graph()
    g.add_asset(
        Asset(
            id="cam-1",
            type="camera",
            host="10.0.0.1",
            attributes={
                "oem_family": "Generic-OEM",
                "firmware_family": "V5.4.x",
                "soc_family": "HiSilicon Hi3516",
            },
        )
    )
    g.add_protocol("oem:generic", "OEM family")
    g.add_protocol("soc:hi3516", "SoC family")
    g.add_relationship(
        Relationship(
            source="cam-1",
            target="oem:generic",
            relationship=RelationshipType.OEM_FAMILY_OF,
            evidence="banner and firmware strings",
        )
    )
    g.add_relationship(
        Relationship(
            source="cam-1",
            target="soc:hi3516",
            relationship=RelationshipType.SOC_FAMILY_OF,
            evidence="SoC string in HTTP banner",
        )
    )
    asset = g.get_node("cam-1")
    assert asset.attributes["oem_family"] == "Generic-OEM"
    assert asset.attributes["soc_family"] == "HiSilicon Hi3516"
    oem_links = g.get_related_assets("cam-1", RelationshipType.OEM_FAMILY_OF)
    assert [n.id for n in oem_links] == ["oem:generic"]


def test_get_capabilities_for_asset() -> None:
    g = _graph()
    g.add_asset(Asset(id="cam-1", type="camera", host="10.0.0.1", attributes={"capabilities": ["ptz"]}))
    g.add_service(Service(id="cam-1:80", asset_id="cam-1", port=80, protocol="http", name="http"))
    caps = g.get_capabilities_for_asset("cam-1")
    assert "http:80" in caps
    assert "ptz" in caps


def test_to_dict_serialization() -> None:
    g = _graph()
    g.add_asset(Asset(id="cam-1", type="camera", host="10.0.0.1"))
    g.add_relationship(
        Relationship(
            source="cam-1",
            target="cam-1:80",
            relationship=RelationshipType.HOSTS_SERVICE,
            evidence="open port",
        )
    )
    data = g.to_dict()
    assert data["counts"]["nodes"] >= 1
    assert data["counts"]["edges"] >= 1
    assert data["counts"]["assets"] == 1
    assert any(e["source"] == "cam-1" for e in data["edges"])
    assert any(n["id"] == "cam-1" for n in data["nodes"])


def test_edge_and_node_dataclasses() -> None:
    node = Node(id="n", kind=NodeKind.SERVICE, label="http", attributes={"port": 80})
    assert node.id == "n" and node.kind is NodeKind.SERVICE
    edge = Edge(source="a", target="b", relationship=RelationshipType.HOSTS_SERVICE, evidence="x")
    assert edge.relationship is RelationshipType.HOSTS_SERVICE
