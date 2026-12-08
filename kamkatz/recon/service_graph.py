"""Service graph: assets, services, protocols and their relationships.

A directed, typed multi-graph that records what was discovered about a target
and how the pieces relate to one another.  Nodes are assets, services or
protocols; edges are typed relationships with optional evidence.  The graph is
pure in-memory data: it opens no sockets and is straightforward to serialize
with :meth:`ServiceGraph.to_dict`.

Supported mappings include:

* Camera -> stream profile -> stream URI endpoint
* Camera -> NVR channel -> recording / playback service
* Device -> OEM family / firmware family / SoC family evidence linking
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


def _utc_now_iso() -> str:
    """Current UTC time as an ISO-8601 string (``Z`` suffix, second precision)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class NodeKind(str, Enum):
    ASSET = "asset"
    SERVICE = "service"
    PROTOCOL = "protocol"


class RelationshipType(str, Enum):
    HOSTS_SERVICE = "hosts-service"
    USES_PROTOCOL = "uses-protocol"
    STREAM_PROFILE_OF = "stream-profile-of"
    STREAM_URI_OF = "stream-uri-of"
    CHANNEL_OF = "channel-of"
    RECORDING_SERVICE_OF = "recording-service-of"
    PLAYBACK_SERVICE_OF = "playback-service-of"
    OEM_FAMILY_OF = "oem-family-of"
    FIRMWARE_FAMILY_OF = "firmware-family-of"
    SOC_FAMILY_OF = "soc-family-of"
    IDENTIFIED_AS = "identified-as"

    # -- CCTV topology vocabulary (v3 plan 07 section 3) ----------------------
    STREAMS_TO = "streams-to"
    MANAGED_BY = "managed-by"
    RECORDS_TO = "records-to"
    CONNECTED_VIA = "connected-via"
    SAME_FIRMWARE_FAMILY = "same-firmware-family"
    SAME_OEM_PLATFORM = "same-oem-platform"
    MEMBER_OF_SITE = "member-of-site"
    DEPENDS_ON = "depends-on"


@dataclass(slots=True)
class Node:
    """One vertex in the graph."""

    id: str
    kind: NodeKind
    label: str = ""
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class Edge:
    """One typed, directed relationship between two nodes.

    ``evidence`` explains *why* the edge exists, ``confidence`` is a calibrated
    band in ``[0, 1]`` and ``observed_at`` records when the observation was
    made.  The topology layer refuses to add an edge unless all three are
    present; legacy callers keep the zero/empty defaults.
    """

    source: str
    target: str
    relationship: RelationshipType
    evidence: str = ""
    attributes: dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.0
    observed_at: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.relationship, RelationshipType):
            object.__setattr__(self, "relationship", RelationshipType(self.relationship))
        confidence = float(self.confidence)
        if not 0.0 <= confidence <= 1.0:
            raise ValueError(f"confidence must be between 0 and 1, got {self.confidence!r}")
        object.__setattr__(self, "confidence", confidence)
        if not isinstance(self.observed_at, str):
            raise ValueError("observed_at must be an ISO-8601 string")


@dataclass(slots=True)
class Asset:
    """A discovered device or logical asset."""

    id: str
    type: str  # camera / nvr / dvr / encoder / unknown
    host: str = ""
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class Service:
    """A running service on an asset."""

    id: str
    asset_id: str
    port: int
    protocol: str = "tcp"
    name: str = ""
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class Relationship:
    """A typed relationship; accepted by :meth:`ServiceGraph.add_relationship`."""

    source: str
    target: str
    relationship: RelationshipType
    evidence: str = ""
    attributes: dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.0
    observed_at: str = ""


class ServiceGraph:
    """Assets, services, protocols and the relationships between them."""

    def __init__(self) -> None:
        self.nodes: dict[str, Node] = {}
        self.edges: list[Edge] = []
        self._by_kind: dict[NodeKind, dict[str, Node]] = {k: {} for k in NodeKind}
        self._outgoing: dict[str, list[Edge]] = {}
        self._incoming: dict[str, list[Edge]] = {}

    # ------------------------------------------------------------------ mutations
    def add_asset(self, asset: Asset | dict[str, Any]) -> Node:
        """Add (or update) an asset node and return it."""
        node = self._as_node(asset, NodeKind.ASSET)
        self.nodes[node.id] = node
        self._by_kind[NodeKind.ASSET][node.id] = node
        return node

    def add_service(self, service: Service | dict[str, Any]) -> Node:
        """Add (or update) a service node and return it."""
        node = self._as_node(service, NodeKind.SERVICE)
        self.nodes[node.id] = node
        self._by_kind[NodeKind.SERVICE][node.id] = node
        return node

    def add_protocol(self, protocol_id: str, label: str = "") -> Node:
        """Add (or update) a protocol node and return it."""
        node = Node(id=protocol_id, kind=NodeKind.PROTOCOL, label=label or protocol_id)
        self.nodes[node.id] = node
        self._by_kind[NodeKind.PROTOCOL][node.id] = node
        return node

    def add_relationship(self, relationship: Relationship | dict[str, Any]) -> Edge:
        """Add a typed, directed edge and return it.

        An edge without an observation time is stamped with the current UTC
        time so every recorded relationship is temporally traceable.
        """
        edge = self._as_edge(relationship)
        if not edge.observed_at:
            edge.observed_at = _utc_now_iso()
        self.edges.append(edge)
        self._outgoing.setdefault(edge.source, []).append(edge)
        self._incoming.setdefault(edge.target, []).append(edge)
        return edge

    # ------------------------------------------------------------------ queries
    def get_related_assets(self, asset_id: str, relationship_type: RelationshipType | str) -> list[Node]:
        """Return nodes reachable from ``asset_id`` by an outgoing edge of type.

        Targets may be assets, services or protocols depending on what the
        relationship records (e.g. camera -> stream profile -> stream URI).
        """
        if isinstance(relationship_type, RelationshipType):
            rel = relationship_type
        else:
            rel = RelationshipType(relationship_type)
        return [
            self.nodes[e.target]
            for e in self._outgoing.get(asset_id, [])
            if e.relationship == rel and e.target in self.nodes
        ]

    def get_services_for_asset(self, asset_id: str) -> list[Node]:
        """Return service nodes belonging to or hosted by ``asset_id``."""
        services: dict[str, Node] = {}
        for node in self._by_kind[NodeKind.SERVICE].values():
            if isinstance(node.attributes.get("asset_id"), str) and node.attributes["asset_id"] == asset_id:
                services[node.id] = node
        for edge in self._outgoing.get(asset_id, []):
            if edge.relationship == RelationshipType.HOSTS_SERVICE and edge.target in self.nodes:
                services[edge.target] = self.nodes[edge.target]
        return list(services.values())

    def get_capabilities_for_asset(self, asset_id: str) -> list[str]:
        """Return a sorted list of capability strings derived from the asset.

        Capabilities come from the asset's services (``protocol:port``) and any
        explicit ``capability`` attributes recorded on the asset node.
        """
        capabilities: set[str] = set()
        asset = self.nodes.get(asset_id)
        if asset is not None:
            for cap in asset.attributes.get("capabilities", []) or []:
                capabilities.add(str(cap))
        for service in self.get_services_for_asset(asset_id):
            protocol = service.attributes.get("protocol", "tcp")
            port = service.attributes.get("port", 0)
            capabilities.add(f"{protocol}:{port}")
            if service.attributes.get("name"):
                capabilities.add(str(service.attributes["name"]))
        return sorted(capabilities)

    def get_node(self, node_id: str) -> Node | None:
        return self.nodes.get(node_id)

    def get_edges(self, node_id: str | None = None) -> list[Edge]:
        if node_id is None:
            return list(self.edges)
        return [*self._outgoing.get(node_id, []), *self._incoming.get(node_id, [])]

    # ------------------------------------------------------------------ serialization
    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": [self._node_dict(n) for n in self.nodes.values()],
            "edges": [self._edge_dict(e) for e in self.edges],
            "counts": {
                "nodes": len(self.nodes),
                "edges": len(self.edges),
                "assets": len(self._by_kind[NodeKind.ASSET]),
                "services": len(self._by_kind[NodeKind.SERVICE]),
                "protocols": len(self._by_kind[NodeKind.PROTOCOL]),
            },
        }

    @staticmethod
    def _node_dict(node: Node) -> dict[str, Any]:
        return {
            "id": node.id,
            "kind": node.kind.value,
            "label": node.label,
            "attributes": dict(node.attributes),
        }

    @staticmethod
    def _edge_dict(edge: Edge) -> dict[str, Any]:
        return {
            "source": edge.source,
            "target": edge.target,
            "relationship": edge.relationship.value,
            "evidence": edge.evidence,
            "confidence": edge.confidence,
            "observed_at": edge.observed_at,
            "attributes": dict(edge.attributes),
        }

    # ------------------------------------------------------------------ normalization
    @staticmethod
    def _as_node(item: Any, default_kind: NodeKind) -> Node:
        if isinstance(item, Node):
            return item
        if isinstance(item, Asset):
            return Node(
                id=item.id,
                kind=NodeKind.ASSET,
                label=item.attributes.get("label", item.type),
                attributes={**item.attributes, "type": item.type, "host": item.host},
            )
        if isinstance(item, Service):
            return Node(
                id=item.id,
                kind=NodeKind.SERVICE,
                label=item.name or f"{item.protocol}:{item.port}",
                attributes={
                    "asset_id": item.asset_id,
                    "port": item.port,
                    "protocol": item.protocol,
                    "name": item.name,
                    **item.attributes,
                },
            )
        if isinstance(item, dict):
            node_id = item.get("id") or item.get("node_id") or str(item.get("name", ""))
            kind = NodeKind(item.get("kind", default_kind.value))
            return Node(
                id=node_id,
                kind=kind,
                label=item.get("label", ""),
                attributes=dict(item.get("attributes", {})),
            )
        raise TypeError(f"cannot convert {type(item)!r} to a graph node")

    @staticmethod
    def _as_edge(item: Any) -> Edge:
        if isinstance(item, Edge):
            return item
        if isinstance(item, Relationship):
            return Edge(
                source=item.source,
                target=item.target,
                relationship=item.relationship,
                evidence=item.evidence,
                attributes=dict(item.attributes),
                confidence=item.confidence,
                observed_at=item.observed_at,
            )
        if isinstance(item, dict):
            relationship = item.get("relationship") or item.get("type")
            return Edge(
                source=item["source"],
                target=item["target"],
                relationship=RelationshipType(relationship),
                evidence=item.get("evidence", ""),
                attributes=dict(item.get("attributes", {})),
                confidence=item.get("confidence", 0.0),
                observed_at=item.get("observed_at", ""),
            )
        raise TypeError(f"cannot convert {type(item)!r} to a graph edge")
