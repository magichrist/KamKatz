"""CCTV relationship graph built on :class:`~kamkatz.recon.service_graph.ServiceGraph`.

The service graph already models assets, services, protocols and typed edges.
This module adds the invariant the v3 plan requires for CCTV topology: every
relationship must carry **evidence**, a **confidence** in ``(0, 1]`` and an
**observation time**.  No second graph type is introduced - edges are stored in
the existing :class:`ServiceGraph`.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from kamkatz.recon.service_graph import (
    Asset,
    Edge,
    Node,
    Relationship,
    RelationshipType,
    Service,
    ServiceGraph,
)

from .inventory import Channel, RecorderInventory, utc_now
from .roles import AssetRole

__all__ = ["TopologyGraph"]


def _normalize_observed_at(value: str | None) -> str:
    """Return an ISO-8601 timestamp, defaulting to now and rejecting garbage."""
    if value is None or not value.strip():
        return utc_now()
    text = value.strip()
    try:
        datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"observed_at must be ISO-8601, got {value!r}") from exc
    return text


def _require_confidence(value: float) -> float:
    confidence = float(value)
    if not 0.0 < confidence <= 1.0:
        raise ValueError(f"relationship confidence must be in (0, 1], got {value!r}")
    return confidence


class TopologyGraph:
    """Records CCTV assets and evidence-backed relationships."""

    def __init__(self, graph: ServiceGraph | None = None) -> None:
        self._graph = graph if graph is not None else ServiceGraph()

    @property
    def service_graph(self) -> ServiceGraph:
        return self._graph

    # ------------------------------------------------------------------ nodes
    def add_asset(
        self,
        asset_id: str,
        role: AssetRole,
        *,
        host: str = "",
        attributes: dict[str, Any] | None = None,
    ) -> Node:
        """Add (or update) an asset node tagged with its CCTV role."""
        if not asset_id.strip():
            raise ValueError("asset_id must be a non-empty string")
        role = role if isinstance(role, AssetRole) else AssetRole(role)
        return self._graph.add_asset(
            Asset(
                id=asset_id,
                type=role.value,
                host=host,
                attributes={"role": role.value, **(attributes or {})},
            )
        )

    # ---------------------------------------------------------- relationships
    def add_relationship(
        self,
        source: str,
        target: str,
        relationship: RelationshipType | str,
        *,
        evidence: str,
        confidence: float,
        observed_at: str | None = None,
        attributes: dict[str, Any] | None = None,
    ) -> Edge:
        """Add one relationship, enforcing evidence/confidence/timestamp."""
        if not isinstance(evidence, str) or not evidence.strip():
            raise ValueError("every topology relationship requires evidence")
        rel = (
            relationship
            if isinstance(relationship, RelationshipType)
            else RelationshipType(relationship)
        )
        return self._graph.add_relationship(
            Relationship(
                source=source,
                target=target,
                relationship=rel,
                evidence=evidence.strip(),
                attributes=dict(attributes or {}),
                confidence=_require_confidence(confidence),
                observed_at=_normalize_observed_at(observed_at),
            )
        )

    def relate(
        self,
        source: str,
        target: str,
        relationship: RelationshipType | str,
        **kwargs: Any,
    ) -> Edge:
        """Alias for :meth:`add_relationship` kept short for call sites."""
        return self.add_relationship(source, target, relationship, **kwargs)

    # ------------------------------------------------------- domain helpers
    def add_channel_mapping(self, recorder_id: str, channel: Channel) -> list[Edge]:
        """Record a channel-to-camera link (and its media flow) when mapped.

        An unmapped channel produces no edge: absence of evidence is never
        turned into a relationship.
        """
        camera_id = channel.camera_asset_id
        if camera_id is None:
            return []
        if self._graph.get_node(camera_id) is None:
            self.add_asset(camera_id, AssetRole.IP_CAMERA, attributes={"source": "channel-mapping"})
        if self._graph.get_node(recorder_id) is None:
            raise ValueError(
                f"recorder asset {recorder_id!r} must be added before channel mappings"
            )
        evidence = f"channel {channel.index} ({channel.channel_id}): {channel.mapping_evidence}"
        edges = [
            self.add_relationship(
                camera_id,
                recorder_id,
                RelationshipType.CHANNEL_OF,
                evidence=evidence,
                confidence=channel.mapping_confidence,
                observed_at=channel.observed_at,
                attributes={"channel_index": channel.index, "channel_id": channel.channel_id},
            )
        ]
        # The channel mapping is evidence of a media flow, but weaker than the
        # channel identity itself, so the confidence is discounted.
        edges.append(
            self.add_relationship(
                camera_id,
                recorder_id,
                RelationshipType.STREAMS_TO,
                evidence=evidence,
                confidence=max(channel.mapping_confidence * 0.9, 0.01),
                observed_at=channel.observed_at,
                attributes={"channel_index": channel.index, "direction": "camera-to-recorder"},
            )
        )
        return edges

    def add_recorder_inventory(self, inventory: RecorderInventory) -> list[Edge]:
        """Add a recorder asset, its management endpoints and channel links."""
        self.add_asset(
            inventory.asset_id,
            inventory.role,
            host=inventory.host,
            attributes={
                "product": inventory.product_profile.product,
                "version": inventory.product_profile.version,
                "vendor": inventory.product_profile.vendor,
            },
        )
        edges: list[Edge] = []
        for endpoint in inventory.management_endpoints:
            service_id = f"{inventory.asset_id}:{endpoint.port}/{endpoint.service or endpoint.scheme}"
            self._graph.add_service(
                Service(
                    id=service_id,
                    asset_id=inventory.asset_id,
                    port=endpoint.port,
                    protocol=endpoint.scheme,
                    name=endpoint.service or endpoint.scheme,
                    attributes={
                        "redacted_url": endpoint.redacted_url,
                        "tls": endpoint.tls,
                        "observed_at": endpoint.observed_at,
                    },
                )
            )
            edges.append(
                self.add_relationship(
                    inventory.asset_id,
                    service_id,
                    RelationshipType.HOSTS_SERVICE,
                    evidence=endpoint.evidence or f"management endpoint {endpoint.redacted_url}",
                    confidence=0.9,
                    observed_at=endpoint.observed_at,
                )
            )
        for channel in inventory.channels:
            edges.extend(self.add_channel_mapping(inventory.asset_id, channel))
        for flow in inventory.camera_flows:
            if self._graph.get_node(flow.camera_asset_id) is None:
                self.add_asset(flow.camera_asset_id, AssetRole.IP_CAMERA)
            edges.append(
                self.add_relationship(
                    flow.camera_asset_id,
                    flow.recorder_asset_id,
                    RelationshipType.STREAMS_TO,
                    evidence=flow.evidence or "observed camera-to-recorder flow",
                    confidence=flow.confidence,
                    observed_at=flow.observed_at,
                    attributes={"channel_index": flow.channel_index},
                )
            )
        return edges

    # ------------------------------------------------------------------ reads
    def edges(self) -> list[Edge]:
        return self._graph.get_edges()

    def edges_of_type(self, relationship: RelationshipType | str) -> list[Edge]:
        rel = (
            relationship
            if isinstance(relationship, RelationshipType)
            else RelationshipType(relationship)
        )
        return [edge for edge in self._graph.edges if edge.relationship is rel]

    def related(self, asset_id: str, relationship: RelationshipType | str) -> list[Node]:
        return self._graph.get_related_assets(asset_id, relationship)

    def to_dict(self) -> dict[str, Any]:
        return self._graph.to_dict()
