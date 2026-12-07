"""Semantic models for camera-aware traffic analysis.

These are the report-facing structures: protocol observations, media stream
records (every field required by blueprint 05 section 6), camera findings and
the aggregate traffic report.  Identifiers are content-derived so analysing the
same capture twice yields byte-identical JSON.  Nothing here performs I/O.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from ..flows.models import Endpoint, Flow, FlowDirection, FlowKey, PacketRef

__all__ = [
    "Confidence",
    "FindingCategory",
    "MediaStreamRecord",
    "MediaTransport",
    "ProtocolObservation",
    "ReconstructionState",
    "TrafficFinding",
    "TrafficReport",
    "stable_id",
]


class Confidence(str, Enum):
    """How strongly the evidence supports an observation or finding."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CONFIRMED = "confirmed"


class FindingCategory(str, Enum):
    """Blueprint distinction between behaviour classes, never a severity."""

    EXPECTED = "expected"
    ANOMALOUS = "anomalous"
    EXPOSURE = "exposure"
    CONFIRMED_WEAKNESS = "confirmed_weakness"


class MediaTransport(str, Enum):
    """How RTP media travelled in the capture."""

    UDP_RTP = "udp_rtp"
    RTSP_INTERLEAVED = "rtsp_interleaved"


class ReconstructionState(str, Enum):
    """Media reconstruction states from blueprint 05 section 8."""

    ELIGIBLE = "eligible"
    RECONSTRUCTED_COMPLETE = "reconstructed_complete"
    RECONSTRUCTED_WITH_GAPS = "reconstructed_with_gaps"
    PARTIAL = "partial"
    UNSUPPORTED_CODEC = "unsupported_codec"
    INSUFFICIENT_CAPTURE = "insufficient_capture"
    ENCRYPTED = "encrypted"
    FAILED = "failed"


def stable_id(prefix: str, *parts: Any) -> str:
    """Deterministic, content-derived identifier with a human-readable prefix."""
    canonical = json.dumps(parts, sort_keys=True, default=str, separators=(",", ":"))
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:12]
    return f"{prefix}-{digest}"


@dataclass(slots=True)
class ProtocolObservation:
    """One protocol-level fact parsed from a flow, with its packet evidence."""

    observation_id: str
    flow: FlowKey
    direction: FlowDirection
    parser_id: str
    parser_version: str
    protocol: str
    confidence: Confidence
    packet_refs: tuple[PacketRef, ...]
    summary: str
    stream_offset: int = 0
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "observation_id": self.observation_id,
            "flow": self.flow.to_dict(),
            "direction": self.direction.value,
            "parser_id": self.parser_id,
            "parser_version": self.parser_version,
            "protocol": self.protocol,
            "confidence": self.confidence.value,
            "packets": [ref.to_dict() for ref in self.packet_refs],
            "summary": self.summary,
            "stream_offset": self.stream_offset,
            "details": self.details,
        }


@dataclass(slots=True)
class MediaStreamRecord:
    """One RTP media stream with every field required by blueprint 05 section 6."""

    stream_id: str
    capture_id: str
    asset_id: str
    source: Endpoint
    destination: Endpoint
    transport: MediaTransport
    rtsp_session: str = ""
    sdp_section: str = ""
    ssrc: int | None = None
    payload_type: int | None = None
    clock_rate: int = 0
    codec: str = ""
    codec_params: dict[str, str] = field(default_factory=dict)
    first_sequence: int | None = None
    last_sequence: int | None = None
    packets: int = 0
    expected_packets: int | None = None
    sequence_gaps: int = 0
    reordered: int = 0
    duplicates: int = 0
    first_timestamp: int | None = None
    last_timestamp: int | None = None
    timestamp_discontinuities: int = 0
    rtcp_packets: int = 0
    rtcp_sender_reports: int = 0
    rtcp_receiver_reports: int = 0
    rtcp_fraction_lost: int | None = None
    rtcp_jitter: int | None = None
    reconstruction: ReconstructionState = ReconstructionState.INSUFFICIENT_CAPTURE
    reconstruction_reason: str = ""
    confidence: Confidence = Confidence.LOW
    packet_refs: tuple[PacketRef, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "stream_id": self.stream_id,
            "capture_id": self.capture_id,
            "asset_id": self.asset_id,
            "rtsp_session": self.rtsp_session,
            "sdp_section": self.sdp_section,
            "source": self.source.to_dict(),
            "destination": self.destination.to_dict(),
            "transport": self.transport.value,
            "ssrc": self.ssrc,
            "payload_type": self.payload_type,
            "clock_rate": self.clock_rate,
            "codec": self.codec,
            "codec_params": dict(sorted(self.codec_params.items())),
            "first_sequence": self.first_sequence,
            "last_sequence": self.last_sequence,
            "packets": self.packets,
            "expected_packets": self.expected_packets,
            "sequence_gaps": self.sequence_gaps,
            "reordered": self.reordered,
            "duplicates": self.duplicates,
            "first_timestamp": self.first_timestamp,
            "last_timestamp": self.last_timestamp,
            "timestamp_discontinuities": self.timestamp_discontinuities,
            "rtcp_packets": self.rtcp_packets,
            "rtcp_sender_reports": self.rtcp_sender_reports,
            "rtcp_receiver_reports": self.rtcp_receiver_reports,
            "rtcp_fraction_lost": self.rtcp_fraction_lost,
            "rtcp_jitter": self.rtcp_jitter,
            "reconstruction": self.reconstruction.value,
            "reconstruction_reason": self.reconstruction_reason,
            "confidence": self.confidence.value,
            "packets_evidence": [ref.to_dict() for ref in self.packet_refs],
        }


@dataclass(slots=True)
class TrafficFinding:
    """One camera-specific observation backed by packet evidence.

    Findings are observations, not automatic vulnerabilities: the category
    spans expected behaviour, anomalies, exposure and confirmed weakness.
    """

    finding_id: str
    category: FindingCategory
    title: str
    description: str
    confidence: Confidence
    evidence: tuple[PacketRef, ...]
    impact: str
    remediation: str
    first_timestamp: float | None
    last_timestamp: float | None
    asset: str
    protocols: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "category": self.category.value,
            "title": self.title,
            "description": self.description,
            "confidence": self.confidence.value,
            "evidence": [ref.to_dict() for ref in self.evidence],
            "impact": self.impact,
            "remediation": self.remediation,
            "first_timestamp": self.first_timestamp,
            "last_timestamp": self.last_timestamp,
            "asset": self.asset,
            "protocols": list(self.protocols),
        }


@dataclass(slots=True)
class TrafficReport:
    """Complete deterministic result of one capture analysis."""

    capture_path: str
    capture_sha256: str
    capture_format: str
    interfaces: list[dict[str, Any]] = field(default_factory=list)
    first_timestamp: float | None = None
    last_timestamp: float | None = None
    packets: int = 0
    bytes: int = 0
    truncated: bool = False
    flows: list[Flow] = field(default_factory=list)
    observations: list[ProtocolObservation] = field(default_factory=list)
    streams: list[MediaStreamRecord] = field(default_factory=list)
    findings: list[TrafficFinding] = field(default_factory=list)
    parser_versions: dict[str, str] = field(default_factory=dict)
    limitations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "capture": {
                "path": self.capture_path,
                "sha256": self.capture_sha256,
                "format": self.capture_format,
                "interfaces": self.interfaces,
                "first_timestamp": self.first_timestamp,
                "last_timestamp": self.last_timestamp,
                "packets": self.packets,
                "bytes": self.bytes,
                "truncated": self.truncated,
            },
            "flows": [flow.to_dict() for flow in self.flows],
            "observations": [item.to_dict() for item in self.observations],
            "streams": [item.to_dict() for item in self.streams],
            "findings": [item.to_dict() for item in self.findings],
            "parser_versions": dict(sorted(self.parser_versions.items())),
            "limitations": list(self.limitations),
        }
