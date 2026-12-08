"""Semantic models for RTP media reconstruction.

The models here are the report-facing structures of the reconstruction
pipeline: one :class:`RtpPacket` per captured RTP datagram, the NAL/access-unit
tree produced by depacketization, the artifacts written as derivatives of an
immutable capture and the final :class:`ReconstructionReport`.

:class:`ReconstructionState` is the canonical blueprint 05 section 8 enum; it
is re-exported from the traffic-analysis models so both layers speak exactly
the same vocabulary instead of drifting apart.  Identifiers and hashes are
content-derived, so reconstructing the same capture twice yields byte-identical
JSON (nothing here records wall-clock time).  Nothing in this module does I/O.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from kamkatz.network.analysis.models import ReconstructionState
from kamkatz.network.flows.models import PacketRef

__all__ = [
    "QUALITY_STATUSES",
    "AccessUnit",
    "Codec",
    "DepacketizationIssue",
    "DepacketizedStream",
    "MediaArtifact",
    "NalUnit",
    "PrivacyClass",
    "QualityReport",
    "ReconstructionError",
    "ReconstructionReport",
    "ReconstructionState",
    "RtpPacket",
    "SequenceGap",
    "StreamSelectionError",
    "TimestampDiscontinuity",
    "quality_status",
]

_SHA256_HEX = frozenset("0123456789abcdef")

#: The exact four verdicts blueprint 05 section 7 allows for a quality report.
QUALITY_STATUSES = frozenset({"complete", "partial", "insufficient-data", "unsupported"})


def quality_status(state: ReconstructionState) -> str:
    """Map a detailed reconstruction state onto the four blueprint verdicts.

    Only a fully reconstructed stream is ``complete``; anything that lost
    packets or access units is ``partial``; a codec (or encryption) we cannot
    process is ``unsupported``; everything else is ``insufficient-data``.
    """
    if state is ReconstructionState.RECONSTRUCTED_COMPLETE:
        return "complete"
    if state in (
        ReconstructionState.RECONSTRUCTED_WITH_GAPS,
        ReconstructionState.PARTIAL,
    ):
        return "partial"
    if state in (
        ReconstructionState.UNSUPPORTED_CODEC,
        ReconstructionState.ENCRYPTED,
    ):
        return "unsupported"
    return "insufficient-data"


class ReconstructionError(ValueError):
    """Base error for invalid reconstruction input or an unreconstructable stream."""


class StreamSelectionError(ReconstructionError):
    """The requested media stream is not present in the capture."""


class Codec(str, Enum):
    """Video codecs the reconstruction layer can name.

    Only H.264 and H.265 have RTP depacketizers; MJPEG payloads are recognised
    so the report can say honestly that no depacketizer is implemented for
    them, and anything else stays UNKNOWN.
    """

    H264 = "h264"
    H265 = "h265"
    MJPEG = "mjpeg"
    UNKNOWN = "unknown"

    @property
    def annexb_suffix(self) -> str:
        """File suffix for an Annex B elementary stream of this codec."""
        if self is Codec.H264:
            return "h264"
        if self is Codec.H265:
            return "h265"
        return "bin"


class PrivacyClass(str, Enum):
    """How sensitive an output artifact is.

    Reconstructed camera media is personal data (blueprint 05 section 9), so
    every media artifact defaults to the strictest class.
    """

    SENSITIVE_MEDIA = "sensitive-media"
    METADATA_ONLY = "metadata-only"


def _require_int(value: object, label: str, *, minimum: int, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ReconstructionError(f"{label} must be an integer")
    if value < minimum or (maximum is not None and value > maximum):
        bound = f"{minimum}..{maximum}" if maximum is not None else f">= {minimum}"
        raise ReconstructionError(f"{label} must be in {bound}, got {value}")
    return value


def _require_sha256(value: str, label: str, *, allow_empty: bool = False) -> str:
    text = str(value).strip().lower()
    if not text and allow_empty:
        return text
    if len(text) != 64 or not set(text) <= _SHA256_HEX:
        raise ReconstructionError(f"{label} must be 64 lowercase hexadecimal characters")
    return text


@dataclass(slots=True)
class RtpPacket:
    """One captured RTP packet with its payload already unescaped.

    ``packet`` points back at the capture frame, ``payload`` is the RTP payload
    after CSRC/extension/padding removal (never the raw datagram), and the
    sequence/timestamp fields are the 16/32-bit wire values.
    """

    packet: PacketRef
    sequence: int
    timestamp: int
    marker: bool
    payload_type: int
    ssrc: int
    payload: bytes

    def __post_init__(self) -> None:
        _require_int(self.sequence, "sequence", minimum=0, maximum=0xFFFF)
        _require_int(self.timestamp, "timestamp", minimum=0, maximum=0xFFFFFFFF)
        _require_int(self.payload_type, "payload_type", minimum=0, maximum=0x7F)
        _require_int(self.ssrc, "ssrc", minimum=0, maximum=0xFFFFFFFF)
        if not isinstance(self.payload, (bytes, bytearray, memoryview)):
            raise ReconstructionError("payload must be bytes-like")
        object.__setattr__(self, "payload", bytes(self.payload))


@dataclass(frozen=True, slots=True)
class NalUnit:
    """One NAL unit assembled from one or more RTP packets.

    ``complete`` is False when a fragment was missing, a payload was truncated
    or the unit was interrupted by a new unit - an incomplete unit is never
    silently treated as valid media.
    """

    nal_type: int
    data: bytes
    packet_refs: tuple[PacketRef, ...] = ()
    complete: bool = True

    def __post_init__(self) -> None:
        _require_int(self.nal_type, "nal_type", minimum=0, maximum=63)
        if not isinstance(self.data, bytes):
            object.__setattr__(self, "data", bytes(self.data))
        if not self.data:
            raise ReconstructionError("a NAL unit cannot be empty")


@dataclass(slots=True)
class AccessUnit:
    """One coded picture (or parameter-set group) sharing an RTP timestamp."""

    timestamp: int
    nal_units: tuple[NalUnit, ...] = ()
    complete: bool = True

    def __post_init__(self) -> None:
        _require_int(self.timestamp, "timestamp", minimum=0, maximum=0xFFFFFFFF)
        object.__setattr__(self, "nal_units", tuple(self.nal_units))

    @property
    def packet_refs(self) -> tuple[PacketRef, ...]:
        """Every packet that contributed to this access unit, de-duplicated."""
        refs: dict[tuple[int, float], PacketRef] = {}
        for nal in self.nal_units:
            for ref in nal.packet_refs:
                refs.setdefault((ref.index, ref.timestamp), ref)
        return tuple(refs.values())


@dataclass(frozen=True, slots=True)
class SequenceGap:
    """A run of missing RTP sequence numbers between two captured packets.

    ``start_sequence``/``end_sequence`` are *extended* sequence numbers (they
    can exceed 65535 after a wrap), and ``before``/``after`` are the packet
    references bracketing the missing range.
    """

    start_sequence: int
    end_sequence: int
    missing: int
    before: PacketRef
    after: PacketRef

    def __post_init__(self) -> None:
        if self.missing < 1:
            raise ReconstructionError("a sequence gap must miss at least one packet")
        if self.end_sequence - self.start_sequence + 1 != self.missing:
            raise ReconstructionError("gap bounds do not match the missing count")

    def to_dict(self) -> dict[str, Any]:
        return {
            "start_sequence": self.start_sequence,
            "end_sequence": self.end_sequence,
            "missing": self.missing,
            "before": self.before.to_dict(),
            "after": self.after.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class TimestampDiscontinuity:
    """An RTP timestamp that moved backwards (modulo 2^32) in sequence order."""

    previous: PacketRef
    current: PacketRef
    previous_timestamp: int
    current_timestamp: int
    delta: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "previous": self.previous.to_dict(),
            "current": self.current.to_dict(),
            "previous_timestamp": self.previous_timestamp,
            "current_timestamp": self.current_timestamp,
            "delta": self.delta,
        }


@dataclass(frozen=True, slots=True)
class DepacketizationIssue:
    """One malformed/unsupported RTP payload, tied to its packet reference."""

    packet: PacketRef
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {"packet": self.packet.to_dict(), "reason": self.reason}


@dataclass(slots=True)
class DepacketizedStream:
    """Access units plus every payload-level problem found while building them."""

    codec: Codec
    access_units: tuple[AccessUnit, ...] = ()
    issues: tuple[DepacketizationIssue, ...] = ()

    @property
    def nal_units(self) -> tuple[NalUnit, ...]:
        return tuple(nal for unit in self.access_units for nal in unit.nal_units)

    @property
    def complete_access_units(self) -> int:
        return sum(1 for unit in self.access_units if unit.complete)

    @property
    def incomplete_access_units(self) -> int:
        return len(self.access_units) - self.complete_access_units


@dataclass(frozen=True, slots=True)
class MediaArtifact:
    """A derivative media file linked to the immutable capture it came from.

    ``source_capture_sha256`` preserves the parent hash across the derivative
    chain, ``privacy`` records the sensitivity class and ``evidence_id`` is
    filled in when the artifact was registered with an evidence store.
    """

    path: str
    sha256: str
    size: int
    codec: Codec
    container: str
    source_capture_sha256: str
    privacy: PrivacyClass = PrivacyClass.SENSITIVE_MEDIA
    evidence_id: str = ""

    def __post_init__(self) -> None:
        if not self.path:
            raise ReconstructionError("artifact path must not be empty")
        object.__setattr__(self, "sha256", _require_sha256(self.sha256, "artifact sha256"))
        object.__setattr__(
            self,
            "source_capture_sha256",
            _require_sha256(self.source_capture_sha256, "source capture sha256"),
        )
        _require_int(self.size, "artifact size", minimum=0)
        if not self.container:
            raise ReconstructionError("artifact container must not be empty")

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "size": self.size,
            "codec": self.codec.value,
            "container": self.container,
            "source_capture_sha256": self.source_capture_sha256,
            "privacy": self.privacy.value,
            "evidence_id": self.evidence_id,
        }


@dataclass(frozen=True, slots=True)
class QualityReport:
    """The blueprint 05 section 7 quality/coverage verdict, field for field.

    ``to_dict`` emits exactly the required keys - source capture hash,
    association confidence, codec/payload evidence, time interval, packet
    coverage, missing packets, estimated affected frames, keyframe and audio
    availability, timestamp quality, reconstructed output hash and the four-value
    status - and nothing else, so a consumer can validate the shape.
    """

    source_capture_sha256: str
    association_confidence: str
    codec_evidence: tuple[str, ...] = ()
    time_interval: dict[str, float] | None = None
    packet_coverage: dict[str, Any] = field(default_factory=dict)
    missing_packets: int = 0
    estimated_affected_frames: int | None = None
    keyframe_availability: bool = False
    audio_availability: bool = False
    timestamp_quality: str = "unknown"
    reconstructed_output_sha256: str = ""
    status: str = "insufficient-data"

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "source_capture_sha256",
            _require_sha256(self.source_capture_sha256, "source capture sha256"),
        )
        object.__setattr__(
            self,
            "reconstructed_output_sha256",
            _require_sha256(
                self.reconstructed_output_sha256, "reconstructed output sha256", allow_empty=True
            ),
        )
        if self.status not in QUALITY_STATUSES:
            raise ReconstructionError(
                f"quality status must be one of {sorted(QUALITY_STATUSES)}, got {self.status!r}"
            )
        if not self.association_confidence:
            raise ReconstructionError("association_confidence must not be empty")
        if self.missing_packets < 0:
            raise ReconstructionError("missing_packets must be non-negative")
        if self.estimated_affected_frames is not None and self.estimated_affected_frames < 0:
            raise ReconstructionError("estimated_affected_frames must be non-negative")

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_capture_sha256": self.source_capture_sha256,
            "association_confidence": self.association_confidence,
            "codec_evidence": list(self.codec_evidence),
            "time_interval": dict(self.time_interval) if self.time_interval is not None else None,
            "packet_coverage": dict(self.packet_coverage),
            "missing_packets": self.missing_packets,
            "estimated_affected_frames": self.estimated_affected_frames,
            "keyframe_availability": self.keyframe_availability,
            "audio_availability": self.audio_availability,
            "timestamp_quality": self.timestamp_quality,
            "reconstructed_output_sha256": self.reconstructed_output_sha256,
            "status": self.status,
        }


@dataclass(slots=True)
class ReconstructionReport:
    """The honest verdict for one reconstructed media stream.

    The report never claims more than the capture supports: ``state`` is
    derived from packet coverage and access-unit completeness, and ``reasons``/
    ``limitations`` explain every downgrade.  ``quality`` is the compact
    blueprint 05 section 7 summary when the pipeline produced one.
    """

    stream_id: str
    capture_id: str
    capture_sha256: str
    source_capture: str
    codec: Codec = Codec.UNKNOWN
    state: ReconstructionState = ReconstructionState.ELIGIBLE
    payload_type: int | None = None
    clock_rate: int = 0
    packets_observed: int = 0
    packets_expected: int | None = None
    packets_used: int = 0
    coverage: float = 0.0
    gaps: tuple[SequenceGap, ...] = ()
    duplicates: int = 0
    reordered: int = 0
    sequence_restarts: int = 0
    timestamp_discontinuities: tuple[TimestampDiscontinuity, ...] = ()
    access_units: int = 0
    complete_access_units: int = 0
    artifacts: tuple[MediaArtifact, ...] = ()
    artifact_sha256: str = ""
    reasons: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    quality: QualityReport | None = None

    def __post_init__(self) -> None:
        if not self.stream_id:
            raise ReconstructionError("stream_id must not be empty")
        object.__setattr__(self, "capture_sha256", _require_sha256(self.capture_sha256, "capture sha256"))
        object.__setattr__(self, "artifact_sha256", _require_sha256(
            self.artifact_sha256, "artifact sha256", allow_empty=True
        ))
        if self.packets_observed < 0 or self.packets_used < 0:
            raise ReconstructionError("packet counters must be non-negative")
        if not 0.0 <= self.coverage <= 1.0:
            raise ReconstructionError("coverage must be within 0..1")

    @property
    def missing_packets(self) -> int:
        return sum(gap.missing for gap in self.gaps)

    def to_dict(self) -> dict[str, Any]:
        return {
            "stream_id": self.stream_id,
            "capture_id": self.capture_id,
            "capture_sha256": self.capture_sha256,
            "source_capture": self.source_capture,
            "codec": self.codec.value,
            "state": self.state.value,
            "payload_type": self.payload_type,
            "clock_rate": self.clock_rate,
            "packets": {
                "observed": self.packets_observed,
                "expected": self.packets_expected,
                "used": self.packets_used,
                "missing": self.missing_packets,
                "coverage": round(self.coverage, 6),
            },
            "gaps": [gap.to_dict() for gap in self.gaps],
            "duplicates": self.duplicates,
            "reordered": self.reordered,
            "sequence_restarts": self.sequence_restarts,
            "timestamp_discontinuities": [
                item.to_dict() for item in self.timestamp_discontinuities
            ],
            "access_units": self.access_units,
            "complete_access_units": self.complete_access_units,
            "artifacts": [artifact.to_dict() for artifact in self.artifacts],
            "artifact_sha256": self.artifact_sha256,
            "reasons": list(self.reasons),
            "limitations": list(self.limitations),
            "quality": self.quality.to_dict() if self.quality is not None else None,
        }


def content_artifact(
    *,
    path: str,
    data: bytes,
    codec: Codec,
    container: str,
    source_capture_sha256: str,
    privacy: PrivacyClass = PrivacyClass.SENSITIVE_MEDIA,
) -> MediaArtifact:
    """Build a :class:`MediaArtifact` from the bytes that were just written."""
    return MediaArtifact(
        path=path,
        sha256=hashlib.sha256(data).hexdigest(),
        size=len(data),
        codec=codec,
        container=container,
        source_capture_sha256=source_capture_sha256,
        privacy=privacy,
    )
