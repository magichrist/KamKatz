"""Flow, packet-reference and stream models shared by the traffic pipeline.

Every model is import-safe and I/O-free.  Packet references carry the capture
index and timestamp so downstream protocol observations, media stream records
and findings can always point back to the exact frame they were derived from.
"""

from __future__ import annotations

import ipaddress
import math
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

__all__ = [
    "ByteRange",
    "Endpoint",
    "Flow",
    "FlowDirection",
    "FlowKey",
    "PacketRef",
    "ReassemblyError",
    "StreamDirection",
    "StreamSegment",
    "TcpStream",
    "transport_name",
]

#: IANA transport protocol names used in labels and reports.
_TRANSPORT_NAMES = {
    1: "icmp",
    6: "tcp",
    17: "udp",
    58: "icmpv6",
}


class ReassemblyError(Exception):
    """A TCP stream could not be reassembled within the configured bounds."""


class FlowDirection(str, Enum):
    """Direction of one packet relative to its normalized :class:`FlowKey`."""

    FORWARD = "forward"
    REVERSE = "reverse"
    UNKNOWN = "unknown"


def transport_name(number: int) -> str:
    """Human-readable name for an IP protocol number."""
    return _TRANSPORT_NAMES.get(int(number), f"ip-{int(number)}")


def _normalize_address(value: str) -> str:
    text = str(value).strip()
    try:
        return ipaddress.ip_address(text).compressed
    except ValueError:
        return text


@dataclass(frozen=True, slots=True)
class PacketRef:
    """Reference to one captured packet: zero-based index plus timestamp."""

    index: int
    timestamp: float

    def __post_init__(self) -> None:
        if isinstance(self.index, bool) or not isinstance(self.index, int) or self.index < 0:
            raise ValueError("packet index must be a non-negative integer")
        if not math.isfinite(self.timestamp):
            raise ValueError("packet timestamp must be finite")

    def to_dict(self) -> dict[str, Any]:
        return {"index": self.index, "timestamp": self.timestamp}


@dataclass(frozen=True, slots=True)
class Endpoint:
    """One address/port pair; addresses are normalized when they parse as IPs."""

    address: str
    port: int = 0

    def __post_init__(self) -> None:
        if isinstance(self.port, bool) or not isinstance(self.port, int) or not 0 <= self.port <= 65535:
            raise ValueError("endpoint port must be an integer in 0..65535")
        object.__setattr__(self, "address", _normalize_address(self.address))

    @property
    def sort_key(self) -> tuple[int, int, str, int]:
        """Deterministic ordering key (IP family, packed address, text, port)."""
        try:
            parsed = ipaddress.ip_address(self.address)
        except ValueError:
            return (9, 0, self.address, self.port)
        return (parsed.version, int(parsed), str(parsed), self.port)

    def to_dict(self) -> dict[str, Any]:
        return {"address": self.address, "port": self.port}

    def __str__(self) -> str:
        return f"{self.address}:{self.port}" if self.port else self.address


@dataclass(frozen=True, slots=True)
class FlowKey:
    """Normalized bidirectional conversation key.

    The endpoint pair is sorted so both directions of one conversation map to
    the same key; the original direction is recovered by comparing a packet's
    source endpoint with :attr:`endpoint_a`.
    """

    endpoint_a: Endpoint
    endpoint_b: Endpoint
    transport: int
    vlan: int | None = None

    def __post_init__(self) -> None:
        if self.endpoint_b.sort_key < self.endpoint_a.sort_key:
            first, second = self.endpoint_a, self.endpoint_b
            object.__setattr__(self, "endpoint_a", second)
            object.__setattr__(self, "endpoint_b", first)
        if isinstance(self.vlan, int) and not 0 <= self.vlan <= 4095:
            raise ValueError("VLAN id must be in 0..4095")

    @property
    def protocol_name(self) -> str:
        return transport_name(self.transport)

    @property
    def label(self) -> str:
        vlan = f" vlan{self.vlan}" if self.vlan is not None else ""
        return f"{self.endpoint_a} <-> {self.endpoint_b} {self.protocol_name}{vlan}"

    def direction_of(self, source: Endpoint) -> FlowDirection:
        if source == self.endpoint_a:
            return FlowDirection.FORWARD
        if source == self.endpoint_b:
            return FlowDirection.REVERSE
        return FlowDirection.UNKNOWN

    def matches(self, endpoints: tuple[Endpoint, ...]) -> bool:
        """True when every selector matches at least one side of this flow."""
        sides = (self.endpoint_a, self.endpoint_b)
        for selector in endpoints:
            if not any(
                side.address == selector.address and (selector.port == 0 or side.port == selector.port)
                for side in sides
            ):
                return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint_a": self.endpoint_a.to_dict(),
            "endpoint_b": self.endpoint_b.to_dict(),
            "transport": self.transport,
            "protocol": self.protocol_name,
            "vlan": self.vlan,
        }


@dataclass(slots=True)
class Flow:
    """Aggregated counters for one bidirectional conversation."""

    key: FlowKey
    first_packet: PacketRef
    last_packet: PacketRef
    forward_packets: int = 0
    reverse_packets: int = 0
    forward_bytes: int = 0
    reverse_bytes: int = 0
    reassembly: dict[str, Any] | None = None

    @property
    def packet_count(self) -> int:
        return self.forward_packets + self.reverse_packets

    @property
    def byte_count(self) -> int:
        return self.forward_bytes + self.reverse_bytes

    @property
    def first_timestamp(self) -> float:
        return self.first_packet.timestamp

    @property
    def last_timestamp(self) -> float:
        return self.last_packet.timestamp

    @property
    def duration(self) -> float:
        return max(0.0, self.last_timestamp - self.first_timestamp)

    def direction_counts(self) -> dict[str, int]:
        return {
            FlowDirection.FORWARD.value: self.forward_packets,
            FlowDirection.REVERSE.value: self.reverse_packets,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "flow": self.key.to_dict(),
            "first_timestamp": self.first_timestamp,
            "last_timestamp": self.last_timestamp,
            "duration": round(self.duration, 6),
            "packets": self.packet_count,
            "bytes": self.byte_count,
            "directions": self.direction_counts(),
            "reassembly": self.reassembly,
        }


@dataclass(slots=True)
class ByteRange:
    """A missing byte range inside a reassembled stream, with packet evidence."""

    start: int
    end: int
    packet_refs: list[PacketRef] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.start < 0 or self.end < self.start:
            raise ValueError("byte range must satisfy 0 <= start <= end")

    @property
    def length(self) -> int:
        return self.end - self.start

    def to_dict(self) -> dict[str, Any]:
        return {
            "start": self.start,
            "end": self.end,
            "length": self.length,
            "packets": [ref.to_dict() for ref in self.packet_refs],
        }


@dataclass(frozen=True, slots=True)
class StreamSegment:
    """One contiguous run of reassembled bytes at a stream offset."""

    offset: int
    data: bytes
    packet_refs: tuple[PacketRef, ...] = ()

    @property
    def end(self) -> int:
        return self.offset + len(self.data)

    def to_dict(self) -> dict[str, Any]:
        return {
            "offset": self.offset,
            "length": len(self.data),
            "packets": [ref.to_dict() for ref in self.packet_refs],
        }


@dataclass(slots=True)
class StreamDirection:
    """Reassembly state and results for one direction of a TCP conversation."""

    data: bytes = b""
    segments: list[StreamSegment] = field(default_factory=list)
    gaps: list[ByteRange] = field(default_factory=list)
    retransmissions: int = 0
    out_of_order: int = 0
    midstream_start: bool = False
    truncated: bool = False
    segments_seen: int = 0
    first_packet: PacketRef | None = None
    last_packet: PacketRef | None = None

    @property
    def bytes_reassembled(self) -> int:
        return sum(len(segment.data) for segment in self.segments)

    @property
    def complete(self) -> bool:
        return not self.gaps and not self.truncated

    def contiguous_segments(self) -> list[StreamSegment]:
        """Segments safe to parse individually (never across a gap)."""
        return list(self.segments)

    def to_dict(self) -> dict[str, Any]:
        return {
            "bytes": self.bytes_reassembled,
            "segments": len(self.segments),
            "segments_seen": self.segments_seen,
            "gaps": [gap.to_dict() for gap in self.gaps],
            "retransmissions": self.retransmissions,
            "out_of_order": self.out_of_order,
            "midstream_start": self.midstream_start,
            "truncated": self.truncated,
            "complete": self.complete,
            "first_packet": None if self.first_packet is None else self.first_packet.to_dict(),
            "last_packet": None if self.last_packet is None else self.last_packet.to_dict(),
        }


@dataclass(slots=True)
class TcpStream:
    """Both reassembly directions of one TCP flow."""

    flow: FlowKey
    directions: dict[FlowDirection, StreamDirection] = field(default_factory=dict)

    def direction(self, direction: FlowDirection) -> StreamDirection:
        return self.directions.setdefault(direction, StreamDirection())

    @property
    def midstream_start(self) -> bool:
        return any(item.midstream_start for item in self.directions.values())

    @property
    def truncated(self) -> bool:
        return any(item.truncated for item in self.directions.values())

    @property
    def retransmissions(self) -> int:
        return sum(item.retransmissions for item in self.directions.values())

    @property
    def out_of_order(self) -> int:
        return sum(item.out_of_order for item in self.directions.values())

    def data_for(self, direction: FlowDirection) -> bytes:
        item = self.directions.get(direction)
        return item.data if item is not None else b""

    def gaps_for(self, direction: FlowDirection) -> list[ByteRange]:
        item = self.directions.get(direction)
        return list(item.gaps) if item is not None else []

    def to_dict(self) -> dict[str, Any]:
        return {
            "flow": self.flow.to_dict(),
            "midstream_start": self.midstream_start,
            "truncated": self.truncated,
            "retransmissions": self.retransmissions,
            "out_of_order": self.out_of_order,
            "directions": {
                direction.value: state.to_dict()
                for direction, state in sorted(self.directions.items(), key=lambda pair: pair[0].value)
            },
        }
