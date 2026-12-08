"""Deterministic RTP stream simulator with loss, reordering and duplicates.

The simulator produces the *arrival order* a capture would see, so the real
ordering code (:func:`kamkatz.network.reconstruction.rtp.order_rtp_packets`) and
the real header classifier (:func:`kamkatz.recon.rtp_rtcp.classify_stream`) can
be exercised on damaged streams without a socket, a capture file or a clock.

All offsets are 0-based packet offsets in the canonical (sent) stream.  Lists
are bounded by ``MAX_PACKETS`` and every derived value is deterministic.
"""

from __future__ import annotations

from dataclasses import dataclass

from kamkatz.network.flows.models import PacketRef
from kamkatz.network.reconstruction.models import RtpPacket as ReconstructionRtpPacket
from kamkatz.recon.rtp_rtcp import RTPPacket, parse_rtp_packet

from .cctv_packets import rtp_h264_packet

MAX_PACKETS = 4096
SEQUENCE_MODULUS = 0x10000

__all__ = ["MAX_PACKETS", "RTPArrival", "RTPStreamSimulator"]


@dataclass(frozen=True, slots=True)
class RTPArrival:
    """One RTP packet in arrival order."""

    sequence: int
    timestamp: int
    ssrc: int
    payload_type: int
    marker: bool
    payload: bytes
    offset: int
    arrival_index: int

    def datagram(self) -> bytes:
        """Wire bytes for this packet (reuses the known-good RTP builder)."""
        return rtp_h264_packet(
            sequence=self.sequence,
            timestamp=self.timestamp,
            ssrc=self.ssrc,
            payload_type=self.payload_type,
            marker=self.marker,
            payload=self.payload,
        )


@dataclass
class RTPStreamSimulator:
    """A damaged RTP stream described declaratively.

    ``lost`` offsets never arrive; ``reordered`` offsets are swapped with their
    successor; ``duplicated`` offsets arrive twice.  ``ssrc_switch_at`` changes
    the SSRC from that offset onwards (to exercise stability detection).
    """

    count: int = 12
    start_sequence: int = 100
    ssrc: int = 0x11223344
    payload_type: int = 96
    timestamp_step: int = 3000
    lost: tuple[int, ...] = ()
    reordered: tuple[int, ...] = ()
    duplicated: tuple[int, ...] = ()
    ssrc_switch_at: int | None = None
    marker_every: int = 4

    def __post_init__(self) -> None:
        self.count = max(0, min(int(self.count), MAX_PACKETS))
        valid = range(self.count)
        self.lost = tuple(sorted({offset for offset in self.lost if offset in valid}))
        self.reordered = tuple(sorted({offset for offset in self.reordered if offset in valid}))
        self.duplicated = tuple(
            sorted({offset for offset in self.duplicated if offset in valid})
        )

    # ------------------------------------------------------------------ stream shape
    def canonical_offsets(self) -> list[int]:
        """Offsets that were actually sent (everything except the lost ones)."""
        lost = set(self.lost)
        return [offset for offset in range(self.count) if offset not in lost]

    def sequence_for(self, offset: int) -> int:
        return (self.start_sequence + offset) % SEQUENCE_MODULUS

    def timestamp_for(self, offset: int) -> int:
        return (offset * self.timestamp_step) & 0xFFFFFFFF

    def ssrc_for(self, offset: int) -> int:
        if self.ssrc_switch_at is not None and offset >= self.ssrc_switch_at:
            return (self.ssrc ^ 0xFFFFFFFF) & 0xFFFFFFFF
        return self.ssrc

    def payload_for(self, offset: int) -> bytes:
        return bytes([offset & 0xFF]) * 4

    # ------------------------------------------------------------------ arrival order
    def arrivals(self) -> list[RTPArrival]:
        """Packets in arrival order after loss, reordering and duplication."""
        offsets = self.canonical_offsets()
        # 1. reorder: swap each requested offset with its successor.
        for offset in self.reordered:
            try:
                index = offsets.index(offset)
            except ValueError:
                continue
            if index + 1 < len(offsets):
                offsets[index], offsets[index + 1] = offsets[index + 1], offsets[index]
        # 2. duplicate: insert a copy directly after each requested offset.
        duplicated = set(self.duplicated)
        expanded: list[int] = []
        for offset in offsets:
            expanded.append(offset)
            if offset in duplicated:
                expanded.append(offset)
        return [
            RTPArrival(
                sequence=self.sequence_for(offset),
                timestamp=self.timestamp_for(offset),
                ssrc=self.ssrc_for(offset),
                payload_type=self.payload_type,
                marker=(offset % self.marker_every == self.marker_every - 1),
                payload=self.payload_for(offset),
                offset=offset,
                arrival_index=index,
            )
            for index, offset in enumerate(expanded)
        ]

    def arrival_sequences(self) -> list[int]:
        return [arrival.sequence for arrival in self.arrivals()]

    def datagrams(self) -> list[bytes]:
        return [arrival.datagram() for arrival in self.arrivals()]

    # ------------------------------------------------------------------ consumers
    def reconstruction_packets(self) -> list[ReconstructionRtpPacket]:
        """Packets for the real RTP ordering/reconstruction code."""
        return [
            ReconstructionRtpPacket(
                packet=PacketRef(index=arrival.arrival_index, timestamp=float(arrival.arrival_index)),
                sequence=arrival.sequence,
                timestamp=arrival.timestamp,
                marker=arrival.marker,
                payload_type=arrival.payload_type,
                ssrc=arrival.ssrc,
                payload=arrival.payload,
            )
            for arrival in self.arrivals()
        ]

    def parsed_packets(self) -> list[RTPPacket]:
        """Header-parsed packets for :func:`classify_stream`."""
        parsed: list[RTPPacket] = []
        for datagram in self.datagrams():
            packet = parse_rtp_packet(datagram)
            if packet is not None:
                parsed.append(packet)
        return parsed

    # ------------------------------------------------------------------ expectations
    def expected_unique(self) -> int:
        return len(self.canonical_offsets())

    def expected_duplicates(self) -> int:
        lost = set(self.lost)
        return len([offset for offset in self.duplicated if offset not in lost])

    def expected_missing(self) -> int:
        """Sequence numbers missing between the first and last delivered packet."""
        delivered = self.canonical_offsets()
        if len(delivered) < 2:
            return 0
        return (delivered[-1] - delivered[0] + 1) - len(delivered)
