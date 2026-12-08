"""RTP stream selection and sequence-aware ordering.

This module turns the RTP observations of a capture into an honest packet
stream for one :class:`~kamkatz.network.analysis.models.MediaStreamRecord`:

* packets are matched to the stream by endpoint pair, SSRC and payload type
  (UDP RTP as well as RTSP-interleaved RTP over TCP),
* the 16-bit RTP sequence space is unwrapped before ordering so a stream that
  crosses 65535 is not mistaken for a huge gap,
* duplicates are removed but kept in the result, reordering is counted and
  every missing sequence range becomes a :class:`SequenceGap` with the packet
  references on both sides - no packet is ever dropped silently,
* RTP timestamps that move backwards are recorded as discontinuities.

Header parsing itself is reused from :mod:`kamkatz.recon.rtp_rtcp`; this
module only strips the header extension and padding that the generic parser
leaves attached to the payload.
"""

from __future__ import annotations

import itertools
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from kamkatz.network.analysis.models import MediaStreamRecord, MediaTransport
from kamkatz.network.capture.pcapng import PcapReader
from kamkatz.network.flows.decoder import decode_frame
from kamkatz.network.flows.models import Endpoint, PacketRef
from kamkatz.network.flows.tcp import TcpReassembler
from kamkatz.recon.rtp_rtcp import parse_rtp_packet

from .models import (
    Codec,
    ReconstructionError,
    RtpPacket,
    SequenceGap,
    StreamSelectionError,
    TimestampDiscontinuity,
)

__all__ = [
    "INTERLEAVED_MAGIC",
    "OrderedRtpStream",
    "codec_from_media",
    "extract_rtp_packets",
    "group_rtp_packets",
    "order_rtp_packets",
    "parse_rtp_datagram",
    "select_stream",
    "stream_matches_packet",
]

_SEQUENCE_MODULUS = 0x10000
_TIMESTAMP_MASK = 0xFFFFFFFF
_RTCP_PAYLOAD_TYPES = range(192, 224)
#: RFC 3550 A.1: larger forward jumps start a new sequence epoch instead of a gap.
_MAX_DROPOUT = 3000
#: RFC 3550 A.1: backwards jumps smaller than this are reordering, not a restart.
_MAX_MISORDER = 100
#: RTSP interleaved frame magic (``$<channel><u16 length>``).
INTERLEAVED_MAGIC = 0x24


@dataclass(slots=True)
class OrderedRtpStream:
    """Unique RTP packets in sequence order plus the damage found on the way."""

    packets: tuple[RtpPacket, ...] = ()
    duplicates: tuple[RtpPacket, ...] = ()
    first_sequence: int | None = None
    last_sequence: int | None = None
    expected_packets: int = 0
    reordered: int = 0
    sequence_restarts: int = 0
    gaps: tuple[SequenceGap, ...] = ()
    timestamp_discontinuities: tuple[TimestampDiscontinuity, ...] = ()

    @property
    def coverage(self) -> float:
        """Fraction of the observed sequence range that was actually captured."""
        if self.expected_packets <= 0:
            return 0.0
        return min(1.0, len(self.packets) / self.expected_packets)

    @property
    def missing_packets(self) -> int:
        return sum(gap.missing for gap in self.gaps)


def group_rtp_packets(
    packets: Iterable[RtpPacket],
) -> dict[tuple[int, int], tuple[RtpPacket, ...]]:
    """Group packets by ``(SSRC, payload type)`` in deterministic key order.

    One RTP flow can multiplex several sources or codecs; grouping keeps their
    sequence spaces and timestamps from being interleaved before ordering.
    """
    groups: dict[tuple[int, int], list[RtpPacket]] = {}
    for packet in packets:
        groups.setdefault((packet.ssrc, packet.payload_type), []).append(packet)
    return {key: tuple(groups[key]) for key in sorted(groups)}


def _signed_timestamp(value: int, base: int) -> int:
    """Signed 32-bit difference (wrap-aware)."""
    diff = (value - base) & _TIMESTAMP_MASK
    return diff - 0x100000000 if diff >= 0x80000000 else diff


def order_rtp_packets(packets: Iterable[RtpPacket]) -> OrderedRtpStream:
    """Order RTP packets by unwrapped sequence number.

    Arrival order is the order packets are supplied in (normally the capture
    order).  Every input packet ends up either in ``packets`` (unique,
    sequence order) or in ``duplicates``.
    """
    arrivals = sorted(packets, key=lambda item: item.packet.index)
    if not arrivals:
        return OrderedRtpStream()
    extended: list[tuple[int, RtpPacket]] = []
    duplicates: list[RtpPacket] = []
    highest: int | None = None
    last_extended: int | None = None
    last_packet: RtpPacket | None = None
    seen: set[int] = set()
    reordered = 0
    restarts = 0
    for packet in arrivals:
        if highest is None or last_packet is None or last_extended is None:
            value = packet.sequence
        else:
            offset = (packet.sequence - last_packet.sequence) & 0xFFFF
            if offset == 0:
                # Same wire sequence: a retransmission when the timestamp agrees,
                # otherwise the stream wrapped the whole 16-bit space.
                value = (
                    last_extended
                    if packet.timestamp == last_packet.timestamp
                    else last_extended + _SEQUENCE_MODULUS
                )
            else:
                # Shortest signed distance from the last packet, then re-based
                # on its extended value - not on the highest value seen, which
                # would corrupt the sequence space after an out-of-order packet.
                signed = offset if offset < 0x8000 else offset - _SEQUENCE_MODULUS
                value = last_extended + signed
                if signed > _MAX_DROPOUT or -signed > _MAX_MISORDER:
                    # RFC 3550: implausible jump - the sender restarted.  Number
                    # the new epoch right after the highest value so a restart is
                    # not reported as thousands of missing packets.
                    restarts += 1
                    value = highest + 1
        if value in seen:
            duplicates.append(packet)
            continue
        if highest is not None and value < highest:
            reordered += 1
        seen.add(value)
        highest = value if highest is None else max(highest, value)
        last_extended = value
        last_packet = packet
        extended.append((value, packet))
    ordered = sorted(extended, key=lambda item: item[0])
    unique = ordered
    gaps = tuple(
        SequenceGap(
            start_sequence=previous_value + 1,
            end_sequence=value - 1,
            missing=value - previous_value - 1,
            before=previous.packet,
            after=current.packet,
        )
        for (previous_value, previous), (value, current) in itertools.pairwise(unique)
        if value - previous_value > 1
    )
    discontinuities: list[TimestampDiscontinuity] = []
    for (_, previous), (_, current) in itertools.pairwise(unique):
        delta = _signed_timestamp(current.timestamp, previous.timestamp)
        if delta < 0:
            discontinuities.append(
                TimestampDiscontinuity(
                    previous=previous.packet,
                    current=current.packet,
                    previous_timestamp=previous.timestamp,
                    current_timestamp=current.timestamp,
                    delta=delta,
                )
            )
    return OrderedRtpStream(
        packets=tuple(packet for _, packet in unique),
        duplicates=tuple(duplicates),
        first_sequence=ordered[0][0],
        last_sequence=ordered[-1][0],
        expected_packets=ordered[-1][0] - ordered[0][0] + 1,
        reordered=reordered,
        sequence_restarts=restarts,
        gaps=gaps,
        timestamp_discontinuities=tuple(discontinuities),
    )


def parse_rtp_datagram(data: bytes, packet: PacketRef) -> RtpPacket | None:
    """Parse one RTP datagram into an :class:`RtpPacket`.

    Returns ``None`` for RTCP (payload types 192-223), non-RTP data and
    datagrams whose header extension is truncated.  Padding is removed.
    """
    parsed = parse_rtp_packet(data)
    if parsed is None or parsed.payload_type in _RTCP_PAYLOAD_TYPES:
        return None
    payload = parsed.payload
    if parsed.extension:
        if len(payload) < 4:
            return None
        extension_length = int.from_bytes(payload[2:4], "big") * 4
        if 4 + extension_length > len(payload):
            return None
        payload = payload[4 + extension_length :]
    if parsed.padding and payload:
        padding = payload[-1]
        if 0 < padding <= len(payload):
            payload = payload[:-padding]
    return RtpPacket(
        packet=packet,
        sequence=parsed.sequence,
        timestamp=parsed.timestamp,
        marker=parsed.marker,
        payload_type=parsed.payload_type,
        ssrc=parsed.ssrc,
        payload=payload,
    )


def codec_from_media(stream: MediaStreamRecord) -> Codec:
    """Map a media stream record's codec name onto the reconstruction codec."""
    name = (stream.codec or "").strip().upper()
    if name in ("H264", "H.264", "AVC"):
        return Codec.H264
    if name in ("H265", "H.265", "HEVC"):
        return Codec.H265
    if name in ("MJPEG", "JPEG"):
        return Codec.MJPEG
    return Codec.UNKNOWN


def _endpoint_matches(expected: Endpoint, actual: Endpoint) -> bool:
    return expected.address == actual.address and (expected.port == 0 or expected.port == actual.port)


def _pair_matches(
    expected_source: Endpoint,
    expected_destination: Endpoint,
    source: Endpoint,
    destination: Endpoint,
) -> bool:
    forward = _endpoint_matches(expected_source, source) and _endpoint_matches(
        expected_destination, destination
    )
    reverse = _endpoint_matches(expected_source, destination) and _endpoint_matches(
        expected_destination, source
    )
    return forward or reverse


def stream_matches_packet(
    stream: MediaStreamRecord, packet: RtpPacket, *, source: Endpoint, destination: Endpoint
) -> bool:
    """True when one RTP packet belongs to ``stream``.

    The endpoint pair is required; SSRC and payload type narrow the match when
    the stream record carries them (a port pair can multiplex several SSRCs).
    """
    if not _pair_matches(stream.source, stream.destination, source, destination):
        return False
    if stream.ssrc is not None and packet.ssrc != stream.ssrc:
        return False
    return stream.payload_type is None or packet.payload_type == stream.payload_type


def select_stream(streams: list[MediaStreamRecord], stream_id: str | None) -> MediaStreamRecord:
    """Pick one media stream by id, or the first stream carrying packets."""
    if stream_id is not None:
        for stream in streams:
            if stream.stream_id == stream_id:
                return stream
        known = ", ".join(sorted(item.stream_id for item in streams)) or "none"
        raise StreamSelectionError(
            f"capture has no media stream {stream_id!r} (known: {known})"
        )
    for stream in streams:
        if stream.packets > 0:
            return stream
    raise StreamSelectionError("capture contains no RTP media stream with packets")


def _iter_interleaved_frames(data: bytes) -> Iterator[tuple[int, bytes]]:
    """Yield ``(channel, payload)`` for RTSP ``$`` interleaved frames in ``data``."""
    offset = 0
    while offset + 4 <= len(data):
        if data[offset] != INTERLEAVED_MAGIC:
            offset += 1
            continue
        channel = data[offset + 1]
        length = int.from_bytes(data[offset + 2 : offset + 4], "big")
        if length == 0 or offset + 4 + length > len(data):
            offset += 1
            continue
        yield channel, data[offset + 4 : offset + 4 + length]
        offset += 4 + length


def _udp_rtp(capture: Path, stream: MediaStreamRecord) -> list[RtpPacket]:
    collected: list[RtpPacket] = []
    for record in PcapReader(capture):
        frame = decode_frame(record)
        source, destination = frame.source, frame.destination
        if frame.udp is None or source is None or destination is None:
            continue
        if not _pair_matches(stream.source, stream.destination, source, destination):
            continue
        packet = parse_rtp_datagram(frame.payload, frame.packet)
        if packet is not None and stream_matches_packet(
            stream, packet, source=source, destination=destination
        ):
            collected.append(packet)
    return collected


def _interleaved_rtp(capture: Path, stream: MediaStreamRecord) -> list[RtpPacket]:
    reassembler = TcpReassembler()
    for record in PcapReader(capture):
        reassembler.feed(decode_frame(record))
    collected: list[RtpPacket] = []
    for key, tcp_stream in sorted(
        reassembler.streams().items(),
        key=lambda pair: (pair[0].endpoint_a.sort_key, pair[0].endpoint_b.sort_key),
    ):
        if not _pair_matches(
            stream.source, stream.destination, key.endpoint_a, key.endpoint_b
        ):
            continue
        for direction in sorted(tcp_stream.directions, key=lambda item: item.value):
            for segment in tcp_stream.directions[direction].segments:
                refs = segment.packet_refs
                if not refs:
                    continue
                # A frame may span segments; the first segment's packet is the
                # conservative evidence link for the bytes inside this segment.
                ref = refs[0]
                for _channel, payload in _iter_interleaved_frames(segment.data):
                    packet = parse_rtp_datagram(payload, ref)
                    if packet is None:
                        continue
                    if stream.ssrc is not None and packet.ssrc != stream.ssrc:
                        continue
                    if stream.payload_type is not None and (
                        packet.payload_type != stream.payload_type
                    ):
                        continue
                    collected.append(packet)
    collected.sort(key=lambda item: item.packet.index)
    return collected


def extract_rtp_packets(capture: str | Path, stream: MediaStreamRecord) -> list[RtpPacket]:
    """Extract the RTP packets of ``stream`` from a capture file.

    UDP RTP is read straight from the datagrams; RTSP-interleaved RTP is taken
    from the reassembled TCP conversation (segments are never parsed across a
    reassembly gap).
    """
    if stream.transport is MediaTransport.RTSP_INTERLEAVED:
        return _interleaved_rtp(Path(capture), stream)
    if stream.transport is MediaTransport.UDP_RTP:
        return _udp_rtp(Path(capture), stream)
    raise ReconstructionError(f"unsupported media transport {stream.transport!r}")
