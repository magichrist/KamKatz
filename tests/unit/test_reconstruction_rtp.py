"""Code-only tests for RTP stream selection and sequence-aware ordering."""

from __future__ import annotations

import struct

import pytest

from kamkatz.network.analysis.models import MediaStreamRecord, MediaTransport
from kamkatz.network.flows.models import Endpoint, PacketRef
from kamkatz.network.reconstruction.models import Codec, RtpPacket, StreamSelectionError
from kamkatz.network.reconstruction.rtp import (
    codec_from_media,
    order_rtp_packets,
    parse_rtp_datagram,
    select_stream,
)

CAMERA = "192.168.1.10"
CLIENT = "192.168.1.50"


def _packet(
    index: int,
    sequence: int,
    timestamp: int = 0,
    *,
    marker: bool = False,
    payload: bytes = b"x",
    ssrc: int = 1,
    payload_type: int = 96,
) -> RtpPacket:
    return RtpPacket(
        packet=PacketRef(index=index, timestamp=float(index)),
        sequence=sequence,
        timestamp=timestamp,
        marker=marker,
        payload_type=payload_type,
        ssrc=ssrc,
        payload=payload,
    )


def _stream(**overrides) -> MediaStreamRecord:
    values: dict[str, object] = {
        "stream_id": "stream-test",
        "capture_id": "cap-test",
        "asset_id": CAMERA,
        "source": Endpoint(CAMERA, 50000),
        "destination": Endpoint(CLIENT, 40000),
        "transport": MediaTransport.UDP_RTP,
        "ssrc": 0xAAAA,
        "payload_type": 96,
        "packets": 4,
    }
    values.update(overrides)
    return MediaStreamRecord(**values)  # type: ignore[arg-type]


def _rtp_bytes(
    sequence: int,
    timestamp: int,
    ssrc: int,
    payload_type: int = 96,
    *,
    marker: bool = False,
    payload: bytes = b"",
    extension: bytes | None = None,
    padding: bytes = b"",
) -> bytes:
    first = 0x80 | (0x20 if padding else 0) | (0x10 if extension is not None else 0)
    second = (0x80 if marker else 0) | (payload_type & 0x7F)
    header = bytes([first, second]) + struct.pack("!HII", sequence, timestamp, ssrc)
    ext = b""
    if extension is not None:
        ext = struct.pack("!HH", 0xBEDE, len(extension) // 4) + extension
    return header + ext + payload + padding


# ------------------------------------------------------------------ ordering


def test_sequence_wrap_is_unwrapped():
    ordered = order_rtp_packets(
        [_packet(0, 65534), _packet(1, 65535), _packet(2, 0), _packet(3, 1)]
    )
    assert [packet.sequence for packet in ordered.packets] == [65534, 65535, 0, 1]
    assert ordered.gaps == ()
    assert ordered.expected_packets == 4
    assert ordered.coverage == 1.0


def test_duplicates_are_removed_but_kept():
    packets = [_packet(0, 10), _packet(1, 11), _packet(2, 11), _packet(3, 12)]
    ordered = order_rtp_packets(packets)
    assert [packet.sequence for packet in ordered.packets] == [10, 11, 12]
    assert len(ordered.duplicates) == 1
    assert ordered.duplicates[0].packet.index == 2
    assert len(ordered.packets) + len(ordered.duplicates) == len(packets)


def test_gap_records_packet_refs():
    ordered = order_rtp_packets([_packet(5, 100), _packet(6, 101), _packet(7, 105)])
    assert len(ordered.gaps) == 1
    gap = ordered.gaps[0]
    assert (gap.start_sequence, gap.end_sequence, gap.missing) == (102, 104, 3)
    assert gap.before.index == 6
    assert gap.after.index == 7
    assert ordered.missing_packets == 3
    assert ordered.coverage == pytest.approx(3 / 6)


def test_reordering_is_counted_and_restored():
    ordered = order_rtp_packets([_packet(0, 1), _packet(1, 3), _packet(2, 2)])
    assert [packet.sequence for packet in ordered.packets] == [1, 2, 3]
    assert ordered.reordered == 1
    assert ordered.gaps == ()


def test_sequence_restart_is_not_a_huge_gap():
    ordered = order_rtp_packets(
        [_packet(0, 1), _packet(1, 2), _packet(2, 65000), _packet(3, 65001)]
    )
    assert ordered.sequence_restarts == 1
    assert ordered.gaps == ()
    assert ordered.expected_packets == 4


def test_timestamp_discontinuity_detected():
    ordered = order_rtp_packets(
        [_packet(0, 1, 100), _packet(1, 2, 200), _packet(2, 3, 150)]
    )
    assert len(ordered.timestamp_discontinuities) == 1
    discontinuity = ordered.timestamp_discontinuities[0]
    assert discontinuity.delta == -50
    assert discontinuity.previous.index == 1
    assert discontinuity.current.index == 2


def test_shared_timestamp_is_not_a_discontinuity():
    ordered = order_rtp_packets([_packet(0, 1, 100), _packet(1, 2, 100)])
    assert ordered.timestamp_discontinuities == ()


def test_empty_input():
    ordered = order_rtp_packets([])
    assert ordered.packets == ()
    assert ordered.expected_packets == 0
    assert ordered.coverage == 0.0


# ------------------------------------------------------------------ datagram parsing


def test_parse_rtp_datagram_strips_extension_and_padding():
    ref = PacketRef(index=3, timestamp=1.5)
    raw = _rtp_bytes(
        7,
        9000,
        0xDEADBEEF,
        payload=b"MEDIA",
        extension=b"EXT!",
        padding=b"\x00\x02",
    )
    packet = parse_rtp_datagram(raw, ref)
    assert packet is not None
    assert packet.payload == b"MEDIA"
    assert (packet.sequence, packet.timestamp, packet.ssrc) == (7, 9000, 0xDEADBEEF)
    assert packet.packet == ref


def test_parse_rtp_datagram_rejects_rtcp_and_short_data():
    ref = PacketRef(index=0, timestamp=0.0)
    rtcp = bytes([0x80, 200]) + struct.pack("!H", 1) + b"\x00\x00\x00\x00"
    assert parse_rtp_datagram(rtcp, ref) is None
    assert parse_rtp_datagram(b"\x80\x00\x00", ref) is None
    truncated_extension = _rtp_bytes(1, 1, 1, extension=b"ABCD")[:-4]
    assert parse_rtp_datagram(truncated_extension, ref) is None


# ------------------------------------------------------------------ selection


@pytest.mark.parametrize(
    ("codec", "expected"),
    [
        ("H264", Codec.H264),
        ("h.264", Codec.H264),
        ("H265", Codec.H265),
        ("HEVC", Codec.H265),
        ("JPEG", Codec.MJPEG),
        ("MP4V-ES", Codec.UNKNOWN),
        ("", Codec.UNKNOWN),
    ],
)
def test_codec_from_media(codec, expected):
    assert codec_from_media(_stream(codec=codec)) is expected


def test_select_stream_by_id_and_default():
    first = _stream(stream_id="stream-a", packets=3)
    second = _stream(stream_id="stream-b", packets=5, source=Endpoint(CAMERA, 50002))
    assert select_stream([first, second], "stream-b") is second
    assert select_stream([first, second], None) is first


def test_select_stream_unknown_id_raises():
    with pytest.raises(StreamSelectionError):
        select_stream([_stream(stream_id="stream-a")], "stream-missing")


def test_select_stream_without_packets_raises():
    with pytest.raises(StreamSelectionError):
        select_stream([_stream(packets=0)], None)
