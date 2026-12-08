"""Code-only tests: depacketization fixtures produce the expected Annex B."""

from __future__ import annotations

from kamkatz.network.flows.models import PacketRef
from kamkatz.network.reconstruction.annexb import ANNEX_B_START_CODE, to_annex_b
from kamkatz.network.reconstruction.depacketize.h264 import depacketize as depacketize_h264
from kamkatz.network.reconstruction.depacketize.h265 import depacketize as depacketize_h265
from kamkatz.network.reconstruction.models import Codec, RtpPacket
from kamkatz.network.reconstruction.rtp import order_rtp_packets

SPS = b"\x67\x42\x00\x1e\x95\xa8\x14\x01\x6e\x40"
PPS = b"\x68\xce\x38\x80"
IDR = b"\x65" + bytes(range(1, 13))
SLICE = b"\x41" + bytes(range(30, 40))

VPS = b"\x40\x01\x0c"
HEVC_SPS = b"\x42\x01\x01"
HEVC_PPS = b"\x44\x01\xc0"
HEVC_IDR = b"\x26\x01" + bytes(range(1, 10))


def _packet(
    index: int,
    sequence: int,
    payload: bytes,
    *,
    timestamp: int = 1000,
    marker: bool = False,
) -> RtpPacket:
    return RtpPacket(
        packet=PacketRef(index=index, timestamp=float(index)),
        sequence=sequence,
        timestamp=timestamp,
        marker=marker,
        payload_type=96,
        ssrc=0xAAAA,
        payload=payload,
    )


def _stap_a(*units: bytes) -> bytes:
    return b"\x78" + b"".join(len(unit).to_bytes(2, "big") + unit for unit in units)


def _hevc_ap(*units: bytes) -> bytes:
    header = bytes([48 << 1, 0x01])
    return header + b"".join(len(unit).to_bytes(2, "big") + unit for unit in units)


def test_h264_fixture_produces_expected_annex_b():
    packets = [
        _packet(0, 10, _stap_a(SPS, PPS), timestamp=100, marker=False),
        _packet(1, 11, IDR, timestamp=100, marker=True),
        _packet(2, 12, SLICE, timestamp=200, marker=True),
    ]
    stream = depacketize_h264(packets)
    assert stream.issues == ()
    result = to_annex_b(stream.access_units, codec=Codec.H264)
    expected = b"".join(
        ANNEX_B_START_CODE + unit for unit in (SPS, PPS, IDR, SLICE)
    )
    assert result.data == expected
    assert result.nal_units == 4
    assert result.parameter_sets[7] == (SPS,)
    assert result.parameter_sets[8] == (PPS,)
    assert result.has_required_parameter_sets(Codec.H264)


def test_h265_fixture_produces_expected_annex_b():
    packets = [
        _packet(0, 10, VPS, timestamp=1000),
        _packet(1, 11, HEVC_SPS, timestamp=1000),
        _packet(2, 12, HEVC_PPS, timestamp=1000),
        _packet(3, 13, HEVC_IDR, timestamp=1000, marker=True),
    ]
    stream = depacketize_h265(packets)
    assert stream.issues == ()
    result = to_annex_b(stream.access_units, codec=Codec.H265)
    expected = b"".join(
        ANNEX_B_START_CODE + unit
        for unit in (VPS, HEVC_SPS, HEVC_PPS, HEVC_IDR)
    )
    assert result.data == expected
    assert result.nal_units == 4
    assert result.has_required_parameter_sets(Codec.H265)


def test_h265_aggregation_packet_produces_expected_annex_b():
    stream = depacketize_h265(
        [_packet(0, 10, _hevc_ap(VPS, HEVC_SPS, HEVC_PPS), marker=True)]
    )
    assert stream.issues == ()
    result = to_annex_b(stream.access_units, codec=Codec.H265)
    assert result.data == b"".join(
        ANNEX_B_START_CODE + unit for unit in (VPS, HEVC_SPS, HEVC_PPS)
    )


def test_reordered_and_duplicated_packets_still_depacketize_in_order():
    packets = [
        _packet(0, 12, SLICE, timestamp=200, marker=True),
        _packet(1, 10, _stap_a(SPS, PPS), timestamp=100),
        _packet(2, 11, IDR, timestamp=100, marker=True),
        _packet(3, 11, IDR, timestamp=100, marker=True),  # duplicate
    ]
    ordered = order_rtp_packets(packets)
    assert len(ordered.duplicates) == 1
    assert [packet.sequence for packet in ordered.packets] == [10, 11, 12]
    stream = depacketize_h264(ordered.packets)
    result = to_annex_b(stream.access_units, codec=Codec.H264)
    expected = b"".join(ANNEX_B_START_CODE + unit for unit in (SPS, PPS, IDR, SLICE))
    assert result.data == expected


def test_loss_skips_the_incomplete_nal_from_annex_b():
    # IDR is fragmented over two packets; sequence 11 is lost, so the NAL is
    # incomplete and must not be written into the elementary stream.
    indicator = (IDR[0] & 0xE0) | 28
    first = bytes([indicator, 0x80 | (IDR[0] & 0x1F)]) + IDR[1:5]
    second = bytes([indicator, 0x40 | (IDR[0] & 0x1F)]) + IDR[5:]
    packets = [_packet(0, 10, first), _packet(1, 12, second, marker=True)]
    stream = depacketize_h264(packets)
    result = to_annex_b(stream.access_units, codec=Codec.H264)
    assert result.skipped_incomplete >= 1
    assert IDR not in result.data.split(ANNEX_B_START_CODE)
