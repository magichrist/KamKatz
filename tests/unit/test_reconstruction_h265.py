"""Code-only tests for RFC 7798 H.265/HEVC RTP depacketization."""

from __future__ import annotations

from kamkatz.network.flows.models import PacketRef
from kamkatz.network.reconstruction.depacketize.h265 import depacketize
from kamkatz.network.reconstruction.models import RtpPacket

VPS = b"\x40\x01" + bytes(range(1, 6))
SPS = b"\x42\x01" + bytes(range(10, 18))
PPS = b"\x44\x01" + bytes(range(20, 25))
IDR = b"\x26\x01" + bytes(range(40, 54))
TRAIL = b"\x02\x01" + bytes(range(60, 66))


def _packet(
    index: int, sequence: int, payload: bytes, *, timestamp: int = 1000, marker: bool = False
) -> RtpPacket:
    return RtpPacket(
        packet=PacketRef(index=index, timestamp=float(index)),
        sequence=sequence,
        timestamp=timestamp,
        marker=marker,
        payload_type=97,
        ssrc=0xBBBB,
        payload=payload,
    )


def _ap(*units: bytes) -> bytes:
    body = b"".join(len(unit).to_bytes(2, "big") + unit for unit in units)
    return b"\x60\x01" + body


def _fu(nal: bytes, split: int) -> list[bytes]:
    """Split one NAL unit into two FU payloads at ``split`` body bytes."""
    nal_type = (nal[0] >> 1) & 0x3F
    payload_header = bytes([(49 << 1) | (nal[0] & 0x81), nal[1]])
    body = nal[2:]
    parts = [body[:split], body[split:]]
    payloads: list[bytes] = []
    for index, part in enumerate(parts):
        fu_header = nal_type
        if index == 0:
            fu_header |= 0x80
        if index == len(parts) - 1:
            fu_header |= 0x40
        payloads.append(payload_header + bytes([fu_header]) + part)
    return payloads


# ------------------------------------------------------------------ happy paths


def test_single_nal_unit_packet():
    result = depacketize([_packet(0, 10, IDR, marker=True)])
    assert result.issues == ()
    unit = result.access_units[0]
    assert unit.complete is True
    assert unit.nal_units[0].nal_type == 19
    assert unit.nal_units[0].data == IDR


def test_aggregation_packet():
    result = depacketize([_packet(0, 10, _ap(VPS, SPS, PPS), marker=True)])
    assert result.issues == ()
    unit = result.access_units[0]
    assert unit.complete is True
    assert [nal.nal_type for nal in unit.nal_units] == [32, 33, 34]
    assert [nal.data for nal in unit.nal_units] == [VPS, SPS, PPS]


def test_fu_reassembly_rebuilds_nal_header():
    fragments = _fu(IDR, split=6)
    result = depacketize(
        [_packet(0, 10, fragments[0]), _packet(1, 11, fragments[1], marker=True)]
    )
    assert result.issues == ()
    nal = result.access_units[0].nal_units[0]
    assert nal.complete is True
    assert nal.data == IDR
    assert len(nal.packet_refs) == 2


def test_access_units_group_by_marker_and_timestamp():
    packets = [
        _packet(0, 10, _ap(VPS, SPS, PPS), timestamp=100),
        _packet(1, 11, IDR, timestamp=100, marker=True),
        _packet(2, 12, TRAIL, timestamp=200, marker=True),
    ]
    result = depacketize(packets)
    assert result.issues == ()
    assert len(result.access_units) == 2
    assert [len(unit.nal_units) for unit in result.access_units] == [4, 1]


# ------------------------------------------------------------------ damage


def test_missing_fragment_yields_incomplete_unit():
    fragments = _fu(IDR, split=6)
    result = depacketize(
        [_packet(0, 10, fragments[0]), _packet(1, 12, fragments[1], marker=True)]
    )
    assert any("sequence gap" in issue.reason for issue in result.issues)
    assert any("without a start fragment" in issue.reason for issue in result.issues)
    assert any(not nal.complete for nal in result.nal_units)
    assert all(not unit.complete for unit in result.access_units)


def test_out_of_order_fragment_is_detected():
    fragments = _fu(IDR, split=6)
    stray = fragments[1][:2] + bytes([fragments[1][2] & 0x3F]) + fragments[1][3:]
    result = depacketize(
        [
            _packet(0, 10, stray),
            _packet(1, 11, fragments[0]),
            _packet(2, 12, fragments[1], marker=True),
        ]
    )
    assert any("without a start fragment" in issue.reason for issue in result.issues)


def test_truncated_payload_header():
    result = depacketize([_packet(0, 10, b"\x80")])
    assert any("truncated H.265 RTP payload header" in issue.reason for issue in result.issues)
    assert result.access_units == ()


def test_truncated_fu_header():
    result = depacketize([_packet(0, 10, b"\x62\x01")])
    assert any("truncated FU header" in issue.reason for issue in result.issues)
    assert result.access_units == ()


def test_truncated_aggregation_packet():
    result = depacketize([_packet(0, 10, b"\x60\x01\x00\x20" + SPS, marker=True)])
    assert any("truncated" in issue.reason for issue in result.issues)
    assert result.nal_units == ()


def test_paci_and_reserved_types_are_rejected():
    result = depacketize(
        [
            _packet(0, 10, b"\x64\x01" + b"x" * 4),
            _packet(1, 11, b"\x7E\x01" + b"x" * 4),
        ]
    )
    reasons = " ".join(issue.reason for issue in result.issues)
    assert "PACI" in reasons
    assert "reserved" in reasons
    assert result.access_units == ()


def test_forbidden_bit_is_rejected():
    result = depacketize([_packet(0, 10, b"\xA6\x01" + b"x" * 4)])
    assert any("forbidden_zero_bit" in issue.reason for issue in result.issues)


def test_stream_ending_inside_fu_marks_incomplete():
    fragments = _fu(IDR, split=6)
    result = depacketize([_packet(0, 10, fragments[0])])
    assert any("ended inside an FU" in issue.reason for issue in result.issues)
    assert result.access_units[0].complete is False


def test_trailing_access_unit_without_marker_is_not_trusted_complete():
    result = depacketize([_packet(0, 10, IDR)])
    assert result.access_units[0].complete is False
    assert result.complete_access_units == 0
