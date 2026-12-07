"""Code-only tests for RFC 6184 H.264 RTP depacketization."""

from __future__ import annotations

from kamkatz.network.flows.models import PacketRef
from kamkatz.network.reconstruction.depacketize.h264 import depacketize
from kamkatz.network.reconstruction.models import RtpPacket

SPS = b"\x67\x42\x00\x1e\x95\xa8\x14\x01\x6e\x40"
PPS = b"\x68\xce\x38\x80"
IDR = b"\x65" + bytes(range(1, 13))
SLICE = b"\x41" + bytes(range(30, 40))


def _packet(
    index: int, sequence: int, payload: bytes, *, timestamp: int = 1000, marker: bool = False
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
    body = b"".join(len(unit).to_bytes(2, "big") + unit for unit in units)
    return b"\x78" + body


def _fu_a(nal: bytes, split: int) -> list[bytes]:
    """Split one NAL unit into two FU-A payloads at ``split`` body bytes."""
    nal_type = nal[0] & 0x1F
    indicator = (nal[0] & 0xE0) | 28
    body = nal[1:]
    parts = [body[:split], body[split:]]
    payloads: list[bytes] = []
    for index, part in enumerate(parts):
        header = nal_type
        if index == 0:
            header |= 0x80
        if index == len(parts) - 1:
            header |= 0x40
        payloads.append(bytes([indicator, header]) + part)
    return payloads


# ------------------------------------------------------------------ happy paths


def test_single_nal_unit_packet():
    result = depacketize([_packet(0, 10, IDR, marker=True)])
    assert result.issues == ()
    assert len(result.access_units) == 1
    unit = result.access_units[0]
    assert unit.complete is True
    assert len(unit.nal_units) == 1
    assert unit.nal_units[0].nal_type == 5
    assert unit.nal_units[0].data == IDR
    assert unit.nal_units[0].packet_refs == (PacketRef(index=0, timestamp=0.0),)


def test_stap_a_aggregation():
    result = depacketize([_packet(0, 10, _stap_a(SPS, PPS), marker=True)])
    assert result.issues == ()
    unit = result.access_units[0]
    assert unit.complete is True
    assert [nal.nal_type for nal in unit.nal_units] == [7, 8]
    assert [nal.data for nal in unit.nal_units] == [SPS, PPS]


def test_fu_a_reassembly_preserves_nal_header():
    fragments = _fu_a(IDR, split=5)
    packets = [
        _packet(0, 10, fragments[0]),
        _packet(1, 11, fragments[1], marker=True),
    ]
    result = depacketize(packets)
    assert result.issues == ()
    unit = result.access_units[0]
    assert unit.complete is True
    nal = unit.nal_units[0]
    assert nal.complete is True
    assert nal.data == IDR
    assert len(nal.packet_refs) == 2


def test_access_units_group_by_marker_and_timestamp():
    packets = [
        _packet(0, 10, _stap_a(SPS, PPS), timestamp=100, marker=False),
        _packet(1, 11, IDR, timestamp=100, marker=True),
        _packet(2, 12, SLICE, timestamp=200, marker=True),
    ]
    result = depacketize(packets)
    assert result.issues == ()
    assert len(result.access_units) == 2
    assert [len(unit.nal_units) for unit in result.access_units] == [3, 1]
    assert all(unit.complete for unit in result.access_units)
    assert result.complete_access_units == 2


# ------------------------------------------------------------------ damage


def test_missing_fragment_yields_incomplete_unit():
    fragments = _fu_a(IDR, split=5)
    packets = [
        _packet(0, 10, fragments[0]),
        _packet(1, 12, fragments[1], marker=True),  # sequence 11 is missing
    ]
    result = depacketize(packets)
    assert any("sequence gap" in issue.reason for issue in result.issues)
    assert any("without a start fragment" in issue.reason for issue in result.issues)
    assert any(not nal.complete for nal in result.nal_units)
    assert all(not unit.complete for unit in result.access_units)


def test_out_of_order_fragment_is_detected():
    fragments = _fu_a(IDR, split=5)
    packets = [
        _packet(0, 10, fragments[1][:1] + bytes([fragments[1][1] & 0x3F]) + fragments[1][2:]),
        _packet(1, 11, fragments[0]),
        _packet(2, 12, fragments[1], marker=True),
    ]
    result = depacketize(packets)
    assert any("without a start fragment" in issue.reason for issue in result.issues)


def test_truncated_fu_a_header():
    result = depacketize([_packet(0, 10, b"\x7C")])
    assert any("truncated FU-A header" in issue.reason for issue in result.issues)
    assert result.access_units == ()


def test_truncated_stap_a_is_an_explicit_error():
    result = depacketize([_packet(0, 10, b"\x78\x00\x20" + SPS, marker=True)])
    assert any("truncated" in issue.reason for issue in result.issues)
    assert result.nal_units == ()


def test_interleaved_packetization_mode_is_rejected():
    result = depacketize([_packet(0, 10, b"\x79" + SPS, marker=True)])
    assert any("interleaved" in issue.reason for issue in result.issues)
    assert result.access_units == ()


def test_forbidden_bit_and_empty_payload():
    result = depacketize([_packet(0, 10, b"\xE5" + IDR[1:]), _packet(1, 11, b"")])
    reasons = " ".join(issue.reason for issue in result.issues)
    assert "forbidden_zero_bit" in reasons
    assert "empty RTP payload" in reasons
    assert result.access_units == ()


def test_stream_ending_inside_fu_a_marks_incomplete():
    fragments = _fu_a(IDR, split=5)
    result = depacketize([_packet(0, 10, fragments[0])])
    assert any("ended inside an FU-A" in issue.reason for issue in result.issues)
    assert len(result.access_units) == 1
    assert result.access_units[0].complete is False
    assert result.nal_units[0].complete is False


def test_trailing_access_unit_without_marker_is_not_trusted_complete():
    result = depacketize([_packet(0, 10, IDR, marker=False)])
    assert len(result.access_units) == 1
    assert result.access_units[0].complete is False
    assert result.complete_access_units == 0
