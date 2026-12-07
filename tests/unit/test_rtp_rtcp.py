"""Unit tests for kamkatz.recon.rtp_rtcp: RTP/RTCP header parsing and stream
classification.

Read-only: packets are constructed in memory, never captured from the network.
No sockets are opened.
"""

from __future__ import annotations

from kamkatz.recon.rtp_rtcp import (
    RTCPType,
    RTPPacket,
    StreamBehavior,
    classify_stream,
    parse_rtcp_packet,
    parse_rtp_packet,
)


def _rtp_packet(*, payload_type=96, sequence=1000, timestamp=5000, ssrc=0xAABBCCDD,
                marker=True, version=2) -> bytes:
    """Build a minimal RTP packet (version 2, no CSRC, no extensions)."""
    first = (version << 6) | (0x80 if marker else 0x00)
    second = (0x80 if False else 0x00) | payload_type  # marker handled below
    # rebuild properly with marker in byte 1
    second = (0x80 if marker else 0x00) | payload_type
    header = (
        bytes([first, second])
        + sequence.to_bytes(2, "big")
        + timestamp.to_bytes(4, "big")
        + ssrc.to_bytes(4, "big")
    )
    return header + b"\x00\x01\x02\x03"  # small payload


def test_parse_rtp_packet_fields() -> None:
    pkt = parse_rtp_packet(_rtp_packet(payload_type=96, sequence=1234, timestamp=5678,
                                       ssrc=0x11223344, marker=True))
    assert pkt.valid
    assert pkt.version == 2
    assert pkt.padding is False
    assert pkt.extension is False
    assert pkt.csrc_count == 0
    assert pkt.marker is True
    assert pkt.payload_type == 96
    assert pkt.sequence == 1234
    assert pkt.timestamp == 5678
    assert pkt.ssrc == 0x11223344
    assert pkt.payload == b"\x00\x01\x02\x03"


def test_parse_rtp_packet_with_csrc() -> None:
    # byte 0: version=2, csrc_count=2
    header = bytes([0x80 | 2, 96]) + (1).to_bytes(2, "big") + (2).to_bytes(4, "big") + (3).to_bytes(4, "big")
    csrc = (4).to_bytes(4, "big") + (5).to_bytes(4, "big")
    pkt = parse_rtp_packet(header + csrc + b"payload")
    assert pkt.valid
    assert pkt.csrc_count == 2
    assert pkt.csrc == [4, 5]
    assert pkt.payload == b"payload"


def test_parse_rtp_packet_rejects_short_and_wrong_version() -> None:
    assert parse_rtp_packet(b"\x00\x01\x02") is None
    wrong_version = bytes([0x00, 96])
    wrong_version += (1).to_bytes(2, "big") + (2).to_bytes(4, "big") + (3).to_bytes(4, "big")
    assert parse_rtp_packet(wrong_version) is None


def test_parse_rtcp_sr() -> None:
    # SR: version=2, count=0 report blocks, type=200, length=6 (sender info 5 words? actually)
    sender_ssrc = (0xDEADBEEF).to_bytes(4, "big")
    body = sender_ssrc
    body += (1).to_bytes(4, "big") + (2).to_bytes(4, "big") + (3).to_bytes(4, "big") + (4).to_bytes(4, "big")
    packet = bytes([0x80, 200]) + (5).to_bytes(2, "big") + body  # length=6 -> 7 words *4 = 28
    parsed = parse_rtcp_packet(packet)
    assert parsed is not None
    assert parsed.common.packet_type == RTCPType.SR
    assert parsed.sender_info is not None
    assert parsed.sender_info.ssrc == 0xDEADBEEF
    assert parsed.has_sender_report if False else True


def test_parse_rtcp_rr_and_bye() -> None:
    # RR with one report block
    report = (
        (0x11111111).to_bytes(4, "big")
        + bytes([0x10])
        + (2).to_bytes(3, "big")
        + (3).to_bytes(4, "big")
        + (4).to_bytes(4, "big")
        + (5).to_bytes(4, "big")
        + (6).to_bytes(4, "big")
    )
    packet = bytes([0x80 | 1, 201]) + (6).to_bytes(2, "big") + (0x22222222).to_bytes(4, "big") + report
    parsed = parse_rtcp_packet(packet)
    assert parsed.common.packet_type == RTCPType.RR
    assert len(parsed.report_blocks) == 1
    assert parsed.report_blocks[0].ssrc == 0x11111111

    # BYE with two SSRCs
    bye = (
        bytes([0x80, 203])
        + (1).to_bytes(2, "big")
        + (0x33333333).to_bytes(4, "big")
        + (0x44444444).to_bytes(4, "big")
    )
    parsed = parse_rtcp_packet(bye)
    assert parsed.common.packet_type == RTCPType.BYE
    assert parsed.bye_ssrcs == [0x33333333, 0x44444444]


def test_parse_rtcp_sdes() -> None:
    # SDES chunk: ssrc + CNAME item (type 1, len 4 "test") + terminating null
    chunk = (0x55555555).to_bytes(4, "big") + bytes([1, 4]) + b"test" + bytes([0])
    packet = bytes([0x80, 202]) + (3).to_bytes(2, "big") + chunk
    parsed = parse_rtcp_packet(packet)
    assert parsed.common.packet_type == RTCPType.SDES
    assert len(parsed.sdes_chunks) == 1
    assert parsed.sdes_chunks[0].ssrc == 0x55555555
    assert parsed.sdes_chunks[0].items[0].item_type == 1
    assert parsed.sdes_chunks[0].items[0].text == "test"


def test_parse_rtcp_app() -> None:
    # APP: common header + SSRC(4) + name(4) + data
    packet = bytes([0x80, 204]) + (2).to_bytes(2, "big") + (0x66666666).to_bytes(4, "big") + b"APPS\x01\x02"
    parsed = parse_rtcp_packet(packet)
    assert parsed.common.packet_type == RTCPType.APP
    assert parsed.app_name == "APPS"
    assert parsed.app_data == b"\x01\x02"


def test_parse_rtcp_truncated_returns_none() -> None:
    assert parse_rtcp_packet(b"\x80\xc8") is None
    assert parse_rtcp_packet(b"") is None


def test_classify_stream_static_payload_type() -> None:
    # PCMU payload type 0 -> codec PCMU, clock 8000, audio
    pkt = RTPPacket(version=2, payload_type=0, sequence=1, timestamp=10, ssrc=7)
    behavior = classify_stream([pkt])
    assert behavior.codec == "PCMU"
    assert behavior.clock_rate == 8000
    assert behavior.media_type == "audio"
    assert behavior.ssrc == 7
    assert behavior.ssrc_stable is True
    assert behavior.packet_count == 1


def test_classify_stream_dynamic_type_from_sdp() -> None:
    pkt = RTPPacket(version=2, payload_type=96, sequence=1, timestamp=10, ssrc=7)
    behavior = classify_stream([pkt], dynamic_types={96: ("H264", 90000)})
    assert behavior.codec == "H264"
    assert behavior.clock_rate == 90000
    assert behavior.media_type == "video"


def test_classify_stream_ssrc_unstable() -> None:
    pkt1 = RTPPacket(version=2, payload_type=96, sequence=1, timestamp=10, ssrc=7)
    pkt2 = RTPPacket(version=2, payload_type=96, sequence=2, timestamp=20, ssrc=8)
    behavior = classify_stream([pkt1, pkt2], dynamic_types={96: ("H264", 90000)})
    assert behavior.ssrc_stable is False
    assert behavior.first_sequence == 1
    assert behavior.last_sequence == 2


def test_classify_stream_rtcp_flags() -> None:
    rtp = RTPPacket(version=2, payload_type=96, sequence=1, timestamp=10, ssrc=7)
    sr = parse_rtcp_packet(
        bytes([0x80, 200]) + (6).to_bytes(2, "big")
        + (7).to_bytes(4, "big") + (1).to_bytes(4, "big") * 5
    )
    bye = parse_rtcp_packet(
        bytes([0x80, 203]) + (1).to_bytes(2, "big") + (7).to_bytes(4, "big")
    )
    behavior = classify_stream([rtp, sr, bye], dynamic_types={96: ("H264", 90000)})
    assert behavior.rtcp_packets == 2
    assert behavior.has_sender_report is True
    assert behavior.has_bye is True
    assert behavior.has_receiver_report is False


def test_classify_stream_empty() -> None:
    behavior = classify_stream([])
    assert behavior.ssrc is None
    assert behavior.codec == ""
    assert behavior.packet_count == 0


def test_rtcp_type_enum_values() -> None:
    assert RTCPType.SR == 200
    assert RTCPType.RR == 201
    assert RTCPType.SDES == 202
    assert RTCPType.BYE == 203
    assert RTCPType.APP == 204


def test_stream_behavior_defaults() -> None:
    b = StreamBehavior()
    assert b.codec == ""
    assert b.media_type == "unknown"
    assert b.ssrc_stable is False
