"""Code-only tests for RTP/RTCP parsing and media stream modeling."""

from __future__ import annotations

import ipaddress
import struct

from kamkatz.network.analysis.analyzer import TrafficAnalyzer
from kamkatz.network.capture.pcapng import write_pcapng
from kamkatz.network.flows.models import Endpoint, FlowDirection, FlowKey, PacketRef
from kamkatz.network.protocols.registry import ParseContext
from kamkatz.network.protocols.rtcp import RtcpParser
from kamkatz.network.protocols.rtp import RtpParser

CAMERA = "192.168.1.20"
CLIENT = "192.168.1.50"


def _rtp(
    sequence: int, timestamp: int, ssrc: int, payload_type: int, payload: bytes = b"\x00\x00\x00\x01"
) -> bytes:
    return bytes([0x80, payload_type & 0x7F]) + struct.pack("!HII", sequence, timestamp, ssrc) + payload


def _rtcp_sr(ssrc: int, *, fraction_lost: int = 5, jitter: int = 1234) -> bytes:
    report = (
        struct.pack("!I", ssrc)
        + bytes([fraction_lost])
        + (3).to_bytes(3, "big")
        + struct.pack("!III", 10, jitter, 0)
        + struct.pack("!I", 0)
    )
    sender = struct.pack("!IIIIII", ssrc, 1, 2, 3000, 10, 1000)
    body = sender + report
    return bytes([0x81, 200]) + struct.pack("!H", len(body) // 4) + body


def _context(payload: bytes, *, transport: int = 17, source_port: int = 50000, destination_port: int = 40000):
    flow = FlowKey(Endpoint(CAMERA, source_port), Endpoint(CLIENT, destination_port), transport)
    return ParseContext(
        flow=flow,
        direction=FlowDirection.FORWARD,
        payload=payload,
        packet_refs=(PacketRef(index=0, timestamp=1.0),),
        source_port=source_port,
        destination_port=destination_port,
        transport=transport,
    )


# ------------------------------------------------------------------ parser level


def test_rtp_header_metadata():
    observation = RtpParser().parse(_context(_rtp(100, 9000, 0xDEADBEEF, 96)))
    assert observation is not None
    assert observation.details["sequence"] == 100
    assert observation.details["timestamp"] == 9000
    assert observation.details["ssrc"] == "0xdeadbeef"
    assert observation.details["payload_type"] == 96
    assert observation.details["codec_hint"] == "unassigned"


def test_rtp_static_payload_type_mapping():
    observation = RtpParser().parse(_context(_rtp(1, 160, 0x1111, 0)))
    assert observation is not None
    assert observation.details["codec_hint"] == "PCMU"
    assert observation.details["clock_rate_hint"] == 8000


def test_rtp_rejects_short_payload():
    context = _context(b"\x80\x00\x00")
    assert RtpParser().parse(context) is None
    assert context.reasons


def test_rtp_rejects_rtcp_on_odd_port():
    payload = bytes([0x80, 200]) + struct.pack("!H", 1) + b"\x00\x00\x00\x00"
    context = _context(payload, destination_port=40001)
    assert RtpParser().parse(context) is None


def test_rtcp_sender_report():
    observation = RtcpParser().parse(_context(_rtcp_sr(0xAAAA), destination_port=40001))
    assert observation is not None
    assert observation.details["packet_type"] == "sender_report"
    assert observation.details["sender"]["ssrc"] == "0x0000aaaa"
    assert observation.details["reports"][0]["fraction_lost"] == 5
    assert observation.details["reports"][0]["jitter"] == 1234


def test_rtcp_rejects_rtp():
    context = _context(_rtp(1, 2, 3, 96), destination_port=40001)
    assert RtcpParser().parse(context) is None
    assert context.reasons


# ------------------------------------------------------------------ capture building


def _mac(text: str) -> bytes:
    return bytes.fromhex(text)


def _ethernet(payload: bytes, ethertype: int = 0x0800) -> bytes:
    return _mac("001122334455") + _mac("66778899aabb") + struct.pack("!H", ethertype) + payload


def _ipv4(source: str, destination: str, protocol: int, payload: bytes) -> bytes:
    return (
        bytes([0x45, 0])
        + struct.pack("!H", 20 + len(payload))
        + b"\x00\x01"
        + b"\x40\x00"
        + bytes([64, protocol])
        + b"\x00\x00"
        + ipaddress.IPv4Address(source).packed
        + ipaddress.IPv4Address(destination).packed
        + payload
    )


def _udp(source_port: int, destination_port: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", source_port, destination_port, 8 + len(payload), 0) + payload


def _tcp(
    source_port: int, destination_port: int, sequence: int, payload: bytes, *, ack: int = 0, flags: int = 0x18
) -> bytes:
    return (
        struct.pack("!HHIIBBHHH", source_port, destination_port, sequence, ack, 5 << 4, flags, 4096, 0, 0)
        + payload
    )


class _CaptureBuilder:
    def __init__(self) -> None:
        self.packets: list[bytes] = []
        self.timestamps: list[float] = []

    def add(self, frame: bytes, timestamp: float | None = None) -> None:
        self.packets.append(frame)
        self.timestamps.append(float(len(self.packets)) if timestamp is None else timestamp)

    def udp(
        self, source: str, destination: str, source_port: int, destination_port: int, payload: bytes
    ) -> None:
        self.add(_ethernet(_ipv4(source, destination, 17, _udp(source_port, destination_port, payload))))

    def tcp(
        self,
        source: str,
        destination: str,
        source_port: int,
        destination_port: int,
        sequence: int,
        payload: bytes,
        *,
        ack: int = 0,
        flags: int = 0x18,
    ) -> int:
        self.add(
            _ethernet(
                _ipv4(
                    source,
                    destination,
                    6,
                    _tcp(source_port, destination_port, sequence, payload, ack=ack, flags=flags),
                )
            )
        )
        return sequence + len(payload)

    def write(self, path) -> None:
        write_pcapng(path, self.packets, timestamps=self.timestamps)


def _rtsp_session(
    builder: _CaptureBuilder, *, client_port: int, payload_type: int, media_type: str = "video"
) -> None:
    request = f"DESCRIBE rtsp://{CAMERA}/stream RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode()
    sdp = (
        "v=0\r\n"
        f"o=- 1 1 IN IP4 {CAMERA}\r\n"
        "s=Session\r\n"
        f"c=IN IP4 {CAMERA}\r\n"
        "t=0 0\r\n"
        f"m={media_type} 0 RTP/AVP {payload_type}\r\n"
        f"a=rtpmap:{payload_type} "
        f"{'H264' if media_type == 'video' else 'PCMU'}"
        f"/{'90000' if media_type == 'video' else '8000'}\r\n"
        "a=control:track1\r\n"
    )
    response = (
        f"RTSP/1.0 200 OK\r\nCSeq: 1\r\nSession: SECRETSESSION\r\n"
        f"Content-Type: application/sdp\r\nContent-Length: {len(sdp)}\r\n\r\n{sdp}"
    ).encode()
    client_seq = builder.tcp(CLIENT, CAMERA, 40000, 554, 1000, request)
    server_seq = builder.tcp(CAMERA, CLIENT, 554, 40000, 2000, response, ack=client_seq)
    setup = (
        f"SETUP rtsp://{CAMERA}/stream/track1 RTSP/1.0\r\nCSeq: 2\r\n"
        f"Transport: RTP/AVP;unicast;client_port={client_port}-{client_port + 1}\r\n\r\n"
    ).encode()
    setup_seq = builder.tcp(CLIENT, CAMERA, 40000, 554, client_seq, setup)
    builder.tcp(
        CAMERA,
        CLIENT,
        554,
        40000,
        server_seq,
        (
            "RTSP/1.0 200 OK\r\nCSeq: 2\r\nSession: SECRETSESSION\r\n"
            f"Transport: RTP/AVP;unicast;client_port={client_port}-{client_port + 1};"
            "server_port=50000-50001\r\n\r\n"
        ).encode(),
        ack=setup_seq,
    )


def test_analyzer_distinguishes_multiple_streams_and_payload_types(tmp_path):
    builder = _CaptureBuilder()
    _rtsp_session(builder, client_port=40000, payload_type=96)
    _rtsp_session(builder, client_port=40002, payload_type=0, media_type="audio")
    for sequence, timestamp in ((100, 3000), (102, 6000), (101, 9000), (102, 12000), (105, 15000)):
        builder.udp(CAMERA, CLIENT, 50000, 40000, _rtp(sequence, timestamp, 0xAAAA, 96))
    for sequence in (1, 2, 3):
        builder.udp(CAMERA, CLIENT, 50002, 40002, _rtp(sequence, 160 * sequence, 0xBBBB, 0))
    builder.udp(CAMERA, CLIENT, 50001, 40001, _rtcp_sr(0xAAAA))
    path = tmp_path / "rtp.pcapng"
    builder.write(path)

    report = TrafficAnalyzer().analyze(path)
    assert len(report.streams) == 2
    video = next(stream for stream in report.streams if stream.payload_type == 96)
    audio = next(stream for stream in report.streams if stream.payload_type == 0)
    assert video.codec == "H264"
    assert video.clock_rate == 90000
    assert video.sdp_section == "m=video pt=96"
    assert video.rtsp_session.startswith("session-")
    assert video.sequence_gaps == 2
    assert video.reordered == 1
    assert video.duplicates == 1
    assert video.timestamp_discontinuities == 1
    assert video.rtcp_packets == 1
    assert video.rtcp_sender_reports == 1
    assert video.rtcp_fraction_lost == 5
    assert video.rtcp_jitter == 1234
    assert video.reconstruction.value == "eligible"
    assert audio.codec == "PCMU"
    assert audio.clock_rate == 8000
    assert audio.sequence_gaps == 0


def test_rtp_without_sdp_is_insufficient_capture(tmp_path):
    builder = _CaptureBuilder()
    builder.udp(CAMERA, CLIENT, 50000, 40000, _rtp(1, 100, 0xCCCC, 98))
    builder.udp(CAMERA, CLIENT, 50000, 40000, _rtp(2, 200, 0xCCCC, 98))
    path = tmp_path / "no-sdp.pcapng"
    builder.write(path)
    report = TrafficAnalyzer().analyze(path)
    assert len(report.streams) == 1
    stream = report.streams[0]
    assert stream.reconstruction.value == "insufficient_capture"
    assert "not negotiated" in stream.reconstruction_reason
    assert any(finding.title.startswith("Capture is insufficient") for finding in report.findings)


def test_interleaved_rtp_over_rtsp_tcp(tmp_path):
    builder = _CaptureBuilder()
    request = (
        b"SETUP rtsp://192.168.1.20/stream RTSP/1.0\r\nCSeq: 2\r\n"
        b"Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n"
    )
    client_seq = builder.tcp(CLIENT, CAMERA, 40000, 554, 1000, request)
    interleaved = (
        b"$" + bytes([0]) + struct.pack("!H", len(_rtp(1, 100, 0xDDDD, 96))) + _rtp(1, 100, 0xDDDD, 96)
    )
    response = (
        b"RTSP/1.0 200 OK\r\nCSeq: 2\r\nSession: ABC\r\n"
        b"Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n"
        + interleaved
    )
    builder.tcp(CAMERA, CLIENT, 554, 40000, 2000, response, ack=client_seq)
    path = tmp_path / "interleaved.pcapng"
    builder.write(path)
    report = TrafficAnalyzer().analyze(path)
    assert len(report.streams) == 1
    stream = report.streams[0]
    assert stream.transport.value == "rtsp_interleaved"
    assert stream.ssrc == 0xDDDD
    assert stream.payload_type == 96
    assert stream.rtsp_session.startswith("session-")
