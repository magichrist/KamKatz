"""End-to-end tests for the traffic analyzer on synthetic PCAPNG captures."""

from __future__ import annotations

import hashlib
import ipaddress
import struct

import pytest

from kamkatz.network.analysis.analyzer import TrafficAnalyzer, TrafficSelection
from kamkatz.network.analysis.report import report_to_json
from kamkatz.network.capture.pcapng import write_pcapng
from kamkatz.network.flows.models import Endpoint

CAMERA = "192.168.1.10"
CLIENT = "192.168.1.50"
CLOUD = "93.184.216.34"


def _mac(text: str) -> bytes:
    return bytes.fromhex(text)


def _ethernet(payload: bytes, ethertype: int = 0x0800, *, vlan: int | None = None) -> bytes:
    header = _mac("001122334455") + _mac("66778899aabb")
    if vlan is not None:
        header += struct.pack("!HH", 0x8100, vlan)
    return header + struct.pack("!H", ethertype) + payload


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


def _dns_query(identifier: int, name: str) -> bytes:
    question = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", identifier, 0x0100, 1, 0, 0, 0) + question + struct.pack("!HH", 1, 1)


def _dns_response(identifier: int, name: str, address: str) -> bytes:
    question = b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00"
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ipaddress.IPv4Address(address).packed
    return (
        struct.pack("!HHHHHH", identifier, 0x8180, 1, 1, 0, 0) + question + struct.pack("!HH", 1, 1) + answer
    )


def _rtp(sequence: int, timestamp: int, ssrc: int, payload_type: int = 96) -> bytes:
    return bytes([0x80, payload_type]) + struct.pack("!HII", sequence, timestamp, ssrc) + b"\x00\x00\x00\x01"


def _rtcp_sr(ssrc: int) -> bytes:
    sender = struct.pack("!IIIIII", ssrc, 1, 2, 3000, 5, 400)
    return bytes([0x80, 200]) + struct.pack("!H", len(sender) // 4) + sender


class _Builder:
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


def _build_golden(path) -> None:
    builder = _Builder()
    # ARP (no flow) + DNS with a recurring external name.
    arp = (
        struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
        + _mac("001122334455")
        + ipaddress.IPv4Address(CAMERA).packed
        + b"\x00" * 6
        + ipaddress.IPv4Address("192.168.1.1").packed
    )
    builder.add(_ethernet(arp, 0x0806))
    for identifier in (1, 2):
        builder.udp(CAMERA, "192.168.1.1", 40000, 53, _dns_query(identifier, "cloud.example.net"))
        builder.udp("192.168.1.1", CAMERA, 53, 40000, _dns_response(identifier, "cloud.example.net", CLOUD))
    # HTTP web UI (cleartext).
    request = b"GET /cgi-bin/snapshot.cgi?token=abc HTTP/1.1\r\nHost: 192.168.1.10\r\n\r\n"
    client_seq = builder.tcp(CLIENT, CAMERA, 50000, 80, 1000, request)
    builder.tcp(
        CAMERA, CLIENT, 80, 50000, 2000, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nJPEG", ack=client_seq
    )
    # RTSP negotiation with SDP and media.
    describe = b"DESCRIBE rtsp://192.168.1.10/stream RTSP/1.0\r\nCSeq: 1\r\n\r\n"
    sdp = (
        "v=0\r\n"
        f"o=- 1 1 IN IP4 {CAMERA}\r\ns=Session\r\n"
        f"c=IN IP4 {CAMERA}\r\n"
        "t=0 0\r\n"
        "m=video 0 RTP/AVP 96\r\n"
        "a=rtpmap:96 H264/90000\r\n"
        "a=fmtp:96 packetization-mode=1\r\n"
        "a=control:track1\r\n"
    )
    describe_response = (
        f"RTSP/1.0 200 OK\r\nCSeq: 1\r\nSession: TOPSECRET\r\nContent-Type: application/sdp\r\n"
        f"Content-Length: {len(sdp)}\r\n\r\n{sdp}"
    ).encode()
    rtsp_seq = builder.tcp(CLIENT, CAMERA, 50000, 554, 1000, describe)
    server_seq = builder.tcp(CAMERA, CLIENT, 554, 50000, 2000, describe_response, ack=rtsp_seq)
    setup = (
        b"SETUP rtsp://192.168.1.10/stream/track1 RTSP/1.0\r\nCSeq: 2\r\n"
        b"Transport: RTP/AVP;unicast;client_port=40000-40001\r\n\r\n"
    )
    setup_seq = builder.tcp(CLIENT, CAMERA, 50000, 554, rtsp_seq, setup)
    builder.tcp(
        CAMERA,
        CLIENT,
        554,
        50000,
        server_seq,
        b"RTSP/1.0 200 OK\r\nCSeq: 2\r\nTransport: RTP/AVP;unicast;client_port=40000-40001\r\n\r\n",
        ack=setup_seq,
    )
    for sequence, timestamp in ((100, 3000), (101, 6000), (103, 9000)):
        builder.udp(CAMERA, CLIENT, 50000, 40000, _rtp(sequence, timestamp, 0xAAAA))
    builder.udp(CAMERA, CLIENT, 50001, 40001, _rtcp_sr(0xAAAA))
    # TLS ClientHello to the cloud (never decrypted).
    hello = b"\x01\x00\x00\x04\x03\x03\x00\x00"
    tls_record = b"\x16\x03\x01" + struct.pack("!H", len(hello)) + hello
    builder.tcp(CAMERA, CLOUD, 50002, 443, 7000, tls_record)
    # TCP flow with a deliberate sequence gap.
    first = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n01234"
    builder.tcp(CAMERA, CLIENT, 8080, 50003, 3000, first)
    builder.tcp(CAMERA, CLIENT, 8080, 50003, 3000 + len(first) + 10, b"56789")
    builder.write(path)


@pytest.fixture()
def golden(tmp_path):
    path = tmp_path / "golden.pcapng"
    _build_golden(path)
    return path


def test_golden_capture_round_trip(golden):
    report = TrafficAnalyzer().analyze(golden)
    assert report.capture_format == "pcapng"
    assert report.capture_sha256 == hashlib.sha256(golden.read_bytes()).hexdigest()
    assert report.packets == 18
    assert report.truncated is False
    assert report.first_timestamp is not None
    parsers = {item.parser_id for item in report.observations}
    assert {"dns", "http", "rtsp", "sdp", "rtp", "rtcp", "tls"} <= parsers
    assert len(report.streams) == 1
    stream = report.streams[0]
    assert stream.codec == "H264"
    assert stream.clock_rate == 90000
    assert stream.sdp_section == "m=video pt=96"
    assert stream.rtsp_session.startswith("session-")
    assert stream.sequence_gaps == 1
    assert stream.rtcp_packets == 1
    assert "TOPSECRET" not in report_to_json(report)
    document = report.to_dict()
    assert set(document) == {
        "capture",
        "flows",
        "observations",
        "streams",
        "findings",
        "parser_versions",
        "limitations",
    }
    assert document["parser_versions"]["rtsp"] == "RTSP/1.0"


def test_golden_capture_is_deterministic(golden):
    first = report_to_json(TrafficAnalyzer().analyze(golden))
    second = report_to_json(TrafficAnalyzer().analyze(golden))
    assert first == second


def test_tls_is_marked_not_decrypted(golden):
    report = TrafficAnalyzer().analyze(golden)
    tls = [item for item in report.observations if item.protocol == "tls"]
    assert tls
    for item in tls:
        assert item.details["decrypted"] is False


def test_tcp_gap_is_preserved(golden):
    report = TrafficAnalyzer().analyze(golden)
    gap_flow = next(
        flow for flow in report.flows if {flow.key.endpoint_a.port, flow.key.endpoint_b.port} == {8080, 50003}
    )
    assert gap_flow.packet_count == 2
    assert gap_flow.reassembly is not None
    forward = gap_flow.reassembly["directions"]["forward"]
    assert forward["gaps"]
    assert forward["gaps"][0]["length"] == 10
    assert any("sequence gaps" in limitation for limitation in report.limitations)


def test_cleartext_findings_and_recurring_dns(golden):
    report = TrafficAnalyzer().analyze(golden)
    titles = [finding.title for finding in report.findings]
    assert any("RTSP control observed without transport encryption" in title for title in titles)
    assert any("repeatedly resolves external domain cloud.example.net" in title for title in titles)
    for finding in report.findings:
        assert finding.evidence
        assert finding.impact
        assert finding.remediation
        assert finding.first_timestamp is not None


def test_time_range_selection(golden):
    report = TrafficAnalyzer().analyze(
        golden, selection=TrafficSelection(from_timestamp=2.0, to_timestamp=3.0)
    )
    assert report.packets == 18
    assert report.flows
    for flow in report.flows:
        assert 2.0 <= flow.first_timestamp <= 3.0


def test_protocol_selection(golden):
    report = TrafficAnalyzer().analyze(golden, selection=TrafficSelection(protocols=frozenset({"rtsp"})))
    assert report.observations
    assert {item.parser_id for item in report.observations} == {"rtsp"}
    assert report.streams == []


def test_conversation_selection(golden):
    report = TrafficAnalyzer().analyze(
        golden, selection=TrafficSelection(conversation=(Endpoint(CAMERA, 0),))
    )
    assert report.flows
    for flow in report.flows:
        assert CAMERA in (flow.key.endpoint_a.address, flow.key.endpoint_b.address)


def test_empty_capture(tmp_path):
    path = tmp_path / "empty.pcapng"
    write_pcapng(path, [])
    report = TrafficAnalyzer().analyze(path)
    assert report.packets == 0
    assert report.flows == []
    assert report.observations == []
    assert report.streams == []
    assert report.findings == []


def test_truncated_capture_is_flagged(tmp_path):
    path = tmp_path / "truncated.pcapng"
    _build_golden(path)
    raw = path.read_bytes()
    path.write_bytes(raw[:-9])
    report = TrafficAnalyzer().analyze(path)
    assert report.truncated is True
    assert any("truncation" in limitation for limitation in report.limitations)


def test_unsupported_link_type_does_not_abort(tmp_path):
    path = tmp_path / "raw.pcapng"
    write_pcapng(path, [b"\x00" * 24], link_type=147)
    report = TrafficAnalyzer().analyze(path)
    assert report.packets == 1
    assert report.flows == []


def test_vlan_flows_are_distinct(tmp_path):
    path = tmp_path / "vlan.pcapng"
    builder = _Builder()
    builder.add(_ethernet(_ipv4(CAMERA, CLIENT, 17, _udp(5000, 5001, b"a")), vlan=10))
    builder.add(_ethernet(_ipv4(CAMERA, CLIENT, 17, _udp(5000, 5001, b"b")), vlan=20))
    builder.write(path)
    report = TrafficAnalyzer().analyze(path)
    assert len(report.flows) == 2
    assert {flow.key.vlan for flow in report.flows} == {10, 20}


def test_selection_rejects_out_of_range_conversation(golden):
    report = TrafficAnalyzer().analyze(
        golden, selection=TrafficSelection(conversation=(Endpoint("10.255.255.255", 0),))
    )
    assert report.flows == []
