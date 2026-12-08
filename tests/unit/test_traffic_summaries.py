"""Code-only tests for the deterministic traffic analysis summaries."""

from __future__ import annotations

import ipaddress
import json
import struct

import pytest

from kamkatz.network.analysis.analyzer import TrafficAnalyzer
from kamkatz.network.analysis.summaries import VISIBILITY_NOTE, summarize
from kamkatz.network.capture.pcapng import write_pcapng

CAMERA = "192.168.1.10"
CLIENT = "192.168.1.50"
NVR = "192.168.1.20"
RESOLVER = "192.168.1.1"
CLOUD = "93.184.216.34"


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
    source_port: int,
    destination_port: int,
    sequence: int,
    payload: bytes,
    *,
    ack: int = 0,
    flags: int = 0x18,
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
        struct.pack("!HHHHHH", identifier, 0x8180, 1, 1, 0, 0)
        + question
        + struct.pack("!HH", 1, 1)
        + answer
    )


def _ntp() -> bytes:
    header = bytearray(48)
    header[0] = 0x23  # version 4, client mode
    header[1] = 2  # stratum
    header[2] = 6  # poll
    return bytes(header)


def _rtp(sequence: int, timestamp: int, ssrc: int, payload_type: int = 96) -> bytes:
    return bytes([0x80, payload_type]) + struct.pack("!HII", sequence, timestamp, ssrc) + b"\x00\x00\x00\x01"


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
        self.add(
            _ethernet(_ipv4(source, destination, 17, _udp(source_port, destination_port, payload)))
        )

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


def _build_main(path) -> None:
    builder = _Builder()
    # External DNS dependency, repeated.
    for identifier in (1, 2):
        builder.udp(CAMERA, RESOLVER, 40000, 53, _dns_query(identifier, "cloud.example.net"))
        builder.udp(RESOLVER, CAMERA, 53, 40000, _dns_response(identifier, "cloud.example.net", CLOUD))
    # NTP dependency.
    builder.udp(CAMERA, RESOLVER, 40123, 123, _ntp())
    # RTSP negotiation with SDP and RTP media (loss + reorder + duplicate).
    describe = b"DESCRIBE rtsp://192.168.1.10/stream RTSP/1.0\r\nCSeq: 1\r\n\r\n"
    sdp = (
        "v=0\r\n"
        f"o=- 1 1 IN IP4 {CAMERA}\r\ns=Session\r\n"
        f"c=IN IP4 {CAMERA}\r\nt=0 0\r\n"
        "m=video 0 RTP/AVP 96\r\n"
        "a=rtpmap:96 H264/90000\r\n"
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
    builder.tcp(
        CLIENT,
        CAMERA,
        50000,
        554,
        setup_seq,
        b"PLAY rtsp://192.168.1.10/stream RTSP/1.0\r\nCSeq: 3\r\n\r\n",
    )
    for sequence, timestamp in ((100, 3000), (102, 6000), (101, 9000), (102, 12000), (105, 15000)):
        builder.udp(CAMERA, CLIENT, 50000, 40000, _rtp(sequence, timestamp, 0xAAAA))
    # Cleartext HTTP with a visible Authorization header.
    request = (
        b"GET /cgi-bin/snapshot.cgi HTTP/1.1\r\nHost: 192.168.1.10\r\n"
        b"Authorization: Basic YWRtaW46cGFzcw==\r\n\r\n"
    )
    client_seq = builder.tcp(CLIENT, CAMERA, 50001, 80, 3000, request)
    builder.tcp(
        CAMERA,
        CLIENT,
        80,
        50001,
        4000,
        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nJPEG",
        ack=client_seq,
    )
    # TLS ClientHello to an external address (metadata only, never decrypted).
    hello = b"\x01\x00\x00\x04\x03\x03\x00\x00"
    tls_record = b"\x16\x03\x01" + struct.pack("!H", len(hello)) + hello
    builder.tcp(CAMERA, CLOUD, 50002, 443, 7000, tls_record)
    # TCP flow with a sequence gap and an explicit RST.
    first = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n01234"
    builder.tcp(CAMERA, CLIENT, 8080, 50003, 9000, first)
    builder.tcp(CAMERA, CLIENT, 8080, 50003, 9000 + len(first) + 10, b"56789")
    builder.tcp(CAMERA, CLIENT, 8080, 50003, 9000 + len(first) + 15, b"", flags=0x04)
    # Camera <-> NVR on two services.
    builder.tcp(CAMERA, NVR, 8100, 8000, 100, b"GET / HTTP/1.1\r\nHost: nvr\r\n\r\n")
    builder.tcp(NVR, CAMERA, 8000, 8100, 100, b"HTTP/1.1 200 OK\r\n\r\n")
    builder.tcp(CAMERA, NVR, 8101, 554, 100, b"OPTIONS rtsp://192.168.1.20/ RTSP/1.0\r\nCSeq: 1\r\n\r\n")
    builder.tcp(NVR, CAMERA, 554, 8101, 100, b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n")
    builder.write(path)


def _build_periodic(path) -> None:
    builder = _Builder()
    for timestamp in (1.0, 2.0, 3.0, 4.0):
        builder.add(
            _ethernet(_ipv4(CAMERA, RESOLVER, 17, _udp(40123, 123, _ntp()))),
            timestamp=timestamp,
        )
    builder.write(path)


def _report(path):
    return TrafficAnalyzer().analyze(path)


# ------------------------------------------------------------------ outputs


def test_conversations_and_endpoint_pairs(tmp_path):
    path = tmp_path / "main.pcapng"
    _build_main(path)
    summaries = summarize(_report(path))
    assert summaries.conversations
    pairs = {tuple(sorted((item.address_a, item.address_b))): item for item in summaries.endpoint_pairs}
    assert (CAMERA, CLOUD) in pairs
    assert "tcp" in pairs[(CAMERA, CLOUD)].protocols
    assert pairs[(CAMERA, NVR)].conversations >= 2


def test_protocol_distribution(tmp_path):
    path = tmp_path / "main.pcapng"
    _build_main(path)
    summaries = summarize(_report(path))
    protocols = {item.protocol for item in summaries.protocol_distribution}
    assert {"dns", "ntp", "rtsp", "sdp", "rtp", "http", "tls"} <= protocols
    for item in summaries.protocol_distribution:
        assert item.observations >= 1
        assert item.packets >= 1
        assert item.parsers


def test_outbound_destinations_and_baseline(tmp_path):
    path = tmp_path / "main.pcapng"
    _build_main(path)
    report = _report(path)
    matched = summarize(report, baseline_addresses=frozenset({CLOUD}))
    destination = next(item for item in matched.outbound_destinations if item.address == CLOUD)
    assert destination.in_baseline is True
    assert destination.unexpected is False
    unexpected = summarize(report, baseline_addresses=frozenset({"8.8.8.8"}))
    destination = next(item for item in unexpected.outbound_destinations if item.address == CLOUD)
    assert destination.in_baseline is False
    assert destination.unexpected is True
    unknown = summarize(report)
    assert all(item.in_baseline is None for item in unknown.outbound_destinations)


def test_dns_and_ntp_dependencies(tmp_path):
    path = tmp_path / "main.pcapng"
    _build_main(path)
    summaries = summarize(_report(path))
    dns = next(item for item in summaries.dns_dependencies if item.name == "cloud.example.net")
    assert CLOUD in dns.addresses
    assert CAMERA in dns.clients
    assert dns.queries >= 1
    assert dns.responses >= 1
    ntp = next(item for item in summaries.ntp_dependencies if item.server == RESOLVER)
    assert CAMERA in ntp.clients
    assert ntp.strata == (2,)


def test_time_series_and_periodicity(tmp_path):
    path = tmp_path / "periodic.pcapng"
    _build_periodic(path)
    summaries = summarize(_report(path), bucket_seconds=1.0)
    series = summaries.time_series
    assert series is not None
    assert series.start == 1.0
    assert series.end == 4.0
    assert [bucket.index for bucket in series.buckets] == sorted(bucket.index for bucket in series.buckets)
    hint = next(item for item in series.periodicity if item.protocol == "ntp")
    assert hint.interval_seconds == 1.0
    assert hint.occurrences >= 3
    assert hint.confidence in ("medium", "high")


def test_rtsp_sessions_and_methods(tmp_path):
    path = tmp_path / "main.pcapng"
    _build_main(path)
    summaries = summarize(_report(path))
    methods = dict(summaries.rtsp_methods)
    assert {"DESCRIBE", "SETUP", "PLAY"} <= set(methods)
    assert any(session.session.startswith("session-") for session in summaries.rtsp_sessions)
    assert any(
        "RTP/AVP" in transport
        for session in summaries.rtsp_sessions
        for transport in session.transports
    )
    assert "TOPSECRET" not in json.dumps(summaries.to_dict())


def test_media_stream_loss_and_reordering(tmp_path):
    path = tmp_path / "main.pcapng"
    _build_main(path)
    summaries = summarize(_report(path))
    video = next(item for item in summaries.media_streams if item.payload_type == 96)
    assert video.codec == "H264"
    assert video.sequence_gaps == 2
    assert video.reordered == 1
    assert video.duplicates == 1


def test_tcp_health_reports_gaps_and_resets(tmp_path):
    path = tmp_path / "main.pcapng"
    _build_main(path)
    summaries = summarize(_report(path))
    reset_flow = next(item for item in summaries.tcp_health if item.resets >= 1)
    assert reset_flow.gaps >= 1
    assert reset_flow.packets >= 3


def test_recorder_relationship_basis(tmp_path):
    path = tmp_path / "main.pcapng"
    _build_main(path)
    report = _report(path)
    configured = summarize(report, nvr_addresses=frozenset({NVR}))
    relationship = next(
        item
        for item in configured.recorder_relationships
        if {item.endpoint_a, item.endpoint_b} == {CAMERA, NVR}
    )
    assert relationship.basis == "configured_nvr"
    assert relationship.recorder == NVR
    assert relationship.camera == CAMERA
    inferred = summarize(report)
    relationship = next(
        item
        for item in inferred.recorder_relationships
        if {item.endpoint_a, item.endpoint_b} == {CAMERA, NVR}
    )
    assert relationship.basis == "multi_service"
    assert relationship.recorder == ""


def test_credential_exposure_requires_visibility_and_authorization(tmp_path):
    path = tmp_path / "main.pcapng"
    _build_main(path)
    report = _report(path)
    assert summarize(report, authorized_credentials=False).credential_exposures == ()
    authorized = summarize(report, authorized_credentials=True)
    assert len(authorized.credential_exposures) == 1
    exposure = authorized.credential_exposures[0]
    assert exposure.protocol == "http"
    assert exposure.header == "authorization"
    document = json.dumps(authorized.to_dict(), sort_keys=True)
    assert "YWRtaW46cGFzcw" not in document
    assert "[REDACTED]" in document


def test_no_credential_finding_without_visible_header(tmp_path):
    path = tmp_path / "plain.pcapng"
    builder = _Builder()
    builder.tcp(CLIENT, CAMERA, 50001, 80, 1000, b"GET / HTTP/1.1\r\nHost: cam\r\n\r\n")
    builder.tcp(CAMERA, CLIENT, 80, 50001, 2000, b"HTTP/1.1 200 OK\r\n\r\n")
    builder.write(path)
    summaries = summarize(_report(path), authorized_credentials=True)
    assert summaries.credential_exposures == ()


def test_capture_completeness_and_blind_spots(tmp_path):
    path = tmp_path / "main.pcapng"
    _build_main(path)
    raw = path.read_bytes()
    path.write_bytes(raw[:-9])
    summaries = summarize(_report(path))
    completeness = summaries.completeness
    assert completeness is not None
    assert completeness.status == "partial"
    assert completeness.truncated is True
    assert any("truncated" in spot for spot in completeness.blind_spots)
    assert any("TLS" in spot for spot in completeness.blind_spots)
    assert completeness.visibility_note == VISIBILITY_NOTE


def test_summaries_are_deterministic(tmp_path):
    path = tmp_path / "main.pcapng"
    _build_main(path)
    report = _report(path)
    first = json.dumps(summarize(report, authorized_credentials=True).to_dict(), sort_keys=True)
    second = json.dumps(summarize(report, authorized_credentials=True).to_dict(), sort_keys=True)
    assert first == second


def test_bucket_width_must_be_positive(tmp_path):
    path = tmp_path / "main.pcapng"
    _build_main(path)
    report = _report(path)
    with pytest.raises(ValueError, match="positive"):
        summarize(report, bucket_seconds=0)


def test_timeline_is_sorted_and_deterministic(tmp_path):
    path = tmp_path / "main.pcapng"
    _build_main(path)
    report = _report(path)
    first = summarize(report).timeline
    second = summarize(report).timeline
    assert first == second
    assert first
    keys = [(event.timestamp, event.packet_index, event.protocol) for event in first]
    assert keys == sorted(keys)
    assert {"rtsp", "rtp", "dns"} <= {event.protocol for event in first}
