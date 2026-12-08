"""End-to-end reconstruction tests on synthetic PCAPNG captures."""

from __future__ import annotations

import hashlib
import ipaddress
import stat
import struct
from pathlib import Path

import pytest

from kamkatz.evidence import EvidenceStore
from kamkatz.network.analysis.models import ReconstructionState
from kamkatz.network.capture.pcapng import write_pcapng
from kamkatz.network.reconstruction.models import Codec, ReconstructionError, StreamSelectionError
from kamkatz.network.reconstruction.pipeline import PipelineOptions, ReconstructionPipeline

CAMERA = "192.168.1.10"
CLIENT = "192.168.1.50"

SPS = b"\x67\x42\x00\x1e\x95\xa8\x14\x01\x6e\x40"
PPS = b"\x68\xce\x38\x80"
IDR = b"\x65" + bytes(range(1, 20))
SLICE = b"\x41" + bytes(range(30, 45))
SLICE2 = b"\x41" + bytes(range(50, 65))


# ------------------------------------------------------------------ capture builders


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


def _rtp(
    sequence: int,
    timestamp: int,
    ssrc: int,
    payload_type: int,
    payload: bytes,
    marker: bool,
) -> bytes:
    second = (0x80 if marker else 0) | (payload_type & 0x7F)
    return bytes([0x80, second]) + struct.pack("!HII", sequence, timestamp, ssrc) + payload


def _stap_a(*units: bytes) -> bytes:
    return b"\x78" + b"".join(len(unit).to_bytes(2, "big") + unit for unit in units)


class _Builder:
    def __init__(self) -> None:
        self.packets: list[bytes] = []
        self.timestamps: list[float] = []

    def add(self, frame: bytes) -> None:
        self.packets.append(frame)
        self.timestamps.append(float(len(self.packets)))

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
    ) -> int:
        self.add(
            _ethernet(
                _ipv4(source, destination, 6, _tcp(source_port, destination_port, sequence, payload, ack=ack))
            )
        )
        return sequence + len(payload)

    def write(self, path: Path) -> None:
        write_pcapng(path, self.packets, timestamps=self.timestamps)


def _rtsp_session(
    builder: _Builder,
    *,
    client_port: int = 40000,
    server_port: int = 50000,
    payload_type: int = 96,
    codec: str = "H264",
    clock: int = 90000,
    crypto: bool = False,
) -> None:
    request = f"DESCRIBE rtsp://{CAMERA}/stream RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode()
    sdp_lines = [
        "v=0",
        f"o=- 1 1 IN IP4 {CAMERA}",
        "s=Session",
        f"c=IN IP4 {CAMERA}",
        "t=0 0",
        f"m=video 0 RTP/AVP {payload_type}",
        f"a=rtpmap:{payload_type} {codec}/{clock}",
        "a=control:track1",
    ]
    if crypto:
        sdp_lines.append(
            "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo="
        )
    sdp = "\r\n".join(sdp_lines) + "\r\n"
    response = (
        f"RTSP/1.0 200 OK\r\nCSeq: 1\r\nSession: TOPSECRET\r\n"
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
            "RTSP/1.0 200 OK\r\nCSeq: 2\r\nSession: TOPSECRET\r\n"
            f"Transport: RTP/AVP;unicast;client_port={client_port}-{client_port + 1};"
            f"server_port={server_port}-{server_port + 1}\r\n\r\n"
        ).encode(),
        ack=setup_seq,
    )


def _write_h264_capture(
    path: Path,
    *,
    dropped: tuple[int, ...] = (),
    sequences: tuple[int, ...] | None = (100, 101, 102, 103),
    crypto: bool = False,
) -> None:
    builder = _Builder()
    _rtsp_session(builder, crypto=crypto)
    media = (
        (100, 3000, _stap_a(SPS, PPS)),
        (101, 6000, IDR),
        (102, 9000, SLICE),
        (103, 12000, SLICE2),
        (110, 33000, SLICE),
    )
    for sequence, timestamp, payload in media:
        if sequences is not None and sequence not in sequences:
            continue
        if sequence in dropped:
            continue
        builder.udp(CAMERA, CLIENT, 50000, 40000, _rtp(sequence, timestamp, 0xAAAA, 96, payload, True))
    builder.write(path)


# ------------------------------------------------------------------ fixtures


@pytest.fixture()
def complete_capture(tmp_path: Path) -> Path:
    path = tmp_path / "complete.pcapng"
    _write_h264_capture(path)
    return path


# ------------------------------------------------------------------ complete reconstruction


def test_complete_reconstruction_links_derivatives(complete_capture: Path, tmp_path: Path):
    store = EvidenceStore(tmp_path / "evidence", allow_media=True)
    pipeline = ReconstructionPipeline(
        PipelineOptions(output_dir=tmp_path / "derived", evidence=store)
    )
    reports = pipeline.reconstruct(complete_capture)
    assert len(reports) == 1
    report = reports[0]
    assert report.state is ReconstructionState.RECONSTRUCTED_COMPLETE
    assert report.codec is Codec.H264
    assert report.gaps == ()
    assert report.coverage == 1.0
    assert report.complete_access_units == report.access_units == 4
    assert {artifact.container for artifact in report.artifacts} == {"annexb", "mpegts"}
    assert report.artifact_sha256 == report.artifacts[-1].sha256
    assert report.capture_sha256 == hashlib.sha256(complete_capture.read_bytes()).hexdigest()

    for artifact in report.artifacts:
        path = Path(artifact.path)
        assert path.is_file()
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
        assert artifact.source_capture_sha256 == report.capture_sha256
        assert hashlib.sha256(path.read_bytes()).hexdigest() == artifact.sha256
        assert artifact.evidence_id
        record = store.get(artifact.evidence_id)
        assert record is not None
        assert record.retention_metadata["source_capture_sha256"] == report.capture_sha256
        assert record.retention_metadata["stream_id"] == report.stream_id
        assert store.verify(artifact.evidence_id)


def test_report_is_deterministic(complete_capture: Path, tmp_path: Path):
    pipeline = ReconstructionPipeline(PipelineOptions(output_dir=tmp_path / "derived"))
    first = pipeline.reconstruct(complete_capture)[0].to_dict()
    second = pipeline.reconstruct(complete_capture)[0].to_dict()
    assert first == second


def test_evidence_registration_failure_keeps_the_artifact(complete_capture: Path, tmp_path: Path):
    store = EvidenceStore(tmp_path / "evidence", max_artifact_bytes=16)
    pipeline = ReconstructionPipeline(
        PipelineOptions(output_dir=tmp_path / "derived", evidence=store)
    )
    report = pipeline.reconstruct(complete_capture)[0]
    assert report.artifacts
    assert all(artifact.evidence_id == "" for artifact in report.artifacts)
    assert any("evidence registration failed" in item for item in report.limitations)
    assert all(Path(artifact.path).is_file() for artifact in report.artifacts)


def test_stream_selection(complete_capture: Path, tmp_path: Path):
    pipeline = ReconstructionPipeline(PipelineOptions(output_dir=tmp_path / "derived"))
    stream_id = pipeline.reconstruct(complete_capture)[0].stream_id
    selected = pipeline.reconstruct(complete_capture, stream_id=stream_id)
    assert [report.stream_id for report in selected] == [stream_id]
    with pytest.raises(StreamSelectionError):
        pipeline.reconstruct(complete_capture, stream_id="stream-missing")


def test_explicit_output_path(complete_capture: Path, tmp_path: Path):
    output = tmp_path / "recording.ts"
    pipeline = ReconstructionPipeline(PipelineOptions(output_dir=tmp_path / "derived"))
    report = pipeline.reconstruct(complete_capture, output=output)[0]
    assert any(artifact.path == str(output) for artifact in report.artifacts)
    assert output.is_file()
    sibling = tmp_path / "recording.annexb.h264"
    assert sibling.is_file()


def test_output_requires_a_single_stream(tmp_path: Path):
    capture = tmp_path / "two-streams.pcapng"
    builder = _Builder()
    _rtsp_session(builder)
    _rtsp_session(builder, client_port=40002, server_port=50002, payload_type=0, codec="PCMU", clock=8000)
    builder.udp(CAMERA, CLIENT, 50000, 40000, _rtp(1, 3000, 0xAAAA, 96, _stap_a(SPS, PPS), True))
    builder.udp(CAMERA, CLIENT, 50002, 40002, _rtp(1, 160, 0xBBBB, 0, b"\x00" * 160, True))
    builder.write(capture)
    pipeline = ReconstructionPipeline(PipelineOptions(output_dir=tmp_path / "derived"))
    with pytest.raises(ReconstructionError):
        pipeline.reconstruct(capture, output=tmp_path / "out.ts")


# ------------------------------------------------------------------ gaps


def test_gaps_produce_reconstructed_with_gaps(tmp_path: Path):
    capture = tmp_path / "gapped.pcapng"
    _write_h264_capture(capture, dropped=(102,))
    pipeline = ReconstructionPipeline(PipelineOptions(output_dir=tmp_path / "derived"))
    report = pipeline.reconstruct(capture)[0]
    assert report.state is ReconstructionState.RECONSTRUCTED_WITH_GAPS
    assert report.missing_packets == 1
    assert len(report.gaps) == 1
    assert report.complete_access_units == 3
    assert report.artifacts


def test_output_kept_as_annexb_when_muxing_is_impossible(tmp_path: Path):
    capture = tmp_path / "no-params.pcapng"
    builder = _Builder()
    _rtsp_session(builder)
    builder.udp(CAMERA, CLIENT, 50000, 40000, _rtp(1, 3000, 0xAAAA, 96, IDR, True))
    builder.udp(CAMERA, CLIENT, 50000, 40000, _rtp(2, 6000, 0xAAAA, 96, SLICE, True))
    builder.write(capture)
    output = tmp_path / "recording.ts"
    pipeline = ReconstructionPipeline(PipelineOptions(output_dir=tmp_path / "derived"))
    report = pipeline.reconstruct(capture, output=output)[0]
    assert report.state is ReconstructionState.RECONSTRUCTED_COMPLETE
    assert {artifact.container for artifact in report.artifacts} == {"annexb"}
    assert output.is_file()
    assert any("container muxing skipped" in item for item in report.limitations)


# ------------------------------------------------------------------ insufficient capture


def test_dynamic_payload_without_negotiation_is_insufficient(tmp_path: Path):
    capture = tmp_path / "no-sdp.pcapng"
    builder = _Builder()
    for sequence in (1, 2, 3):
        builder.udp(
            CAMERA, CLIENT, 50000, 40000, _rtp(sequence, 3000 * sequence, 0xBBBB, 98, IDR, True)
        )
    builder.write(capture)
    report = ReconstructionPipeline(PipelineOptions(output_dir=tmp_path / "derived")).reconstruct(
        capture
    )[0]
    assert report.state is ReconstructionState.INSUFFICIENT_CAPTURE
    assert any("not negotiated" in reason for reason in report.reasons)
    assert report.artifacts == ()


def test_too_many_missing_packets_is_insufficient(tmp_path: Path):
    capture = tmp_path / "sparse.pcapng"
    _write_h264_capture(capture, sequences=(100, 110))
    report = ReconstructionPipeline(PipelineOptions(output_dir=tmp_path / "derived")).reconstruct(
        capture
    )[0]
    assert report.state is ReconstructionState.INSUFFICIENT_CAPTURE
    assert report.coverage < 0.5


# ------------------------------------------------------------------ unsupported / encrypted


def test_mjpeg_is_unsupported_codec(tmp_path: Path):
    capture = tmp_path / "mjpeg.pcapng"
    builder = _Builder()
    _rtsp_session(builder, payload_type=26, codec="JPEG")
    for sequence in (1, 2):
        builder.udp(
            CAMERA, CLIENT, 50000, 40000, _rtp(sequence, 3000 * sequence, 0xCCCC, 26, b"\xff\xd8\xff", True)
        )
    builder.write(capture)
    report = ReconstructionPipeline(PipelineOptions(output_dir=tmp_path / "derived")).reconstruct(
        capture
    )[0]
    assert report.state is ReconstructionState.UNSUPPORTED_CODEC
    assert report.codec is Codec.MJPEG
    assert report.artifacts == ()


def test_srtp_is_encrypted(tmp_path: Path):
    capture = tmp_path / "srtp.pcapng"
    _write_h264_capture(capture, crypto=True)
    report = ReconstructionPipeline(PipelineOptions(output_dir=tmp_path / "derived")).reconstruct(
        capture
    )[0]
    assert report.state is ReconstructionState.ENCRYPTED
    assert any("key material" in reason for reason in report.reasons)
    assert report.artifacts == ()


# ------------------------------------------------------------------ interleaved transport


def test_interleaved_rtp_over_rtsp_tcp(tmp_path: Path):
    capture = tmp_path / "interleaved.pcapng"
    builder = _Builder()
    describe = f"DESCRIBE rtsp://{CAMERA}/stream RTSP/1.0\r\nCSeq: 1\r\n\r\n".encode()
    sdp = (
        "v=0\r\n"
        f"o=- 1 1 IN IP4 {CAMERA}\r\ns=Session\r\nc=IN IP4 {CAMERA}\r\nt=0 0\r\n"
        "m=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:track1\r\n"
    )
    describe_response = (
        f"RTSP/1.0 200 OK\r\nCSeq: 1\r\nSession: ABC\r\n"
        f"Content-Type: application/sdp\r\nContent-Length: {len(sdp)}\r\n\r\n{sdp}"
    ).encode()
    client_seq = builder.tcp(CLIENT, CAMERA, 40000, 554, 1000, describe)
    server_seq = builder.tcp(CAMERA, CLIENT, 554, 40000, 2000, describe_response, ack=client_seq)
    setup = (
        f"SETUP rtsp://{CAMERA}/stream/track1 RTSP/1.0\r\nCSeq: 2\r\n"
        "Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n"
    ).encode()
    setup_seq = builder.tcp(CLIENT, CAMERA, 40000, 554, client_seq, setup)
    interleaved = b"".join(
        b"$" + bytes([0]) + struct.pack("!H", len(frame)) + frame
        for frame in (
            _rtp(1, 3000, 0xDDDD, 96, _stap_a(SPS, PPS), True),
            _rtp(2, 6000, 0xDDDD, 96, IDR, True),
        )
    )
    response = (
        b"RTSP/1.0 200 OK\r\nCSeq: 2\r\nSession: ABC\r\n"
        b"Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n" + interleaved
    )
    builder.tcp(CAMERA, CLIENT, 554, 40000, server_seq, response, ack=setup_seq)
    builder.write(capture)
    report = ReconstructionPipeline(PipelineOptions(output_dir=tmp_path / "derived")).reconstruct(
        capture
    )[0]
    assert report.state is ReconstructionState.RECONSTRUCTED_COMPLETE
    assert report.packets_used == 2
