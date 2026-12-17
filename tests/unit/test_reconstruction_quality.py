"""Code-only tests for the blueprint 05 section 7 quality/coverage report."""

from __future__ import annotations

import ipaddress
import struct
from pathlib import Path

import pytest

from kamkatz.network.analysis.models import ReconstructionState
from kamkatz.network.capture.pcapng import write_pcapng
from kamkatz.network.flows.models import PacketRef
from kamkatz.network.reconstruction.models import (
    QUALITY_STATUSES,
    QualityReport,
    ReconstructionError,
    RtpPacket,
    quality_status,
)
from kamkatz.network.reconstruction.pipeline import PipelineOptions, ReconstructionPipeline
from kamkatz.network.reconstruction.rtp import group_rtp_packets

CAMERA = "192.168.1.10"
CLIENT = "192.168.1.50"

SPS = b"\x67\x42\x00\x1e\x95\xa8\x14\x01\x6e\x40"
PPS = b"\x68\xce\x38\x80"
IDR = b"\x65" + bytes(range(1, 20))
SLICE = b"\x41" + bytes(range(30, 45))

REQUIRED_FIELDS = {
    "source_capture_sha256",
    "association_confidence",
    "codec_evidence",
    "time_interval",
    "packet_coverage",
    "missing_packets",
    "estimated_affected_frames",
    "keyframe_availability",
    "audio_availability",
    "timestamp_quality",
    "reconstructed_output_sha256",
    "status",
}


# ------------------------------------------------------------------ capture builders


def _mac(text: str) -> bytes:
    return bytes.fromhex(text)


def _ethernet(payload: bytes) -> bytes:
    return _mac("001122334455") + _mac("66778899aabb") + struct.pack("!H", 0x0800) + payload


def _ipv4(source: str, destination: str, protocol: int, payload: bytes) -> bytes:
    return (
        bytes([0x45, 0])
        + struct.pack("!H", 20 + len(payload))
        + b"\x00\x01\x40\x00"
        + bytes([64, protocol])
        + b"\x00\x00"
        + ipaddress.IPv4Address(source).packed
        + ipaddress.IPv4Address(destination).packed
        + payload
    )


def _udp(source_port: int, destination_port: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", source_port, destination_port, 8 + len(payload), 0) + payload


def _tcp(source_port: int, destination_port: int, sequence: int, payload: bytes, *, ack: int = 0) -> bytes:
    return (
        struct.pack("!HHIIBBHHH", source_port, destination_port, sequence, ack, 5 << 4, 0x18, 4096, 0, 0)
        + payload
    )


def _rtp(sequence: int, timestamp: int, ssrc: int, payload_type: int, payload: bytes) -> bytes:
    return (
        bytes([0x80, 0x80 | (payload_type & 0x7F)]) + struct.pack("!HII", sequence, timestamp, ssrc) + payload
    )


def _stap_a(*units: bytes) -> bytes:
    return b"\x78" + b"".join(len(unit).to_bytes(2, "big") + unit for unit in units)


class _Builder:
    def __init__(self) -> None:
        self.packets: list[bytes] = []

    def _add(self, frame: bytes) -> None:
        self.packets.append(frame)

    def udp(self, sport: int, dport: int, payload: bytes) -> None:
        self._add(_ethernet(_ipv4(CAMERA, CLIENT, 17, _udp(sport, dport, payload))))

    def tcp(
        self,
        source: str,
        destination: str,
        sport: int,
        dport: int,
        sequence: int,
        payload: bytes,
        *,
        ack: int = 0,
    ) -> int:
        self._add(_ethernet(_ipv4(source, destination, 6, _tcp(sport, dport, sequence, payload, ack=ack))))
        return sequence + len(payload)

    def write(self, path: Path) -> None:
        write_pcapng(path, self.packets, timestamps=[float(i + 1) for i in range(len(self.packets))])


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
        sdp_lines.append("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=")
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
        (103, 12000, SLICE),
        (110, 33000, SLICE),
    )
    for sequence, timestamp, payload in media:
        if sequences is not None and sequence not in sequences:
            continue
        if sequence in dropped:
            continue
        builder.udp(50000, 40000, _rtp(sequence, timestamp, 0xAAAA, 96, payload))
    builder.write(path)


def _pipeline(tmp_path: Path) -> ReconstructionPipeline:
    return ReconstructionPipeline(PipelineOptions(output_dir=tmp_path / "derived"))


# ------------------------------------------------------------------ model shape


def test_quality_report_has_exactly_the_required_fields():
    report = QualityReport(
        source_capture_sha256="a" * 64,
        association_confidence="high",
        codec_evidence=("rtpmap codec H264",),
        time_interval={"start": 1.0, "end": 2.0, "duration": 1.0},
        packet_coverage={"used": 1, "expected": 1},
        missing_packets=0,
        estimated_affected_frames=0,
        keyframe_availability=True,
        audio_availability=False,
        timestamp_quality="monotonic",
        reconstructed_output_sha256="b" * 64,
        status="complete",
    )
    payload = report.to_dict()
    assert set(payload) == REQUIRED_FIELDS
    assert payload["status"] in QUALITY_STATUSES
    # JSON-shaped values only (lists/dicts, not tuples).
    assert isinstance(payload["codec_evidence"], list)


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        (ReconstructionState.RECONSTRUCTED_COMPLETE, "complete"),
        (ReconstructionState.RECONSTRUCTED_WITH_GAPS, "partial"),
        (ReconstructionState.PARTIAL, "partial"),
        (ReconstructionState.INSUFFICIENT_CAPTURE, "insufficient-data"),
        (ReconstructionState.UNSUPPORTED_CODEC, "unsupported"),
        (ReconstructionState.ENCRYPTED, "unsupported"),
        (ReconstructionState.FAILED, "insufficient-data"),
        (ReconstructionState.ELIGIBLE, "insufficient-data"),
    ],
)
def test_quality_status_mapping(state, expected):
    assert quality_status(state) == expected
    assert expected in QUALITY_STATUSES


def test_quality_report_rejects_unknown_status_and_bad_hash():
    with pytest.raises(ReconstructionError):
        QualityReport(source_capture_sha256="a" * 64, association_confidence="high", status="done")
    with pytest.raises(ReconstructionError):
        QualityReport(source_capture_sha256="not-a-hash", association_confidence="high")
    with pytest.raises(ReconstructionError):
        QualityReport(source_capture_sha256="a" * 64, association_confidence="")
    with pytest.raises(ReconstructionError):
        QualityReport(
            source_capture_sha256="a" * 64,
            association_confidence="high",
            estimated_affected_frames=-1,
        )


def test_quality_accepts_an_absent_output_hash():
    report = QualityReport(source_capture_sha256="a" * 64, association_confidence="low")
    assert report.to_dict()["reconstructed_output_sha256"] == ""


# ------------------------------------------------------------------ pipeline statuses


def test_complete_capture_reports_complete_quality(tmp_path: Path):
    capture = tmp_path / "complete.pcapng"
    _write_h264_capture(capture)
    report = _pipeline(tmp_path).reconstruct(capture)[0]
    quality = report.quality
    assert quality is not None
    payload = quality.to_dict()
    assert set(payload) == REQUIRED_FIELDS
    assert payload["status"] == "complete"
    assert payload["missing_packets"] == 0
    assert payload["packet_coverage"]["fraction"] == 1.0
    assert payload["keyframe_availability"] is True
    assert payload["audio_availability"] is False
    assert payload["association_confidence"] == "high"
    assert payload["codec_evidence"]
    assert payload["time_interval"] is not None
    assert payload["timestamp_quality"] == "monotonic"
    assert payload["estimated_affected_frames"] == 0
    assert payload["reconstructed_output_sha256"] == report.artifact_sha256


def test_gapped_capture_reports_partial_and_counts_missing(tmp_path: Path):
    capture = tmp_path / "gapped.pcapng"
    _write_h264_capture(capture, dropped=(102,))
    quality = _pipeline(tmp_path).reconstruct(capture)[0].quality
    assert quality is not None
    assert quality.status == "partial"
    assert quality.missing_packets == 1
    assert quality.estimated_affected_frames is not None
    assert quality.estimated_affected_frames >= 1


def test_sparse_capture_is_never_complete(tmp_path: Path):
    capture = tmp_path / "sparse.pcapng"
    _write_h264_capture(capture, sequences=(100, 110))
    quality = _pipeline(tmp_path).reconstruct(capture)[0].quality
    assert quality is not None
    assert quality.status in ("partial", "insufficient-data")
    assert quality.status != "complete"
    assert quality.reconstructed_output_sha256 == ""


def test_unsupported_codec_reports_unsupported(tmp_path: Path):
    capture = tmp_path / "mjpeg.pcapng"
    builder = _Builder()
    _rtsp_session(builder, payload_type=26, codec="JPEG")
    for sequence in (1, 2):
        builder.udp(50000, 40000, _rtp(sequence, 3000 * sequence, 0xCCCC, 26, b"\xff\xd8\xff"))
    builder.write(capture)
    quality = _pipeline(tmp_path).reconstruct(capture)[0].quality
    assert quality is not None
    assert quality.status == "unsupported"
    assert quality.keyframe_availability is False
    assert quality.reconstructed_output_sha256 == ""


def test_encrypted_capture_is_unsupported_and_not_reconstructed(tmp_path: Path):
    capture = tmp_path / "srtp.pcapng"
    _write_h264_capture(capture, crypto=True)
    report = _pipeline(tmp_path).reconstruct(capture)[0]
    assert report.state is ReconstructionState.ENCRYPTED
    assert report.artifacts == ()
    assert report.quality is not None
    assert report.quality.status == "unsupported"
    assert report.quality.reconstructed_output_sha256 == ""


def test_audio_track_makes_audio_available(tmp_path: Path):
    capture = tmp_path / "audio.pcapng"
    builder = _Builder()
    _rtsp_session(builder)
    _rtsp_session(builder, client_port=40002, server_port=50002, payload_type=0, codec="PCMU", clock=8000)
    builder.udp(50000, 40000, _rtp(100, 3000, 0xAAAA, 96, _stap_a(SPS, PPS)))
    builder.udp(50000, 40000, _rtp(101, 6000, 0xAAAA, 96, IDR))
    builder.udp(50002, 40002, _rtp(1, 160, 0xBBBB, 0, b"\x00" * 160))
    builder.write(capture)
    reports = _pipeline(tmp_path).reconstruct(capture)
    video = next(item for item in reports if item.codec.value == "h264")
    assert video.quality is not None
    assert video.quality.audio_availability is True


def test_pipeline_degrades_when_ffmpeg_is_absent(tmp_path: Path, monkeypatch):
    from kamkatz.network.reconstruction import ffmpeg as ffmpeg_module

    monkeypatch.setattr(ffmpeg_module.shutil, "which", lambda name: None)
    capture = tmp_path / "complete.pcapng"
    _write_h264_capture(capture)
    report = _pipeline(tmp_path).reconstruct(capture)[0]
    # The built-in muxer still packages the stream; absence never fails it.
    assert {artifact.container for artifact in report.artifacts} == {"annexb", "mpegts"}
    assert any("ffmpeg packaging unavailable" in item for item in report.limitations)
    assert report.quality is not None
    assert report.quality.status == "complete"


def test_pipeline_uses_ffmpeg_packaging_when_available(tmp_path: Path):
    stub = tmp_path / "ffmpeg-stub"
    stub.write_text('#!/bin/sh\nfor last do :; done\nprintf "FAKE-TS-DATA" > "$last"\n')
    stub.chmod(0o755)
    capture = tmp_path / "complete.pcapng"
    _write_h264_capture(capture)
    pipeline = ReconstructionPipeline(PipelineOptions(output_dir=tmp_path / "derived", ffmpeg=str(stub)))
    report = pipeline.reconstruct(capture)[0]
    mpegts = next(item for item in report.artifacts if item.container == "mpegts")
    assert Path(mpegts.path).read_bytes() == b"FAKE-TS-DATA"
    assert report.quality is not None
    assert report.quality.reconstructed_output_sha256 == mpegts.sha256
    assert not any("ffmpeg packaging unavailable" in item for item in report.limitations)


def test_quality_report_is_deterministic(tmp_path: Path):
    capture = tmp_path / "complete.pcapng"
    _write_h264_capture(capture)
    pipeline = _pipeline(tmp_path)
    first = pipeline.reconstruct(capture)[0].quality
    second = pipeline.reconstruct(capture)[0].quality
    assert first is not None and second is not None
    assert first.to_dict() == second.to_dict()


# ------------------------------------------------------------------ SSRC/payload grouping


def _rtp_packet(index: int, *, ssrc: int, payload_type: int) -> RtpPacket:
    return RtpPacket(
        packet=PacketRef(index=index, timestamp=float(index)),
        sequence=index,
        timestamp=index,
        marker=False,
        payload_type=payload_type,
        ssrc=ssrc,
        payload=b"x",
    )


def test_group_rtp_packets_by_ssrc_and_payload_type():
    packets = [
        _rtp_packet(0, ssrc=2, payload_type=96),
        _rtp_packet(1, ssrc=1, payload_type=97),
        _rtp_packet(2, ssrc=2, payload_type=96),
        _rtp_packet(3, ssrc=1, payload_type=97),
    ]
    groups = group_rtp_packets(packets)
    assert list(groups) == [(1, 97), (2, 96)]
    assert [packet.packet.index for packet in groups[(1, 97)]] == [1, 3]
    assert [packet.packet.index for packet in groups[(2, 96)]] == [0, 2]
    assert sum(len(group) for group in groups.values()) == len(packets)


def test_group_rtp_packets_empty():
    assert group_rtp_packets([]) == {}
