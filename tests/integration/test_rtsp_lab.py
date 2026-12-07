"""RTSP lab: real SDP parser and RTSP client against the in-memory simulator.

Covers OPTIONS, DESCRIBE, 401 Basic/Digest, 403, 404, malformed SDP, multiple
tracks, H.264/H.265/MJPEG, TCP-interleaved / UDP-RTP / multicast hints, server
banners, changing nonces, slow responses, partial reads, chunking, large SDP
and an invalid Content-Length.

Rule under test: a bare status line is never proof of a stream, and malformed
or timed-out input never crashes.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from kamkatz.core.net import NetConfig
from kamkatz.recon.rtsp import RTSPClient, RTSPState, parse_sdp
from tests.protocol_simulators.rtsp_sim import MAX_SDP_BYTES, RTSPSimulator

CFG = NetConfig(timeout=0.5, connect_timeout=0.5)
GOLDEN = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "lab" / "golden"


def test_golden_sdp_fixture() -> None:
    sdp = parse_sdp((GOLDEN / "rtsp_describe_h264.sdp").read_text(encoding="utf-8"))
    assert sdp.camera_codec == "H264"
    assert sdp.video_tracks[0].control == "trackID=0"


def _patch_connection(monkeypatch, sim: RTSPSimulator, **kwargs) -> None:
    monkeypatch.setattr(asyncio, "open_connection", sim.fake_open_connection(**kwargs))


# --------------------------------------------------------------------------- SDP parsing
@pytest.mark.parametrize(
    ("factory", "codec"),
    [("sdp_h264", "H264"), ("sdp_h265", "H265"), ("sdp_mjpeg", "JPEG")],
)
def test_parse_sdp_codec_variants(factory: str, codec: str) -> None:
    sim = RTSPSimulator()
    sdp = parse_sdp(getattr(sim, factory)())
    assert sdp.camera_codec == codec
    assert len(sdp.video_tracks) == 1
    assert sdp.has_media


def test_multi_track_sdp() -> None:
    sdp = parse_sdp(RTSPSimulator().sdp_multi_track())
    assert len(sdp.camera_tracks) == 3
    assert len(sdp.audio_tracks) == 1
    assert {track.camera_codec for track in sdp.camera_tracks} == {"H264", "H265", "JPEG"}


def test_tcp_interleaved_hint() -> None:
    track = parse_sdp(RTSPSimulator().sdp_tcp_interleaved()).video_tracks[0]
    assert track.camera_codec == "H264"
    assert track.control == "trackID=0"


def test_udp_rtp_metadata_hint() -> None:
    track = parse_sdp(RTSPSimulator().sdp_udp_rtp_metadata()).video_tracks[0]
    assert track.port == 0
    assert track.rtpmap[96] == ("H264", 90000)
    assert track.fmtp[96]
    assert track.attributes["rtcpport"] == "6001"


def test_multicast_hint_is_recorded_but_never_joined() -> None:
    sdp = parse_sdp(RTSPSimulator().sdp_multicast())
    assert sdp.connection_address == "239.255.42.42/32"
    assert sdp.media[0].attributes["connection_address"] == "239.255.42.42/32"


@pytest.mark.parametrize("variant", ["no-media", "truncated-m", "junk", "bad-rtpmap", "empty"])
def test_malformed_sdp_never_crashes(variant: str) -> None:
    sdp = parse_sdp(RTSPSimulator().sdp_malformed(variant))
    assert sdp.camera_codec is None


def test_large_sdp_is_bounded_and_parsed() -> None:
    text = RTSPSimulator().sdp_large(tracks=200)
    assert len(text) <= MAX_SDP_BYTES
    sdp = parse_sdp(text)
    assert len(sdp.video_tracks) == 200


# --------------------------------------------------------------------------- RTSP client
async def test_options_server_banner(monkeypatch) -> None:
    sim = RTSPSimulator()
    _patch_connection(monkeypatch, sim)
    client = RTSPClient("127.0.0.1", 554, CFG)
    result = await client.options()
    assert result.status == 200
    assert result.server == sim.server
    assert "DESCRIBE" in result.public


async def test_describe_200_with_sdp_is_described(monkeypatch) -> None:
    sim = RTSPSimulator()
    _patch_connection(monkeypatch, sim)
    client = RTSPClient("127.0.0.1", 554, CFG)
    result = await client.describe("/live")
    assert result.status == 200
    assert result.state is RTSPState.DESCRIBED_PATH
    assert result.sdp is not None
    assert result.sdp.camera_codec == "H264"


async def test_digest_auth_reaches_authenticated_state(monkeypatch) -> None:
    sim = RTSPSimulator(require_auth=True)
    _patch_connection(monkeypatch, sim)
    client = RTSPClient("127.0.0.1", 554, CFG, credentials=(sim.username, sim.password))
    result = await client.describe("/live")
    assert result.status == 200
    assert result.state is RTSPState.AUTHENTICATED_PATH


async def test_basic_auth_reaches_authenticated_state(monkeypatch) -> None:
    sim = RTSPSimulator(require_auth=True, auth_scheme="basic")
    _patch_connection(monkeypatch, sim)
    client = RTSPClient("127.0.0.1", 554, CFG, credentials=(sim.username, sim.password))
    result = await client.describe("/live")
    assert result.status == 200
    assert result.state is RTSPState.AUTHENTICATED_PATH


async def test_wrong_credentials_stay_candidate(monkeypatch) -> None:
    sim = RTSPSimulator(require_auth=True)
    _patch_connection(monkeypatch, sim)
    client = RTSPClient("127.0.0.1", 554, CFG, credentials=(sim.username, "wrong"))
    result = await client.describe("/live")
    assert result.status == 401
    assert result.state is RTSPState.CANDIDATE_PATH


async def test_nonce_rotation_bounds_the_retry(monkeypatch) -> None:
    sim = RTSPSimulator(require_auth=True, rotate_nonce_on_challenge=True)
    _patch_connection(monkeypatch, sim)
    client = RTSPClient("127.0.0.1", 554, CFG, credentials=(sim.username, sim.password))
    result = await client.describe("/live")
    assert result.status == 401
    assert result.state is RTSPState.CANDIDATE_PATH


@pytest.mark.parametrize(("path", "status"), [("/protected", 403), ("/missing", 404)])
async def test_forbidden_and_not_found_never_describe(monkeypatch, path: str, status: int) -> None:
    sim = RTSPSimulator()
    _patch_connection(monkeypatch, sim)
    client = RTSPClient("127.0.0.1", 554, CFG)
    result = await client.describe(path)
    assert result.status == status
    assert result.state is RTSPState.CANDIDATE_PATH


async def test_malformed_sdp_on_200_never_confirms(monkeypatch) -> None:
    sim = RTSPSimulator(sdp_override=RTSPSimulator().sdp_malformed("no-media"))
    _patch_connection(monkeypatch, sim)
    client = RTSPClient("127.0.0.1", 554, CFG)
    outcome = await client.probe_path("/live")
    assert outcome.status == 200
    assert outcome.state is RTSPState.CANDIDATE_PATH
    assert outcome.streams == []


async def test_partial_and_chunked_reads_never_confirm(monkeypatch) -> None:
    sim = RTSPSimulator()
    _patch_connection(monkeypatch, sim, mode="partial", partial_bytes=24)
    client = RTSPClient("127.0.0.1", 554, CFG)
    assert (await client.describe("/live")).state is RTSPState.CANDIDATE_PATH

    _patch_connection(monkeypatch, sim, mode="chunked")
    assert (await client.describe("/live")).state is RTSPState.CANDIDATE_PATH


@pytest.mark.parametrize("mode", ["timeout", "reset"])
async def test_timeout_and_reset_return_status_zero(monkeypatch, mode: str) -> None:
    sim = RTSPSimulator()
    _patch_connection(monkeypatch, sim, mode=mode)
    client = RTSPClient("127.0.0.1", 554, CFG)
    result = await client.describe("/live")
    assert result.status == 0
    assert result.state is RTSPState.CANDIDATE_PATH


async def test_invalid_content_length_never_crashes(monkeypatch) -> None:
    sim = RTSPSimulator(describe_content_length=9999)
    _patch_connection(monkeypatch, sim)
    client = RTSPClient("127.0.0.1", 554, CFG)
    result = await client.describe("/live")
    assert result.status == 200
    assert result.sdp is not None
    assert result.sdp.camera_codec == "H264"


async def test_slow_response_still_parses(monkeypatch) -> None:
    sim = RTSPSimulator()
    _patch_connection(monkeypatch, sim, mode="slow")
    client = RTSPClient("127.0.0.1", 554, CFG)
    result = await client.describe("/live")
    assert result.state is RTSPState.DESCRIBED_PATH


async def test_probe_path_reports_streams_only_for_camera_tracks(monkeypatch) -> None:
    sim = RTSPSimulator(sdp_override=RTSPSimulator().sdp_multi_track())
    _patch_connection(monkeypatch, sim)
    client = RTSPClient("127.0.0.1", 554, CFG)
    outcome = await client.probe_path("/live")
    assert len(outcome.streams) == 3
    assert outcome.state is RTSPState.DESCRIBED_PATH
    assert outcome.state is not RTSPState.CONTENT_VERIFIED_STREAM
