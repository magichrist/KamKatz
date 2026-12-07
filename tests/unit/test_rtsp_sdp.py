"""Unit tests for kamkatz.recon.rtsp: RTSP client, SDP parser, states.

No real network is used: asyncio.open_connection is monkeypatched to return
canned RTSP/SDP responses.  Code files only -- no documentation is read and no
sockets are opened.
"""

from __future__ import annotations

import asyncio

from kamkatz.core.models import Device, Service, Severity
from kamkatz.core.net import NetConfig
from kamkatz.recon import rtsp
from kamkatz.recon.rtsp import (
    ProbeOutcome,
    RTSPClient,
    RTSPState,
    parse_sdp,
)


class _FakeReader:
    def __init__(self, data: bytes) -> None:
        self._data = data

    async def read(self, _n: int) -> bytes:
        return self._data


class _FakeWriter:
    def __init__(self) -> None:
        self.sent: list[bytes] = []

    def write(self, data: bytes) -> None:
        self.sent.append(data)

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        return None

    async def wait_closed(self) -> None:
        return None


def _install_responses(monkeypatch, responses: list[bytes]) -> None:
    """Monkeypatch asyncio.open_connection to yield canned replies in order."""
    iterator = iter(responses)

    async def fake_open_connection(host: str, port: int, **_kwargs: object):
        try:
            data = next(iterator)
        except StopIteration:
            data = b""
        return _FakeReader(data), _FakeWriter()

    monkeypatch.setattr(asyncio, "open_connection", fake_open_connection)


# ------------------------------------------------------------------ SDP parser


def test_parse_sdp_multiple_tracks_video_and_audio() -> None:
    sdp = (
        "v=0\r\n"
        "o=- 123456 123456 IN IP4 10.0.0.1\r\n"
        "s=Camera Stream\r\n"
        "c=IN IP4 0.0.0.0\r\n"
        "t=0 0\r\n"
        "m=video 0 RTP/AVP 96\r\n"
        "a=rtpmap:96 H264/90000\r\n"
        "a=control:streamid=0\r\n"
        "m=audio 5002 RTP/AVP 0\r\n"
        "a=rtpmap:0 PCMU/8000\r\n"
    )
    parsed = parse_sdp(sdp)
    assert parsed.version == 0
    assert len(parsed.media) == 2
    video = parsed.video_tracks[0]
    assert video.media_type == "video"
    assert video.camera_codec == "H264"
    assert video.rtpmap[96] == ("H264", 90000)
    audio = parsed.audio_tracks[0]
    assert audio.camera_codec is None  # PCMU is not a camera codec
    assert parsed.camera_tracks == [video]


def test_parse_sdp_h265_and_mjpeg() -> None:
    sdp = (
        "m=video 0 RTP/AVP 97\r\n"
        "a=rtpmap:97 H265/90000\r\n"
        "m=video 0 RTP/AVP 98\r\n"
        "a=rtpmap:98 MJPEG/90000\r\n"
    )
    parsed = parse_sdp(sdp)
    codecs = [m.camera_codec for m in parsed.camera_tracks]
    assert codecs == ["H265", "MJPEG"]


def test_parse_sdp_malformed_yields_empty_sdp() -> None:
    for bad in ["", "not sdp at all", "v=0\r\nm=video\r\n", "m=video 0 RTP/AVP\r\n"]:
        parsed = parse_sdp(bad)
        assert isinstance(parsed, rtsp.SDP)
        # malformed media lines should not raise; at most empty/no tracks
        assert parsed.has_media is False or parsed.camera_tracks == []


def test_parse_sdp_multicast_and_tcp_hints() -> None:
    sdp = (
        "m=video 5004 RTP/AVP/TCP 96\r\n"
        "c=IN IP4 239.255.1.1\r\n"
        "a=rtpmap:96 H264/90000\r\n"
    )
    parsed = parse_sdp(sdp)
    assert parsed.connection_address.startswith("239.")


# ------------------------------------------------------------------ RTSP client states


def _device(host: str = "10.0.0.10", port: int = 554, vendor: str = "") -> Device:
    dev = Device(host=host)
    dev.services.append(Service(port=port, name="rtsp"))
    dev.vendor = vendor
    return dev


async def test_options_parses_server_and_public(monkeypatch) -> None:
    reply = (
        b"RTSP/1.0 200 OK\r\n"
        b"Server: GoAhead/2.5\r\n"
        b"Public: OPTIONS, DESCRIBE, SETUP, TEARDOWN, PLAY\r\n"
        b"CSeq: 1\r\n\r\n"
    )
    _install_responses(monkeypatch, [reply])
    client = RTSPClient("10.0.0.10", 554, NetConfig())
    result = await client.options()
    assert result.status == 200
    assert result.server == "GoAhead/2.5"
    assert "DESCRIBE" in result.public
    assert client.last_server == "GoAhead/2.5"


async def test_describe_200_with_sdp_transitions_to_described_path(monkeypatch) -> None:
    reply = (
        b"RTSP/1.0 200 OK\r\n"
        b"Content-Type: application/sdp\r\n"
        b"CSeq: 2\r\n\r\n"
        b"v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n"
    )
    _install_responses(monkeypatch, [reply])
    client = RTSPClient("10.0.0.10", 554, NetConfig())
    result = await client.describe("/stream")
    assert result.status == 200
    assert result.state is RTSPState.DESCRIBED_PATH
    assert result.sdp is not None
    assert result.sdp.has_media
    assert result.sdp.camera_tracks[0].camera_codec == "H264"


async def test_describe_401_digest_retries_with_credentials(monkeypatch) -> None:
    challenge = (
        b"RTSP/1.0 401 Unauthorized\r\n"
        b'WWW-Authenticate: Digest realm="cam", nonce="abc123"\r\n'
        b"CSeq: 2\r\n\r\n"
    )
    success = (
        b"RTSP/1.0 200 OK\r\n"
        b"Content-Type: application/sdp\r\n"
        b"CSeq: 3\r\n\r\n"
        b"v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n"
    )
    _install_responses(monkeypatch, [challenge, success])
    client = RTSPClient(
        "10.0.0.10", 554, NetConfig(), credentials=("admin", "1234"),
    )
    result = await client.describe("/stream")
    assert result.status == 200
    assert result.state is RTSPState.AUTHENTICATED_PATH
    assert result.sdp is not None
    assert client.state is RTSPState.AUTHENTICATED_PATH


async def test_describe_403_and_404_stay_candidate(monkeypatch) -> None:
    for status in (403, 404):
        reply = f"RTSP/1.0 {status} Not Found\r\nCSeq: 1\r\n\r\n".encode()
        _install_responses(monkeypatch, [reply])
        client = RTSPClient("10.0.0.10", 554, NetConfig())
        result = await client.describe("/nope")
        assert result.status == status
        assert result.state is RTSPState.CANDIDATE_PATH


async def test_describe_http_200_error_page_without_sdp_is_not_a_stream(monkeypatch) -> None:
    # An HTTP server answering on the RTSP port with an HTML error page: 200 but
    # no SDP media description -> must NOT be reported as an accessible stream.
    reply = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/html\r\n"
        b"\r\n"
        b"<html><body>Not Found</body></html>\r\n"
    )
    _install_responses(monkeypatch, [reply])
    client = RTSPClient("10.0.0.10", 554, NetConfig())
    result = await client.describe("/stream")
    # RTSP client only parses RTSP status lines; an HTTP response is not a valid
    # RTSP reply, so status is 0 and no SDP is parsed.
    assert result.status == 0
    assert result.state is RTSPState.CANDIDATE_PATH
    assert result.sdp is None


async def test_probe_path_classifies_and_builds_stream_url(monkeypatch) -> None:
    reply = (
        b"RTSP/1.0 200 OK\r\n"
        b"Content-Type: application/sdp\r\n"
        b"CSeq: 1\r\n\r\n"
        b"v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n"
        b"a=control:streamid=0\r\n"
    )
    _install_responses(monkeypatch, [reply])
    client = RTSPClient("10.0.0.10", 554, NetConfig())
    outcome = await client.probe_path("/live")
    assert isinstance(outcome, ProbeOutcome)
    assert outcome.status == 200
    assert outcome.state is RTSPState.DESCRIBED_PATH
    assert outcome.streams  # a stream URL was derived from the control attribute


# ------------------------------------------------------------------ discover_streams (legacy API still works)


async def test_discover_streams_reports_no_auth_stream(monkeypatch) -> None:
    options = (
        b"RTSP/1.0 200 OK\r\nPublic: DESCRIBE\r\nCSeq: 1\r\n\r\n"
    )
    describe = (
        b"RTSP/1.0 200 OK\r\nContent-Type: application/sdp\r\nCSeq: 2\r\n\r\n"
        b"v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n"
    )
    _install_responses(monkeypatch, [options, describe])
    dev = _device(vendor="Axis")
    cfg = NetConfig()
    findings = await rtsp.discover_streams(dev, 554, cfg, paths=["/axis-media/media.amp"])
    assert len(findings) == 1
    assert findings[0].severity is Severity.HIGH
    assert findings[0].confidence.name == "CONFIRMED"
    assert dev.rtsp_streams
    assert "rtsp://10.0.0.10:554/axis-media/media.amp" in dev.rtsp_streams


async def test_discover_streams_default_credentials(monkeypatch) -> None:
    options = (
        b"RTSP/1.0 200 OK\r\nPublic: DESCRIBE\r\nCSeq: 1\r\n\r\n"
    )
    challenge = (
        b"RTSP/1.0 401 Unauthorized\r\n"
        b'WWW-Authenticate: Basic realm="cam"\r\nCSeq: 2\r\n\r\n'
    )
    success = (
        b"RTSP/1.0 200 OK\r\nContent-Type: application/sdp\r\nCSeq: 3\r\n\r\n"
        b"v=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\n"
    )
    _install_responses(monkeypatch, [options, challenge, success])
    dev = _device(vendor="Hikvision")
    cfg = NetConfig()
    findings = await rtsp.discover_streams(
        dev, 554, cfg, credentials=[("admin", "1234"), ("user", "pass")],
    )
    assert len(findings) == 1
    assert findings[0].severity is Severity.CRITICAL
    assert findings[0].source == "default-credentials"


async def test_rtsp_options_legacy_function(monkeypatch) -> None:
    reply = b"RTSP/1.0 200 OK\r\nServer: Vivotek\r\nCSeq: 1\r\n\r\n"
    _install_responses(monkeypatch, [reply])
    raw = await rtsp.rtsp_options("10.0.0.10", 554, NetConfig())
    assert "Vivotek" in raw
