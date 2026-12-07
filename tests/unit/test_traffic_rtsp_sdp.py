"""Code-only tests for RTSP and SDP parsing."""

from __future__ import annotations

from kamkatz.network.flows.models import Endpoint, FlowDirection, FlowKey, PacketRef
from kamkatz.network.protocols.registry import ParseContext
from kamkatz.network.protocols.rtsp import RtspParser
from kamkatz.network.protocols.sdp import SdpParser


def _context(payload: bytes, *, transport: int = 6, source_port: int = 40000, destination_port: int = 554):
    flow = FlowKey(
        Endpoint("192.168.1.10", source_port), Endpoint("192.168.1.20", destination_port), transport
    )
    return ParseContext(
        flow=flow,
        direction=FlowDirection.FORWARD,
        payload=payload,
        packet_refs=(PacketRef(index=0, timestamp=1.0),),
        source_port=source_port,
        destination_port=destination_port,
        transport=transport,
    )


RTSP_REQUEST = (
    b"DESCRIBE rtsp://admin:hunter2@192.168.1.20:554/Streaming/Channels/101 RTSP/1.0\r\n"
    b"CSeq: 2\r\n"
    b"Session: 12345678ABCDEF\r\n"
    b'Transport: RTP/AVP;unicast;client_port=40000-40001;server_port=50000-50001;mode="PLAY"\r\n'
    b"User-Agent: VLC\r\n\r\n"
)

RTSP_RESPONSE = (
    b"RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Type: application/sdp\r\nContent-Length: 42\r\n\r\nv=0\r\n"
)

SDP_BODY = (
    "v=0\r\n"
    "o=- 123 1 IN IP4 192.168.1.20\r\n"
    "s=Session\r\n"
    "c=IN IP4 192.168.1.20\r\n"
    "t=0 0\r\n"
    "m=video 0 RTP/AVP 96\r\n"
    "a=rtpmap:96 H264/90000\r\n"
    "a=fmtp:96 packetization-mode=1;profile-level-id=42e01e\r\n"
    "a=control:rtsp://admin:hunter2@192.168.1.20/stream\r\n"
    "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:abcdef\r\n"
    "m=audio 0 RTP/AVP 0\r\n"
    "a=rtpmap:0 PCMU/8000\r\n"
)


def test_rtsp_request_metadata():
    observation = RtspParser().parse(_context(RTSP_REQUEST))
    assert observation is not None
    assert observation.details["method"] == "DESCRIBE"
    assert "hunter2" not in str(observation.details)
    assert observation.details["headers"]["session"].startswith("session-")
    assert "12345678ABCDEF" not in str(observation.details)
    transport = observation.details["transport"]
    assert transport["protocol"] == "RTP/AVP"
    assert transport["client_port"] == [40000, 40001]
    assert transport["server_port"] == [50000, 50001]
    assert transport["cast"] == "unicast"


def test_rtsp_interleaved_transport():
    payload = (
        b"SETUP rtsp://192.168.1.20/stream RTSP/1.0\r\n"
        b"CSeq: 3\r\n"
        b"Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n\r\n"
    )
    observation = RtspParser().parse(_context(payload))
    assert observation is not None
    assert observation.details["transport"]["interleaved"] == [0, 1]


def test_rtsp_response_metadata():
    observation = RtspParser().parse(_context(RTSP_RESPONSE))
    assert observation is not None
    assert observation.details["status"] == 200
    assert observation.details["headers"]["content-type"] == "application/sdp"


def test_rtsp_rejects_http():
    context = _context(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    assert RtspParser().parse(context) is None
    assert context.reasons


def test_rtsp_hostile_header_flood_is_bounded():
    payload = (
        b"OPTIONS * RTSP/1.0\r\n"
        + b"".join(f"X-{index}: value\r\n".encode() for index in range(500))
        + b"\r\n"
    )
    observation = RtspParser().parse(_context(payload))
    assert observation is not None
    assert len(observation.details["headers"]) <= 48


def test_sdp_raw_body():
    observation = SdpParser().parse(_context(SDP_BODY.encode(), destination_port=554))
    assert observation is not None
    media = observation.details["media"]
    assert len(media) == 2
    video = media[0]
    assert video["type"] == "video"
    assert video["crypto"] is True
    assert video["payload_types"][0]["encoding"] == "H264"
    assert video["payload_types"][0]["clock_rate"] == 90000
    assert "packetization-mode" in video["payload_types"][0]["fmtp"]
    assert "hunter2" not in str(observation.details)
    assert media[1]["crypto"] is False


def test_sdp_inside_rtsp_response():
    response = b"RTSP/1.0 200 OK\r\nCSeq: 2\r\nContent-Type: application/sdp\r\n\r\n" + SDP_BODY.encode()
    observation = SdpParser().parse(_context(response))
    assert observation is not None
    assert len(observation.details["media"]) == 2


def test_sdp_rejects_non_sdp():
    context = _context(b"GET / HTTP/1.1\r\n\r\n")
    assert SdpParser().parse(context) is None
    assert context.reasons


def test_sdp_malformed_media_line_does_not_crash():
    observation = SdpParser().parse(_context(b"v=0\r\ns=x\r\nm=video\r\n"))
    assert observation is not None


def test_sdp_truncated_rtpmap_is_ignored():
    text = b"v=0\r\ns=x\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96\r\n"
    observation = SdpParser().parse(_context(text))
    assert observation is not None
    assert observation.details["media"][0]["payload_types"][0]["encoding"] == ""
