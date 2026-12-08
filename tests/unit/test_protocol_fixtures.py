"""Known-packet fixture tests for RTSP/SDP/RTP/RTCP/ONVIF/SSDP/mDNS/SNMP.

Every fixture is deterministic bytes/text built in
``tests.protocol_simulators.cctv_packets``; the real parsers are run over it.
No socket is opened and no capture file is read.
"""

from __future__ import annotations

from kamkatz.network.flows.models import Endpoint, FlowDirection, FlowKey, PacketRef
from kamkatz.network.protocols.dns import DnsParser
from kamkatz.network.protocols.onvif import OnvifParser
from kamkatz.network.protocols.registry import ParseContext
from kamkatz.network.protocols.rtcp import RtcpParser
from kamkatz.network.protocols.rtp import RtpParser
from kamkatz.network.protocols.rtsp import RtspParser
from kamkatz.network.protocols.sdp import SdpParser
from kamkatz.network.protocols.snmp import SnmpParser
from kamkatz.recon.ssdp_upnp import _parse_ssdp
from tests.protocol_simulators import cctv_packets as packets


def _context(
    payload: bytes,
    *,
    transport: int = 6,
    source_port: int = 40000,
    destination_port: int = 80,
) -> ParseContext:
    flow = FlowKey(
        Endpoint("192.168.1.10", source_port),
        Endpoint("192.168.1.20", destination_port),
        transport,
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


# ------------------------------------------------------------------ RTSP


def test_rtsp_options_request_fixture() -> None:
    observation = RtspParser().parse(_context(packets.RTSP_OPTIONS_REQUEST, destination_port=554))
    assert observation is not None
    assert observation.details["kind"] == "request"
    assert observation.details["method"] == "OPTIONS"
    assert observation.details["headers"]["cseq"] == "1"
    assert "10.0.0.10" in observation.details["uri"]


def test_rtsp_options_response_fixture() -> None:
    observation = RtspParser().parse(
        _context(packets.RTSP_OPTIONS_RESPONSE, destination_port=554)
    )
    assert observation is not None
    assert observation.details["kind"] == "response"
    assert observation.details["status"] == 200
    assert observation.details["headers"]["server"] == "H264DVR"
    assert "DESCRIBE" in observation.details["headers"]["public"]


def test_rtsp_session_token_is_redacted() -> None:
    payload = (
        b"RTSP/1.0 200 OK\r\nSession: 1234567890;timeout=60\r\nCSeq: 3\r\n\r\n"
    )
    observation = RtspParser().parse(_context(payload, destination_port=554))
    assert observation is not None
    assert "1234567890" not in str(observation.details)
    assert observation.details["headers"]["session"].startswith("session-")


# ------------------------------------------------------------------ SDP


def test_sdp_fixture_video_and_audio() -> None:
    observation = SdpParser().parse(
        _context(packets.SDP_H264_SESSION.encode(), destination_port=554)
    )
    assert observation is not None
    assert observation.details["session_name"] == "Main Stream"
    media = observation.details["media"]
    assert [section["type"] for section in media] == ["video", "audio"]
    assert media[0]["payload_types"][0]["encoding"] == "H264"
    assert media[0]["payload_types"][0]["clock_rate"] == 90000


def test_sdp_inside_rtsp_describe_body() -> None:
    observation = SdpParser().parse(
        _context(packets.RTSP_DESCRIBE_RESPONSE, destination_port=554)
    )
    assert observation is not None
    assert observation.details["media"][0]["type"] == "video"


# ------------------------------------------------------------------ RTP / RTCP


def test_rtp_h264_fixture() -> None:
    observation = RtpParser().parse(
        _context(packets.rtp_h264_packet(), transport=17, destination_port=5004)
    )
    assert observation is not None
    assert observation.details["payload_type"] == 96
    assert observation.details["sequence"] == 1234
    assert observation.details["ssrc"] == "0x11223344"
    assert observation.details["codec_hint"] == "unassigned"  # PT 96 is dynamic
    assert observation.details["payload_bytes"] == 8


def test_rtcp_sender_report_fixture() -> None:
    observation = RtcpParser().parse(
        _context(packets.rtcp_sender_report(), transport=17, destination_port=5005)
    )
    assert observation is not None
    assert observation.details["packet_type"] == "sender_report"
    assert observation.details["sender"]["ssrc"] == "0x11223344"
    assert observation.details["sender"]["packet_count"] == 100


def test_rtcp_receiver_report_fixture() -> None:
    observation = RtcpParser().parse(
        _context(packets.rtcp_receiver_report(), transport=17, destination_port=5005)
    )
    assert observation is not None
    assert observation.details["packet_type"] == "receiver_report"
    assert observation.details["reports"][0]["ssrc"] == "0x55667788"
    assert observation.details["reports"][0]["packets_lost"] == 25
    assert observation.details["reports"][0]["jitter"] == 123


# ------------------------------------------------------------------ ONVIF SOAP


def test_onvif_probe_matches_fixture_is_discovery() -> None:
    observation = OnvifParser().parse(
        _context(packets.ONVIF_PROBE_MATCHES, transport=17, destination_port=3702)
    )
    assert observation is not None
    assert observation.protocol == "onvif-ws-discovery"
    assert observation.details["action"] == "ProbeMatches"
    assert observation.details["discovery"] is True
    assert observation.details["xaddrs"] == ["http://10.0.0.10:80/onvif/device_service"]
    assert observation.details["endpoint_reference"] == "urn:uuid:lab-camera-0001"


def test_onvif_get_device_information_fixture() -> None:
    observation = OnvifParser().parse(
        _context(packets.ONVIF_GET_DEVICE_INFORMATION_RESPONSE)
    )
    assert observation is not None
    assert observation.protocol == "onvif-soap"
    assert observation.details["action"] == "GetDeviceInformationResponse"
    assert observation.details["device"]["Manufacturer"] == "Acme"
    assert observation.details["device"]["Model"] == "ACME-1"
    # Serial numbers are never extracted into metadata.
    assert "SN-SECRET" not in str(observation.details)


# ------------------------------------------------------------------ SSDP / mDNS


def test_ssdp_search_response_fixture() -> None:
    response = _parse_ssdp(packets.SSDP_SEARCH_RESPONSE, "10.0.0.10", 1900, b"")
    assert response.st == "urn:schemas-upnp-org:device:Basic:1"
    assert response.usn.startswith("uuid:cam-1")
    assert response.location == "http://10.0.0.10:49152/desc.xml"
    assert "IpCamera" in response.server


def test_ssdp_notify_fixture_parses_headers() -> None:
    response = _parse_ssdp(packets.SSDP_NOTIFY, "10.0.0.10", 1900, b"")
    assert response.location == "http://10.0.0.10:49152/desc.xml"
    assert response.cache_control == "max-age=1800"
    assert response.usn.startswith("uuid:cam-1")


def test_mdns_response_fixture() -> None:
    # mDNS is DNS wire format on port 5353; the DNS parser decodes it.
    observation = DnsParser().parse(
        _context(packets.mdns_response(), transport=17, source_port=5353, destination_port=5353)
    )
    assert observation is not None
    assert observation.details["response"] is True
    answers = observation.details["answers"]
    ptr = next(answer for answer in answers if answer["type"] == 12)
    assert ptr["value"] == "Cam-1._http._tcp.local"
    srv = next(answer for answer in answers if answer["type"] == 33)
    assert "80 cam.local" in srv["value"]
    txt = next(answer for answer in answers if answer["type"] == 16)
    assert txt["value"] == "model=IPC-1"


# ------------------------------------------------------------------ SNMP


def test_snmp_v2c_response_fixture() -> None:
    observation = SnmpParser().parse(
        _context(packets.snmp_v2c_get_response(), transport=17, destination_port=161)
    )
    assert observation is not None
    assert observation.details["version"] == "2c"
    assert observation.details["pdu"] == "response"
    assert observation.details["community"] == "[REDACTED]"
    assert "public" not in str(observation.details)
    oids = [varbind["oid"] for varbind in observation.details["varbinds"]]
    assert oids == ["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.3.0"]
    assert "Acme IP Camera" in observation.details["varbinds"][0]["value"]
