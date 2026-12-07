"""Code-only tests for every protocol parser and the parser registry.

Each parser gets a crafted positive fixture, truncated/hostile inputs and a
check that it never raises.  All fixtures are built inline - no network, no
capture files.
"""

from __future__ import annotations

import random
import struct

import pytest

from kamkatz.network.analysis.models import Confidence
from kamkatz.network.flows.models import Endpoint, FlowDirection, FlowKey, PacketRef
from kamkatz.network.protocols import default_registry
from kamkatz.network.protocols.dhcp import DhcpParser
from kamkatz.network.protocols.dns import DnsParser
from kamkatz.network.protocols.http import HttpParser
from kamkatz.network.protocols.ntp import NtpParser
from kamkatz.network.protocols.onvif import OnvifParser
from kamkatz.network.protocols.registry import ParseContext, ParserRegistry
from kamkatz.network.protocols.snmp import SnmpParser
from kamkatz.network.protocols.tls import TlsParser
from kamkatz.network.protocols.vendor import VendorParserRegistry


def _flow(source_port: int = 40000, destination_port: int = 80, transport: int = 6) -> FlowKey:
    return FlowKey(
        Endpoint("192.168.1.10", source_port), Endpoint("192.168.1.20", destination_port), transport
    )


def _context(payload: bytes, *, transport: int = 6, source_port: int = 40000, destination_port: int = 80):
    return ParseContext(
        flow=_flow(source_port, destination_port, transport),
        direction=FlowDirection.FORWARD,
        payload=payload,
        packet_refs=(PacketRef(index=0, timestamp=1.0),),
        source_port=source_port,
        destination_port=destination_port,
        transport=transport,
    )


# ------------------------------------------------------------------ HTTP


def test_http_request_metadata_and_redaction():
    payload = (
        b"GET /snapshot.cgi?token=supersecret&channel=1 HTTP/1.1\r\n"
        b"Host: 192.168.1.20\r\n"
        b"Authorization: Basic dXNlcjpwYXNz\r\n"
        b"User-Agent: test\r\n\r\n"
    )
    observation = HttpParser().parse(_context(payload))
    assert observation is not None
    assert observation.details["method"] == "GET"
    assert "supersecret" not in str(observation.details)
    assert "[REDACTED]" in observation.details["target"]
    assert observation.details["headers"]["authorization"] == "[REDACTED]"
    assert observation.details["headers"]["host"] == "192.168.1.20"


def test_http_response_metadata():
    payload = b'HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm="cam", nonce="abc"\r\n\r\n'
    observation = HttpParser().parse(_context(payload))
    assert observation is not None
    assert observation.details["status"] == 401
    assert "abc" not in str(observation.details)


def test_http_rejects_non_http():
    context = _context(b"\x16\x03\x01\x00\x05hello")
    assert HttpParser().parse(context) is None
    assert context.reasons


# ------------------------------------------------------------------ DNS


def _dns_name(name: str) -> bytes:
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00"


def test_dns_query():
    payload = (
        struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
        + _dns_name("cam.example.com")
        + struct.pack("!HH", 1, 1)
    )
    observation = DnsParser().parse(_context(payload, transport=17, source_port=40000, destination_port=53))
    assert observation is not None
    assert observation.details["response"] is False
    assert observation.details["questions"][0]["name"] == "cam.example.com"
    assert observation.details["questions"][0]["type_name"] == "A"


def test_dns_response_with_compression():
    question = _dns_name("cam.example.com") + struct.pack("!HH", 1, 1)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 10])
    payload = struct.pack("!HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0) + question + answer
    observation = DnsParser().parse(_context(payload, transport=17, destination_port=53))
    assert observation is not None
    assert observation.details["answers"][0]["value"] == "192.0.2.10"
    assert observation.details["answers"][0]["name"] == "cam.example.com"


def test_dns_compression_loop_is_bounded():
    payload = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c"
    context = _context(payload, transport=17, destination_port=53)
    observation = DnsParser().parse(context)
    assert observation is not None
    assert observation.details["truncated"] is True


def test_dns_short_payload_rejected():
    context = _context(b"\x00" * 8, transport=17, destination_port=53)
    assert DnsParser().parse(context) is None
    assert context.reasons


# ------------------------------------------------------------------ DHCP


def _dhcp(message_type: int, *, yiaddr: str = "192.168.1.50") -> bytes:
    import ipaddress

    payload = bytearray(236)
    payload[0] = 1
    payload[1] = 1
    payload[2] = 6
    payload[4:8] = struct.pack("!I", 0xDEADBEEF)
    payload[16:20] = ipaddress.IPv4Address(yiaddr).packed
    payload[28:34] = b"\x00\x11\x22\x33\x44\x55"
    options = (
        bytes([53, 1, message_type])
        + bytes([50, 4])
        + ipaddress.IPv4Address("192.168.1.50").packed
        + bytes([54, 4])
        + ipaddress.IPv4Address("192.168.1.1").packed
        + bytes([12, 4])
        + b"cam1"
        + bytes([51, 4])
        + struct.pack("!I", 3600)
        + bytes([61, 7, 1])
        + b"\x00\x11\x22\x33\x44\x55"
        + bytes([55, 3, 1, 3, 6])
        + bytes([255])
    )
    return bytes(payload) + b"\x63\x82\x53\x63" + options


def test_dhcp_discover():
    observation = DhcpParser().parse(_context(_dhcp(1), transport=17, source_port=68, destination_port=67))
    assert observation is not None
    assert observation.details["message_type"] == "DISCOVER"
    assert observation.details["client_mac"] == "00:11:22:33:44:55"
    assert observation.details["options"]["server_id"] == "192.168.1.1"
    assert "client_id_sha256" in observation.details["options"]


def test_dhcp_bad_cookie_rejected():
    payload = bytearray(_dhcp(1))
    payload[236:240] = b"\x00\x00\x00\x00"
    context = _context(bytes(payload), transport=17, source_port=68, destination_port=67)
    assert DhcpParser().parse(context) is None
    assert context.reasons


def test_dhcp_short_rejected():
    context = _context(b"\x01" * 100, transport=17, source_port=68, destination_port=67)
    assert DhcpParser().parse(context) is None


# ------------------------------------------------------------------ NTP


def test_ntp_header():
    payload = bytearray(48)
    payload[0] = (0 << 6) | (4 << 3) | 3
    payload[1] = 1
    payload[12:16] = b"\x0a\x00\x00\x01"
    payload[40:44] = struct.pack("!I", 3_900_000_000)
    observation = NtpParser().parse(
        _context(bytes(payload), transport=17, source_port=12345, destination_port=123)
    )
    assert observation is not None
    assert observation.details["version"] == 4
    assert observation.details["mode"] == "client"
    assert observation.details["reference_id"] == "10.0.0.1"
    assert observation.details["transmit_unix_time"] is not None
    assert observation.confidence is Confidence.HIGH


def test_ntp_short_rejected():
    context = _context(b"\x23" * 20, transport=17, destination_port=123)
    assert NtpParser().parse(context) is None
    assert context.reasons


# ------------------------------------------------------------------ SNMP


def _ber_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _ber(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _ber_length(len(value)) + value


def _ber_int(value: int) -> bytes:
    length = max(1, (value.bit_length() + 8) // 8)
    return _ber(0x02, value.to_bytes(length, "big", signed=True))


def _ber_oid(arcs: list[int]) -> bytes:
    raw = bytes([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        raw += bytes(reversed(chunk))
    return _ber(0x06, raw)


def _snmp_v1(community: bytes = b"public") -> bytes:
    varbind = _ber(0x30, _ber_oid([1, 3, 6, 1, 2, 1, 1, 1, 0]) + _ber(0x05, b""))
    pdu = _ber(0xA0, _ber_int(1) + _ber_int(0) + _ber_int(0) + _ber(0x30, varbind))
    return _ber(0x30, _ber_int(0) + _ber(0x04, community) + pdu)


def test_snmp_v1_get_request_redacts_community():
    observation = SnmpParser().parse(_context(_snmp_v1(), transport=17, destination_port=161))
    assert observation is not None
    assert observation.details["community"] == "[REDACTED]"
    assert "public" not in str(observation.details)
    assert observation.details["varbinds"][0]["oid"] == "1.3.6.1.2.1.1.1.0"
    assert observation.details["pdu"] == "get-request"


def test_snmp_v3_is_minimal_and_redacted():
    message = _ber_int(3) + _ber(0x30, _ber_int(0) + _ber_int(65535)) + _ber(0x04, b"security-params")
    payload = _ber(0x30, message)
    observation = SnmpParser().parse(_context(payload, transport=17, destination_port=161))
    assert observation is not None
    assert observation.details["version"] == "3"
    assert observation.details["security_parameters"] == "[REDACTED]"
    assert "security-params" not in str(observation.details)


def test_snmp_hostile_ber_rejected():
    context = _context(_ber(0x30, b"\x02\xff\xff"), transport=17, destination_port=161)
    assert SnmpParser().parse(context) is None
    assert context.reasons


# ------------------------------------------------------------------ TLS


def _tls_record(content_type: int, body: bytes, version: bytes = b"\x03\x01") -> bytes:
    return bytes([content_type]) + version + struct.pack("!H", len(body)) + body


def _handshake(message_type: int, body: bytes) -> bytes:
    return bytes([message_type]) + len(body).to_bytes(3, "big") + body


def _client_hello(sni: str = "camera.example.com") -> bytes:
    extensions = b""
    server_name = b"\x00" + struct.pack("!H", len(sni)) + sni.encode()
    extensions += (
        b"\x00\x00"
        + struct.pack("!H", len(server_name) + 2)
        + struct.pack("!H", len(server_name))
        + server_name
    )
    versions = b"\x04\x03\x04\x03\x03"
    extensions += b"\x00\x2b" + struct.pack("!H", len(versions)) + versions
    alpn = b"\x00\x03\x02h2"
    extensions += b"\x00\x10" + struct.pack("!H", len(alpn)) + alpn
    body = (
        b"\x03\x03"
        + b"\x11" * 32
        + b"\x00"
        + struct.pack("!H", 2)
        + b"\x00\x2f"
        + b"\x01\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    return _tls_record(22, _handshake(1, body))


def test_tls_client_hello_metadata():
    observation = TlsParser().parse(_context(_client_hello(), source_port=50000, destination_port=443))
    assert observation is not None
    assert observation.details["sni"] == "camera.example.com"
    assert observation.details["offered_versions"] == ["TLS 1.3", "TLS 1.2"]
    assert observation.details["alpn"] == ["h2"]
    assert observation.details["handshake"] == ["client_hello"]
    assert observation.details["decrypted"] is False


def test_tls_application_data_is_not_decrypted():
    payload = _tls_record(23, b"\xaa" * 32, version=b"\x03\x03")
    observation = TlsParser().parse(_context(payload, destination_port=443))
    assert observation is not None
    assert observation.details["application_data_records"] == 1
    assert observation.details["decrypted"] is False
    assert "not decrypted" in observation.details["note"]


def test_tls_truncated_record_is_flagged():
    payload = bytes([22, 3, 1, 0, 100]) + b"\x01\x00\x00"
    observation = TlsParser().parse(_context(payload, destination_port=443))
    assert observation is not None
    assert observation.details["truncated"] is True


def _der(tag: int, value: bytes) -> bytes:
    if len(value) < 0x80:
        return bytes([tag, len(value)]) + value
    encoded = len(value).to_bytes((len(value).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(encoded)]) + encoded + value


def _der_name(cn: str) -> bytes:
    attribute = _der(0x30, _der(0x06, b"\x55\x04\x03") + _der(0x0C, cn.encode()))
    return _der(0x30, _der(0x31, attribute))


def _der_certificate() -> bytes:
    tbs = _der(
        0x30,
        _der(0x02, b"\x01")
        + _der(0x30, b"\x06\x00")
        + _der_name("camera-ca")
        + _der(0x30, _der(0x17, b"250101000000Z") + _der(0x17, b"260101000000Z"))
        + _der_name("camera")
        + _der(0x30, b"\x00"),
    )
    return _der(0x30, tbs + _der(0x30, b"\x06\x00") + _der(0x03, b"\x00"))


def test_tls_certificate_metadata():
    certificate = _der_certificate()
    body = (3 + len(certificate)).to_bytes(3, "big") + len(certificate).to_bytes(3, "big") + certificate
    observation = TlsParser().parse(_context(_tls_record(22, _handshake(11, body)), destination_port=443))
    assert observation is not None
    parsed = observation.details["certificates"][0]
    assert parsed["subject"]["CN"] == ["camera"]
    assert parsed["issuer"]["CN"] == ["camera-ca"]
    assert parsed["not_before"] == "2025-01-01T00:00:00Z"
    assert parsed["not_after"] == "2026-01-01T00:00:00Z"


# ------------------------------------------------------------------ ONVIF


def test_onvif_ws_discovery_probe():
    payload = (
        b'<?xml version="1.0"?>'
        b'<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" '
        b'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">'
        b"<e:Header/><e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body></e:Envelope>"
    )
    observation = OnvifParser().parse(
        _context(payload, transport=17, source_port=50000, destination_port=3702)
    )
    assert observation is not None
    assert observation.protocol == "onvif-ws-discovery"
    assert observation.details["action"] == "Probe"


def test_onvif_soap_device_information():
    payload = (
        b'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
        b'<s:Body><tds:GetDeviceInformationResponse xmlns:tds="http://www.onvif.org/ver10/device/wsdl">'
        b"<tds:Manufacturer>Acme</tds:Manufacturer><tds:Model>Cam 1</tds:Model>"
        b"<tds:FirmwareVersion>1.2.3</tds:FirmwareVersion><tds:SerialNumber>secret-serial</tds:SerialNumber>"
        b"</tds:GetDeviceInformationResponse></s:Body></s:Envelope>"
    )
    observation = OnvifParser().parse(_context(payload))
    assert observation is not None
    assert observation.protocol == "onvif-soap"
    assert observation.details["device"]["Manufacturer"] == "Acme"
    assert "secret-serial" not in str(observation.details)


def test_onvif_entity_declaration_is_refused():
    payload = b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>'
    context = _context(payload)
    assert OnvifParser().parse(context) is None
    assert any("entity" in reason for reason in context.reasons)


def test_onvif_oversize_and_malformed():
    context = _context(b"<" + b"a" * 300_000)
    assert OnvifParser().parse(context) is None
    context = _context(b"<broken>")
    assert OnvifParser().parse(context) is None
    assert context.reasons


# ------------------------------------------------------------------ vendor registry


class _DemoVendorParser:
    id = "vendor-demo"
    versions = ("0.1",)
    safe_for_auto_parse = True

    def parse(self, context):
        return None


def test_vendor_parser_registry():
    vendors = VendorParserRegistry()
    parser = _DemoVendorParser()
    vendors.register("acme", parser)
    assert vendors.vendors() == ("acme",)
    assert vendors.get("acme", "vendor-demo") is parser
    assert vendors.parsers() == (parser,)
    with pytest.raises(ValueError):
        vendors.register("acme", parser)
    vendors.register("acme", parser, replace=True)
    registry = ParserRegistry()
    vendors.register_with(registry)
    assert registry.get("vendor-demo") is parser


# ------------------------------------------------------------------ registry


def test_default_registry_is_deterministic():
    registry = default_registry()
    ids = [parser.id for parser in registry.parsers()]
    assert ids == sorted(ids)
    assert {"dns", "http", "onvif", "rtsp", "sdp", "rtp", "rtcp", "tls", "snmp"} <= set(ids)
    assert all(parser.versions for parser in registry.parsers())


def test_registry_registration_rules():
    registry = ParserRegistry()
    parser = DnsParser()
    registry.register(parser)
    with pytest.raises(ValueError):
        registry.register(parser)
    registry.register(parser, replace=True)
    assert registry.get("dns") is parser
    assert registry.get("missing") is None


def test_registry_parser_id_filter():
    registry = default_registry()
    query = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + _dns_name("x.local") + struct.pack("!HH", 1, 1)
    context = _context(query, transport=17, destination_port=53)
    observations = registry.parse(context, parser_ids=frozenset({"dns"}))
    assert [item.parser_id for item in observations] == ["dns"]


def test_registry_skips_unsafe_parsers_by_default():
    from kamkatz.network.protocols._common import make_observation

    class _Unsafe:
        id = "unsafe-demo"
        versions = ("0",)
        safe_for_auto_parse = False

        def parse(self, context):
            return make_observation(
                context,
                parser_id=self.id,
                parser_version="0",
                protocol="demo",
                confidence=Confidence.LOW,
                summary="demo",
            )

    registry = ParserRegistry()
    registry.register(_Unsafe())
    context = _context(b"x")
    assert registry.parse(context) == []
    assert [item.parser_id for item in registry.parse(context, include_unsafe=True)] == ["unsafe-demo"]


def test_registry_survives_a_broken_parser():
    class _Broken:
        id = "broken-demo"
        versions = ("0",)
        safe_for_auto_parse = True

        def parse(self, context):
            raise IndexError("boom")

    registry = ParserRegistry()
    registry.register(_Broken())
    context = _context(b"x")
    assert registry.parse(context) == []
    assert any("broken-demo" in reason for reason in context.reasons)


@pytest.mark.parametrize("transport,source_port,destination_port", [(6, 40000, 80), (17, 40000, 53)])
def test_parsers_never_raise_on_hostile_input(transport, source_port, destination_port):
    rng = random.Random(1234)
    payloads = [
        b"",
        b"\x00",
        b"\xff" * 7,
        b"\x00" * 4096,
        bytes(rng.randrange(256) for _ in range(512)),
        b"GET / HTTP/1.1\r\n\r\n",
        b"RTSP/1.0 200 OK\r\n\r\n",
        b"v=0\r\nm=video 0 RTP/AVP 96\r\n",
        b"$" + b"\x00\x00\x10" + b"\x80\x60" + b"\x00" * 14,
        b"<Envelope><Body><Probe/></Body></Envelope>",
    ]
    for parser in default_registry().parsers():
        for payload in payloads:
            context = _context(
                payload,
                transport=transport,
                source_port=source_port,
                destination_port=destination_port,
            )
            result = parser.parse(context)
            assert result is None or result.parser_id == parser.id
