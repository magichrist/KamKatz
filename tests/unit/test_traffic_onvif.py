"""Code-only tests for ONVIF WS-Discovery and SOAP parsing."""

from __future__ import annotations

from kamkatz.network.flows.models import Endpoint, FlowDirection, FlowKey, PacketRef
from kamkatz.network.protocols.onvif import OnvifParser
from kamkatz.network.protocols.registry import ParseContext


def _context(payload: bytes, *, transport: int = 6, source_port: int = 40000, destination_port: int = 80):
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


ENVELOPE = (
    b'<?xml version="1.0" encoding="UTF-8"?>'
    b'<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" '
    b'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
    b'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">'
    b"{header}<e:Body>{body}</e:Body></e:Envelope>"
)


def _envelope(body: bytes, header: bytes = b"") -> bytes:
    return ENVELOPE.replace(b"{header}", header).replace(b"{body}", body)


def test_ws_discovery_probe_matches_with_xaddrs_and_scopes():
    body = (
        b"<d:ProbeMatches><d:ProbeMatch>"
        b"<a:EndpointReference><a:Address>urn:uuid:1234</a:Address></a:EndpointReference>"
        b"<d:Types>dn:NetworkVideoTransmitter</d:Types>"
        b"<d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/Cam</d:Scopes>"
        b"<d:XAddrs>http://admin:pass@192.168.1.20/onvif/device_service http://192.168.1.20:8080/onvif</d:XAddrs>"
        b"</d:ProbeMatch></d:ProbeMatches>"
    )
    observation = OnvifParser().parse(
        _context(_envelope(body), transport=17, source_port=3702, destination_port=50000)
    )
    assert observation is not None
    assert observation.protocol == "onvif-ws-discovery"
    assert observation.details["action"] == "ProbeMatches"
    assert len(observation.details["xaddrs"]) == 2
    assert "pass" not in str(observation.details)
    assert observation.details["endpoint_reference"] == "urn:uuid:1234"


def test_ws_discovery_hello_is_multicast_context():
    body = (
        b"<d:Hello><a:EndpointReference><a:Address>urn:uuid:abc</a:Address></a:EndpointReference></d:Hello>"
    )
    observation = OnvifParser().parse(_context(_envelope(body), transport=17, destination_port=3702))
    assert observation is not None
    assert observation.details["discovery"] is True
    assert observation.details["action"] == "Hello"


def test_soap_fault_reason():
    body = (
        b"<s:Fault><s:Code><s:Value>s:Receiver</s:Value></s:Code>"
        b"<s:Reason><s:Text>auth failed</s:Text></s:Reason></s:Fault>"
    )
    payload = (
        b'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body>'
        + body
        + b"</s:Body></s:Envelope>"
    )
    observation = OnvifParser().parse(_context(payload))
    assert observation is not None
    assert observation.details["action"] == "Fault"
    assert observation.details["fault_reason"] == "auth failed"


def test_entity_declaration_hidden_after_padding_is_refused():
    payload = (
        b"<padding>" + b" " * 5000 + b"</padding>"
        b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><foo>&xxe;</foo>'
    )
    context = _context(payload)
    assert OnvifParser().parse(context) is None
    assert any("entity" in reason for reason in context.reasons)


def test_oversize_payload_is_refused():
    context = _context(b"<" + b"x" * 300_000)
    assert OnvifParser().parse(context) is None
    assert context.reasons


def test_missing_body_is_refused():
    context = _context(b"<Envelope><Header/></Envelope>")
    assert OnvifParser().parse(context) is None
    assert context.reasons


def test_non_xml_is_refused():
    context = _context(b"\x00\x01binary")
    assert OnvifParser().parse(context) is None
    assert context.reasons
