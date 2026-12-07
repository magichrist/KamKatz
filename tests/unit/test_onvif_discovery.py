"""Unit tests for kamkatz.recon.onvif_discovery.

No real sockets are opened and no multicast is sent.  WS-Discovery exchanges are
driven with in-memory fake sockets injected through ``sock_factory``.
"""

from __future__ import annotations

import asyncio
import socket
import time

from kamkatz.recon.onvif_discovery import (
    WSDiscovery,
    build_probe_message,
    parse_probe_matches,
)

MULTICAST_XML = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">
  <s:Header>
    <a:MessageID>urn:uuid:reply-1</a:MessageID>
    <a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>
    <a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/ProbeMatches</a:Action>
  </s:Header>
  <s:Body>
    <d:ProbeMatches>
      <d:ProbeMatch>
        <a:EndpointReference><a:Address>urn:uuid:cam-1</a:Address></a:EndpointReference>
        <d:Types>dn:NetworkVideoTransmitter td:Device td:VideoAnalytics</d:Types>
        <d:Scopes>onvif://www.onvif.org/name/Cam1 onvif://www.onvif.org/location/Hallway</d:Scopes>
        <d:XAddrs>http://10.0.0.10:80/onvif/device_service http://10.0.0.10:443/onvif/device_service</d:XAddrs>
        <d:MetadataVersion>42</d:MetadataVersion>
      </d:ProbeMatch>
      <d:ProbeMatch>
        <a:EndpointReference><a:Address>urn:uuid:nvr-2</a:Address></a:EndpointReference>
        <d:Types>dn:NetworkVideoRecorder</d:Types>
        <d:XAddrs>http://10.0.0.20:80/onvif/device_service</d:XAddrs>
      </d:ProbeMatch>
    </d:ProbeMatches>
  </s:Body>
</s:Envelope>"""


class FakeSocket:
    """In-memory UDP socket stand-in for deterministic WS-Discovery tests."""

    def __init__(self, responses=None, delay: float = 0.0) -> None:
        self.sent: list[tuple[bytes, tuple[str, int]]] = []
        self.responses = list(responses or [])
        self.delay = delay
        self.opts: dict[tuple[int, int], object] = {}
        self.bound = False
        self.closed = False

    def setsockopt(self, level: int, opt: int, value: object) -> None:
        self.opts[(level, opt)] = value

    def bind(self, address) -> None:
        self.bound = True

    def settimeout(self, value: float) -> None:
        pass

    def sendto(self, data: bytes, address) -> None:
        self.sent.append((data, address))

    def recvfrom(self, size: int):
        if self.delay:
            time.sleep(self.delay)
        if not self.responses:
            raise TimeoutError("timed out")
        return self.responses.pop(0), ("10.0.0.10", 3702)

    def getsockname(self):
        return ("0.0.0.0", 12345)

    def close(self) -> None:
        self.closed = True


def _discovery(sock_factory, **kwargs) -> WSDiscovery:
    return WSDiscovery(sock_factory=sock_factory, **kwargs)


# ------------------------------------------------------------------ message building


def test_build_probe_message_contains_required_elements() -> None:
    message = build_probe_message().decode("utf-8")
    assert "Probe" in message
    assert "NetworkVideoTransmitter" in message
    assert "239.255.23.254" not in message  # group is not in the message body
    assert "urn:uuid:" in message


def test_build_probe_message_custom_types_and_scopes() -> None:
    message = build_probe_message(
        types="td:Device", scopes="onvif://www.onvif.org/location/Lab",
        message_id="urn:uuid:fixed",
    ).decode("utf-8")
    assert "td:Device" in message
    assert "onvif://www.onvif.org/location/Lab" in message
    assert "urn:uuid:fixed" in message


# ------------------------------------------------------------------ ProbeMatch parsing


def test_parse_probe_matches_multiple_xaddrs_and_matches() -> None:
    matches = parse_probe_matches(MULTICAST_XML)
    assert len(matches) == 2

    cam = matches[0]
    assert cam.endpoint_reference == "urn:uuid:cam-1"
    assert cam.is_camera is True
    assert "dn:NetworkVideoTransmitter" in cam.types
    assert cam.scopes == [
        "onvif://www.onvif.org/name/Cam1",
        "onvif://www.onvif.org/location/Hallway",
    ]
    assert cam.xaddrs == [
        "http://10.0.0.10:80/onvif/device_service",
        "http://10.0.0.10:443/onvif/device_service",
    ]
    assert cam.metadata_version == 42

    nvr = matches[1]
    assert nvr.endpoint_reference == "urn:uuid:nvr-2"
    assert nvr.is_camera is False
    assert nvr.xaddrs == ["http://10.0.0.20:80/onvif/device_service"]
    assert nvr.metadata_version is None


def test_parse_probe_matches_malformed_xml_returns_empty() -> None:
    assert parse_probe_matches("not xml at all") == []
    assert parse_probe_matches("<s:Envelope>unclosed</s:Envelope>") == []
    assert parse_probe_matches("") == []


def test_parse_probe_matches_no_probe_matches_returns_empty() -> None:
    no_matches = """<?xml version="1.0"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body><d:Probe xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"/></d:Probe>
</s:Envelope>"""
    assert parse_probe_matches(no_matches) == []


# ------------------------------------------------------------------ WSDiscovery exchange (fake sockets)


def test_probe_disabled_multicast_no_targets_sends_nothing() -> None:
    sent: list = []
    sock = FakeSocket()
    sock.sendto = lambda data, addr: sent.append((data, addr))  # type: ignore[method-assign]
    discovery = _discovery(lambda *a, **k: sock, multicast=False)
    matches = asyncio.run(discovery.probe())
    assert matches == []
    assert sent == []


def test_probe_unicast_sends_to_each_target() -> None:
    sock = FakeSocket(responses=[MULTICAST_XML.encode("utf-8")])
    discovery = _discovery(lambda *a, **k: sock, multicast=False)
    matches = asyncio.run(discovery.probe(targets=["10.0.0.10", "10.0.0.20"]))
    assert len(matches) == 2
    assert {addr for _, addr in sock.sent} == {("10.0.0.10", 3702), ("10.0.0.20", 3702)}
    assert sock.bound is True
    assert sock.closed is True


def test_probe_multicast_sends_to_well_known_group() -> None:
    sock = FakeSocket(responses=[MULTICAST_XML.encode("utf-8")])
    discovery = _discovery(lambda *a, **k: sock, multicast=True, ttl=1)
    matches = asyncio.run(discovery.probe())
    assert len(matches) == 2
    assert any(addr == ("239.255.23.254", 3702) for _, addr in sock.sent)
    assert sock.opts.get((socket.IPPROTO_IP, socket.IP_MULTICAST_TTL)) is not None


def test_probe_delayed_reply_is_collected_before_timeout() -> None:
    # A reply that arrives after a short delay but within the timeout counts.
    sock = FakeSocket(responses=[MULTICAST_XML.encode("utf-8")], delay=0.05)
    discovery = _discovery(lambda *a, **k: sock, multicast=False, timeout=3.0)
    matches = asyncio.run(discovery.probe(targets=["10.0.0.10"]))
    assert len(matches) == 2


def test_probe_no_response_returns_empty() -> None:
    sock = FakeSocket(responses=[])
    discovery = _discovery(lambda *a, **k: sock, multicast=False, timeout=0.2)
    matches = asyncio.run(discovery.probe(targets=["10.0.0.10"]))
    assert matches == []


def test_probe_malformed_reply_is_skipped() -> None:
    sock = FakeSocket(responses=[b"not soap", MULTICAST_XML.encode("utf-8")])
    discovery = _discovery(lambda *a, **k: sock, multicast=False, timeout=3.0)
    matches = asyncio.run(discovery.probe(targets=["10.0.0.10"]))
    assert len(matches) == 2


def test_probe_cancellation_stops_early() -> None:
    cancellation = asyncio.Event()
    cancellation.set()
    sock = FakeSocket(responses=[MULTICAST_XML.encode("utf-8")])
    discovery = _discovery(
        lambda *a, **k: sock, multicast=False, cancellation=cancellation
    )
    matches = asyncio.run(discovery.probe(targets=["10.0.0.10"]))
    assert matches == []
    assert sock.sent == []  # cancelled before sending


def test_probe_match_is_camera_property() -> None:
    matches = parse_probe_matches(MULTICAST_XML)
    assert matches[0].is_camera is True
    assert matches[1].is_camera is False
