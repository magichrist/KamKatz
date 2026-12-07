"""ONVIF WS-Discovery over UDP.

Real WS-Discovery (WS-Discovery 1.1 / IEEE 1392-2007 style) Probe exchange over
UDP multicast (239.255.23.254:3702) and/or unicast.

The implementation is safe by default: multicast is *disabled* unless the caller
explicitly opts in, and with no unicast targets a probe simply returns nothing.
All blocking socket I/O runs in a worker thread via :func:`asyncio.to_thread` so
the event loop is never blocked.  A ``sock_factory`` can be injected so unit
tests can drive the exchange with in-memory fake sockets instead of real UDP.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
import struct
import time
import uuid
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass, field

# WS-Discovery well-known multicast endpoint.
MULTICAST_GROUP = "239.255.23.254"
PORT = 3702

# Namespaces.
WS_DISCOVERY_NS = "http://schemas.xmlsoap.org/ws/2005/04/discovery"
ADDRESSING_NS = "http://schemas.xmlsoap.org/ws/2004/08/addressing"
SOAP_ENV_NS = "http://www.w3.org/2003/05/soap-envelope"

#: ONVIF device network video transmitter type (the most useful probe filter).
NETWORK_VIDEO_TRANSMITTER = "dn:NetworkVideoTransmitter"


def _local(tag: str) -> str:
    """Return the local part of a namespaced ElementTree tag."""
    return tag.split("}", 1)[1] if "}" in tag else tag


@dataclass(slots=True)
class ProbeMatch:
    """One WS-Discovery ProbeMatch advertised by a device."""

    endpoint_reference: str
    types: list[str] = field(default_factory=list)
    scopes: list[str] = field(default_factory=list)
    xaddrs: list[str] = field(default_factory=list)
    metadata_version: int | None = None
    raw: str = ""

    @property
    def is_camera(self) -> bool:
        """True when the advertised types look like an ONVIF video transmitter."""
        return any(
            "NetworkVideoTransmitter" in t or "VideoTransmitter" in t
            for t in self.types
        )


def build_probe_message(
    *,
    types: str | None = NETWORK_VIDEO_TRANSMITTER,
    scopes: str | None = None,
    message_id: str | None = None,
) -> bytes:
    """Build a WS-Discovery Probe SOAP message as UTF-8 bytes.

    ``message_id`` defaults to a random URN so the caller can correlate replies.
    """
    if message_id is None:
        message_id = f"urn:uuid:{uuid.uuid4()}"
    type_xml = f"<d:Types>{types}</d:Types>" if types else ""
    scope_xml = f"<d:Scopes>{scopes}</d:Scopes>" if scopes else ""
    envelope = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"'
        f' xmlns:a="{ADDRESSING_NS}"'
        f' xmlns:d="{WS_DISCOVERY_NS}">'
        "<s:Header>"
        f"<a:MessageID s:mustUnderstand=\"1\">{message_id}</a:MessageID>"
        f'<a:To s:mustUnderstand="1">urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>'
        f'<a:Action s:mustUnderstand="1">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action>'
        "</s:Header>"
        "<s:Body>"
        f"<d:Probe>{type_xml}{scope_xml}</d:Probe>"
        "</s:Body>"
        "</s:Envelope>"
    )
    return envelope.encode("utf-8")


def parse_probe_matches(xml: str) -> list[ProbeMatch]:
    """Parse one or more ProbeMatch blocks from a WS-Discovery reply.

    Malformed XML and replies with no ProbeMatches yield an empty list rather
    than raising, so a single bad device cannot abort discovery.
    """
    matches: list[ProbeMatch] = []
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return matches

    body = None
    for child in root:
        if _local(child.tag) == "Body":
            body = child
            break
    if body is None:
        return matches

    for probe_matches in body:
        if _local(probe_matches.tag) != "ProbeMatches":
            continue
        for match in probe_matches:
            if _local(match.tag) != "ProbeMatch":
                continue
            endpoint = ""
            types: list[str] = []
            scopes: list[str] = []
            xaddrs: list[str] = []
            metadata_version: int | None = None
            for child in match:
                local = _local(child.tag)
                if local == "EndpointReference":
                    for addr in child:
                        if _local(addr.tag) == "Address" and addr.text:
                            endpoint = addr.text.strip()
                elif local == "Types" and child.text:
                    types = [t for t in child.text.split() if t]
                elif local == "Scopes" and child.text:
                    scopes = [s for s in child.text.split() if s]
                elif local == "XAddrs" and child.text:
                    xaddrs = [x for x in child.text.split() if x]
                elif local == "MetadataVersion" and child.text:
                    try:
                        metadata_version = int(child.text.strip())
                    except ValueError:
                        metadata_version = None
            matches.append(
                ProbeMatch(
                    endpoint_reference=endpoint,
                    types=types,
                    scopes=scopes,
                    xaddrs=xaddrs,
                    metadata_version=metadata_version,
                    raw=xml,
                )
            )
    return matches


class WSDiscovery:
    """Send WS-Discovery Probe messages and collect ProbeMatch replies.

    Parameters
    ----------
    ttl:
        Multicast time-to-live / hop limit (default 2, local subnet).
    timeout:
        Total seconds to wait for replies after sending the probe.
    multicast:
        Whether to send to the WS-Discovery multicast group.  Disabled by
        default; enable only when the engagement profile explicitly permits
        multicast discovery.
    interfaces:
        Optional local interface IP addresses to bind / use as the multicast
        outgoing interface.  Empty means any interface.
    sock_factory:
        Callable ``(family, type) -> socket`` used to create the datagram
        socket.  Defaults to ``socket.socket``; tests inject a fake.
    cancellation:
        Optional :class:`asyncio.Event`; when set the probe stops early.
    """

    def __init__(
        self,
        *,
        ttl: int = 2,
        timeout: float = 5.0,
        multicast: bool = False,
        interfaces: list[str] | None = None,
        sock_factory: Callable[[int, int], socket.socket] | None = None,
        cancellation: asyncio.Event | None = None,
    ) -> None:
        self.ttl = ttl
        self.timeout = timeout
        self.multicast = multicast
        self.interfaces = list(interfaces or [])
        self._sock_factory = sock_factory or socket.socket
        self.cancellation = cancellation

    # ------------------------------------------------------------------ public

    async def probe(self, targets: list[str] | None = None) -> list[ProbeMatch]:
        """Send one Probe and return the merged ProbeMatch replies.

        With ``multicast=False`` (the safe default) and no ``targets`` this
        returns ``[]`` without touching the network.  With unicast targets the
        probe is sent to each ``host:3702``.  With multicast enabled the probe
        is sent to 239.255.23.254:3702.
        """
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, self._run_probe, targets)

    # ------------------------------------------------------------------ transport

    def _run_probe(self, targets: list[str] | None) -> list[ProbeMatch]:
        """Blocking WS-Discovery exchange (runs in an executor thread)."""
        if self.cancellation is not None and self.cancellation.is_set():
            return []

        message = build_probe_message()
        destinations: list[tuple[str, int]] = []
        if self.multicast:
            destinations.append((MULTICAST_GROUP, PORT))
        for host in (targets or []):
            destinations.append((host, PORT))
        if not destinations:
            return []

        sock = self._sock_factory(socket.AF_INET, socket.SOCK_DGRAM)
        matches: dict[str, ProbeMatch] = {}
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("", 0))

            # Interface selection: pick a local outgoing interface when given.
            for iface in self.interfaces:
                try:
                    sock.setsockopt(
                        socket.IPPROTO_IP,
                        socket.IP_MULTICAST_IF,
                        socket.inet_aton(iface),
                    )
                except OSError:
                    # Interface not available on this platform/address family.
                    continue

            # Multicast TTL / hop scope enforcement.
            if self.multicast:
                with contextlib.suppress(OSError):
                    sock.setsockopt(
                        socket.IPPROTO_IP,
                        socket.IP_MULTICAST_TTL,
                        struct.pack("B", int(self.ttl)),
                    )

            sock.settimeout(self.timeout)

            for dest in destinations:
                try:
                    sock.sendto(message, dest)
                except OSError:
                    continue

            deadline = time.monotonic() + self.timeout
            while True:
                if self.cancellation is not None and self.cancellation.is_set():
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                sock.settimeout(max(0.05, remaining))
                try:
                    data, _addr = sock.recvfrom(65535)
                except TimeoutError:
                    break
                except OSError:
                    break
                try:
                    text = data.decode("utf-8", errors="replace")
                except (UnicodeError, AttributeError):
                    continue
                for match in parse_probe_matches(text):
                    existing = matches.get(match.endpoint_reference)
                    if existing is None:
                        matches[match.endpoint_reference] = match
                    else:
                        # Merge duplicate replies from the same endpoint.
                        for xaddr in match.xaddrs:
                            if xaddr not in existing.xaddrs:
                                existing.xaddrs.append(xaddr)

        finally:
            with contextlib.suppress(Exception):
                sock.close()

        return list(matches.values())
