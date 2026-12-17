"""SSDP/UPnP discovery.

M-SEARCH over UDP multicast (239.255.255.250:1900), parsing LOCATION, ST, USN
and Server fields from responses.  Description documents are fetched only after
scope validation.

Safe default: no multicast is sent unless the caller explicitly allows it.
Nothing here writes to a device.
"""

from __future__ import annotations

import asyncio
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

from ..core.net import HttpProbe
from ..scope import ScopePolicy

MCAST_GROUP = "239.255.255.250"
MCAST_PORT = 1900


@dataclass(slots=True)
class SSDPResponse:
    """One parsed SSDP response."""

    st: str = ""
    usn: str = ""
    location: str = ""
    server: str = ""
    cache_control: str = ""
    source_host: str = ""
    source_port: int = 0
    raw: str = ""


class _SSDPCollector(asyncio.DatagramProtocol):
    """Collects SSDP responses for a bounded window."""

    def __init__(self, responses: list[SSDPResponse], stop: asyncio.Event) -> None:
        self.responses = responses
        self.stop = stop
        self.transport = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport
        sock = self.transport.get_extra_info("socket")
        if sock is not None:
            try:
                sock.settimeout(0)
                group = socket.inet_aton(MCAST_GROUP)
                mreq = group + socket.inet_aton("0.0.0.0")
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
            except OSError:
                pass

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self.stop.is_set():
            return
        try:
            text = data.decode("utf-8", errors="replace")
        except Exception:
            return
        self.responses.append(_parse_ssdp(text, addr[0], addr[1], data))

    def error_received(self, exc: OSError) -> None:  # pragma: no cover - best effort
        pass


def _parse_ssdp(text: str, host: str, port: int, raw: bytes) -> SSDPResponse:
    resp = SSDPResponse(source_host=host, source_port=port)
    lines = text.split("\r\n")
    status_line = lines[0] if lines else ""
    resp.raw = text
    if "HTTP/1.1 200" in status_line.upper() or "HTTP/1.0 200" in status_line.upper():
        resp.cache_control = ""
    for line in lines[1:]:
        if not line or ":" not in line:
            continue
        name, _, value = line.partition(":")
        name = name.strip().lower()
        value = value.strip()
        if name == "st":
            resp.st = value
        elif name == "usn":
            resp.usn = value
        elif name == "location":
            resp.location = value
        elif name == "server":
            resp.server = value
        elif name == "cache-control":
            resp.cache_control = value
    return resp


def _msearch(st: str = "ssdp:all", mx: int = 2) -> bytes:
    return (
        f"M-SEARCH * HTTP/1.1\r\n"
        f"HOST: {MCAST_GROUP}:{MCAST_PORT}\r\n"
        f'MAN: "ssdp:discover"\r\n'
        f"MX: {mx}\r\n"
        f"ST: {st}\r\n"
        f"\r\n"
    ).encode()


async def discover(
    *,
    st: str = "ssdp:all",
    mx: int = 2,
    timeout: float | None = None,
    allow_multicast: bool = False,
) -> list[SSDPResponse]:
    """Send one SSDP M-SEARCH and collect responses.

    Returns an empty list unless ``allow_multicast`` is true (the safe default
    is to not send multicast at all).  Responses are collected for ``mx``
    seconds (bounded by ``timeout``).
    """
    if not allow_multicast:
        return []
    wait = timeout if timeout is not None else float(mx) + 1.0
    responses: list[SSDPResponse] = []
    stop = asyncio.Event()

    try:
        transport, _protocol = await asyncio.wait_for(
            asyncio.get_event_loop().create_datagram_endpoint(
                lambda: _SSDPCollector(responses, stop),
                local_addr=("0.0.0.0", 0),
                family=socket.AF_INET,
            ),
            timeout=5.0,
        )
    except (OSError, asyncio.TimeoutError):
        return []
    try:
        try:
            transport.sendto(_msearch(st, mx), (MCAST_GROUP, MCAST_PORT))
        except OSError:
            return []
        await asyncio.wait_for(stop.wait(), timeout=wait)
    except asyncio.TimeoutError:
        pass
    finally:
        stop.set()
        transport.close()
    return responses


async def fetch_description(
    location: str,
    probe: HttpProbe,
    *,
    policy: ScopePolicy | None = None,
) -> str | None:
    """Fetch a UPnP description document only when in scope.

    Returns the document body or ``None`` when the fetch is disallowed, fails,
    or the scope policy denies it.  The URL's host/scheme/port are checked
    through the Phase 2 policy gateway before any request is sent.
    """
    try:
        parts = urlsplit(location)
    except Exception:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if policy is not None:
        decision = policy.authorize(
            parts.hostname,
            "safe-read-only",
            protocol=parts.scheme,
            port=port,
        )
        if not decision.allowed:
            return None
    try:
        resp = await probe.get(location)
    except Exception:
        return None
    if resp is None or resp.status_code != 200:
        return None
    ctype = (resp.headers.get("content-type") or "").lower()
    if "xml" not in ctype and not location.lower().endswith((".xml",)):
        return None
    try:
        return resp.text[:1_048_576]
    except Exception:
        return None
