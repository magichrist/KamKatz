"""mDNS/Bonjour service discovery.

Browses service types relevant to cameras and parses TXT records.  A service
is never assumed to be a camera on mDNS evidence alone - callers must corroborate
with another observation (HTTP, RTSP, vendor fingerprint, ...).

Safe default: no multicast is sent unless the caller explicitly allows it.
Read-only only.
"""

from __future__ import annotations

import asyncio
import contextlib
import socket
from dataclasses import dataclass, field
from typing import Any

MCAST_GROUP = "224.0.0.251"
MCAST_PORT = 5353

#: Service types worth browsing on a camera network.
_BROWSE_TYPES = (
    "_http._tcp.local",
    "_rtsp._tcp.local",
    "_onvif._tcp.local",
    "_video._tcp.local",
    "_apple-mobdev._tcp.local",
    "_workstation._tcp.local",
)

#: mDNS hints that a service instance may be a camera (needs corroboration).
_CAMERA_HINTS = (
    "cam",
    "ipc",
    "camera",
    "axis",
    "hikvision",
    "dahua",
    "hanwha",
    "bosch",
    "sony",
    "panasonic",
    "reolink",
    "foscam",
    "uniview",
)


@dataclass(slots=True)
class mDNSService:
    """One advertised mDNS service instance."""

    name: str
    service_type: str
    host: str = ""
    port: int = 0
    txt: dict[str, str] = field(default_factory=dict)
    source_host: str = ""
    source_port: int = 0
    raw: str = ""


class _mDNSCollector(asyncio.DatagramProtocol):
    """Collects mDNS responses for a bounded window."""

    def __init__(self, services: list[mDNSService], stop: asyncio.Event) -> None:
        self.services = services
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
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
            except OSError:
                pass

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if self.stop.is_set():
            return
        with contextlib.suppress(Exception):  # pragma: no cover - never let a bad packet abort discovery
            self.services.extend(_parse_mdns(data, addr[0], addr[1]))

    def error_received(self, exc: OSError) -> None:  # pragma: no cover - best effort
        pass


def _parse_mdns(data: bytes, host: str, port: int) -> list[mDNSService]:
    if len(data) < 12:
        return []
    qdcount = int.from_bytes(data[4:6], "big")
    ancount = int.from_bytes(data[6:8], "big")
    services: list[mDNSService] = []
    offset = _parse_questions(data, 12, qdcount)
    if offset is None:
        return []
    answers = _parse_answers(data, offset, ancount)
    # Build service instances from PTR/SRV/TXT answer triples.
    srv: dict[str, tuple[str, int]] = {}  # instance -> (target, port)
    txt: dict[str, dict[str, str]] = {}  # instance -> txt
    ptr_targets: list[str] = []
    for answer in answers:
        if answer["type"] == 12:  # PTR
            ptr_targets.append(answer["rdata"])
        elif answer["type"] == 33:  # SRV
            srv[answer["name"]] = (answer["target"], answer["port"])
        elif answer["type"] == 16:  # TXT
            txt[answer["name"]] = answer["txt"]
    for target in ptr_targets:
        target_host, target_port = srv.get(target, ("", 0))
        services.append(
            mDNSService(
                name=target,
                service_type="",
                host=target_host,
                port=target_port,
                txt=txt.get(target, {}),
                source_host=host,
                source_port=port,
            )
        )
    return services


def _dns_name(data: bytes, offset: int) -> tuple[str, int] | None:
    """Decode one (possibly compressed) domain name.

    Returns ``(name, next_offset)`` where ``next_offset`` is the position in the
    original stream immediately after this name (after the 2-byte pointer when
    compressed, after the terminating zero label otherwise).
    """
    parts: list[str] = []
    next_offset = offset
    jumped = False
    seen: set[int] = set()
    while True:
        if offset >= len(data):
            return None
        length = data[offset]
        if length & 0xC0 == 0xC0:
            if offset + 2 > len(data):
                return None
            if not jumped:
                next_offset = offset + 2
            pointer = int.from_bytes(data[offset : offset + 2], "big") & 0x3FFF
            if pointer in seen:
                return None
            seen.add(pointer)
            offset = pointer
            jumped = True
            continue
        if length == 0:
            if not jumped:
                next_offset = offset + 1
            return ".".join(parts), next_offset
        offset += 1
        if offset + length > len(data):
            return None
        parts.append(data[offset : offset + length].decode("utf-8", errors="replace"))
        offset += length


def _parse_questions(data: bytes, offset: int, count: int) -> int | None:
    for _ in range(count):
        name = _dns_name(data, offset)
        if name is None:
            return None
        offset = name[1]
        if offset + 4 > len(data):
            return None
        offset += 4
    return offset


def _parse_answers(data: bytes, offset: int, count: int) -> list[dict[str, Any]]:
    answers: list[dict[str, Any]] = []
    for _ in range(count):
        name = _dns_name(data, offset)
        if name is None:
            break

        offset = name[1]
        if offset + 10 > len(data):
            break
        atype = int.from_bytes(data[offset : offset + 2], "big")
        aclass = int.from_bytes(data[offset + 2 : offset + 4], "big")
        ttl = int.from_bytes(data[offset + 4 : offset + 8], "big")
        rdlength = int.from_bytes(data[offset + 8 : offset + 10], "big")
        offset += 10
        rdata_start = offset
        offset += rdlength
        answer: dict[str, Any] = {
            "name": name[0],
            "type": atype,
            "class": aclass,
            "ttl": ttl,
        }
        if atype == 12 and rdata_start + rdlength <= len(data):
            ptr = _dns_name(data, rdata_start)
            answer["rdata"] = ptr[0] if ptr else ""
        elif atype == 33 and rdata_start + rdlength <= len(data):
            base = rdata_start
            answer["priority"] = int.from_bytes(data[base : base + 2], "big")
            answer["weight"] = int.from_bytes(data[base + 2 : base + 4], "big")
            answer["port"] = int.from_bytes(data[base + 4 : base + 6], "big")
            target = _dns_name(data, base + 6)
            answer["target"] = target[0] if target else ""
        elif atype == 16 and rdata_start + rdlength <= len(data):
            answer["txt"] = _parse_txt(data, rdata_start, rdlength)
        answers.append(answer)
    return answers


def _parse_txt(data: bytes, offset: int, length: int) -> dict[str, str]:
    out: dict[str, str] = {}
    end = offset + length
    while offset < end:
        if offset >= end:
            break
        n = data[offset]
        offset += 1
        if offset + n > end:
            break
        text = data[offset : offset + n].decode("utf-8", errors="replace")
        offset += n
        if "=" in text:
            key, _, value = text.partition("=")
            out[key] = value
        else:
            out[text] = ""
    return out


def _browse_query(service_type: str) -> bytes:
    """Build an mDNS PTR query for ``service_type``."""
    labels = service_type.split(".")
    parts = b""
    for label in labels:
        parts += bytes([len(label)]) + label.encode()
    parts += b"\x00"
    header = (
        b"\x00\x00"  # id
        b"\x00\x00"  # flags: standard query
        b"\x00\x01"  # qdcount
        b"\x00\x00\x00\x00\x00\x00"
    )
    return header + parts + b"\x00\x0c" + b"\x00\x01"  # QTYPE=PTR, QCLASS=IN


async def browse(
    *,
    service_types: tuple[str, ...] = _BROWSE_TYPES,
    mx: float = 1.0,
    timeout: float | None = None,
    allow_multicast: bool = False,
) -> list[mDNSService]:
    """Send mDNS PTR queries and collect advertised services.

    Returns an empty list unless ``allow_multicast`` is true (safe default).
    """
    if not allow_multicast:
        return []
    wait = timeout if timeout is not None else mx + 1.0
    services: list[mDNSService] = []
    stop = asyncio.Event()

    try:
        transport, _protocol = await asyncio.wait_for(
            asyncio.get_event_loop().create_datagram_endpoint(
                lambda: _mDNSCollector(services, stop),
                local_addr=("0.0.0.0", 0),
                family=socket.AF_INET,
            ),
            timeout=5.0,
        )
    except (OSError, asyncio.TimeoutError):
        return []
    try:
        for st in service_types:
            with contextlib.suppress(OSError):
                transport.sendto(_browse_query(st), (MCAST_GROUP, MCAST_PORT))
        await asyncio.wait_for(stop.wait(), timeout=wait)
    except asyncio.TimeoutError:
        pass
    finally:
        stop.set()
        transport.close()
    return services


def looks_like_camera(service: mDNSService) -> bool:
    """Weak mDNS-only hint that an instance may be a camera.

    Never authoritative: mDNS names are operator-chosen.  Callers must
    corroborate with HTTP/RTSP/fingerprint evidence before classifying a
    device as a camera.
    """
    haystack = f"{service.name} {service.service_type} {' '.join(service.txt.values())}".lower()
    return any(hint in haystack for hint in _CAMERA_HINTS)
