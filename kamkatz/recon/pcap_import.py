"""Optional PCAP capture import.

Imports PCAP files (never live capture), parses Ethernet/IPv4/TCP/UDP and
reassembles application flows.  Recognises RTSP, HTTP, ONVIF, SSDP, mDNS and
SNMP flows purely from packet headers and payload signatures.

Graceful degradation: no third-party packet library is required.  When scapy
or pyshark *are* installed they may be preferred, but this module works entirely
from the standard library.  Nothing here opens a socket or sends a packet.
"""

from __future__ import annotations

import dataclasses
import socket
import struct
from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any


class LinkType(IntEnum):
    Ethernet = 1
    RawIP = 101


#: well-known ports used to hint at the application protocol
RTSP_PORTS = {554, 8554, 10554}
HTTP_PORTS = {80, 443, 8000, 8080, 8443, 8888, 8081}
SSDP_PORT = 1900
MDNS_PORT = 5353
SNMP_PORTS = {161, 162}
ONVIF_PORTS = {3702, 3703}

#: RTSP methods and status-line prefixes
_RTSP_METHODS = frozenset(
    {
        b"OPTIONS",
        b"DESCRIBE",
        b"SETUP",
        b"PLAY",
        b"PAUSE",
        b"TEARDOWN",
        b"RECORD",
        b"GET_PARAMETER",
        b"SET_PARAMETER",
        b"ANNOUNCE",
        b"REDIRECT",
    }
)


@dataclass(slots=True)
class PCAPPacket:
    """One parsed packet record."""

    index: int
    timestamp: float
    link_type: int
    ethertype: int | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: int | None = None  # IP protocol (6=TCP, 17=UDP)
    transport: str = ""  # "tcp" / "udp" / ""
    payload: bytes = field(default_factory=bytes)


@dataclass(slots=True)
class PCAPFlow:
    """One reassembled, unidirectional application flow."""

    flow_id: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str  # "tcp" or "udp"
    application: str = "unknown"  # rtsp / http / onvif / ssdp / mdns / snmp / unknown
    packets: int = 0
    byte_count: int = 0
    first_timestamp: float = 0.0
    last_timestamp: float = 0.0
    payload: bytes = field(default_factory=bytes)
    samples: list[str] = field(default_factory=list)  # redacted line samples


@dataclass(slots=True)
class PCAPImport:
    """Outcome of importing one PCAP file."""

    source: str
    link_type: int
    packet_count: int
    flow_count: int
    flows: list[PCAPFlow] = field(default_factory=list)
    by_protocol: dict[str, list[PCAPFlow]] = field(default_factory=dict)
    error: str = ""
    degraded: bool = False


# ------------------------------------------------------------------ framing


def _read_u16_be(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 2], "big")


def _read_u32_be(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset : offset + 4], "big")


def _parse_ipv4(data: bytes, offset: int) -> dict[str, Any] | None:
    """Parse an IPv4 header starting at ``offset``.  Returns fields or None."""
    if len(data) < offset + 20:
        return None
    version_ihl = data[offset]
    version = version_ihl >> 4
    ihl = (version_ihl & 0x0F) * 4
    if version != 4 or ihl < 20 or len(data) < offset + ihl:
        return None
    total_length = _read_u16_be(data, offset + 2)
    protocol = data[offset + 9]
    src_ip = socket.inet_ntoa(data[offset + 12 : offset + 16])
    dst_ip = socket.inet_ntoa(data[offset + 16 : offset + 20])
    return {
        "version": version,
        "ihl": ihl,
        "total_length": total_length,
        "protocol": protocol,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "header_end": offset + ihl,
        "packet_end": offset + total_length,
    }


def _parse_tcp(data: bytes, offset: int) -> dict[str, Any] | None:
    if len(data) < offset + 20:
        return None
    src_port = _read_u16_be(data, offset)
    dst_port = _read_u16_be(data, offset + 2)
    data_offset = (data[offset + 12] >> 4) * 4
    if data_offset < 20 or len(data) < offset + data_offset:
        return None
    return {
        "src_port": src_port,
        "dst_port": dst_port,
        "data_start": offset + data_offset,
    }


def _parse_udp(data: bytes, offset: int) -> dict[str, Any] | None:
    if len(data) < offset + 8:
        return None
    src_port = _read_u16_be(data, offset)
    dst_port = _read_u16_be(data, offset + 2)
    return {"src_port": src_port, "dst_port": dst_port, "data_start": offset + 8}


# ------------------------------------------------------------------ application classification


def _looks_like_rtsp(payload: bytes) -> bool:
    head = payload.split(b"\r\n", 1)[0]
    return any(head.startswith(m) for m in _RTSP_METHODS) or head.startswith(b"RTSP/")


def _looks_like_http(payload: bytes) -> bool:
    head = payload.split(b"\r\n", 1)[0].upper()
    methods = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ")
    return any(head.startswith(m) for m in methods) or head.startswith(b"HTTP/")


def _looks_like_ssdp(payload: bytes) -> bool:
    upper = payload.upper()
    return (
        b"M-SEARCH" in upper
        or b"NOTIFY " in upper
        or (upper.startswith(b"HTTP/1.1") and b"ST:" in upper and b"USN:" in upper)
    )


def _looks_like_mdns(payload: bytes) -> bool:
    if len(payload) < 12:
        return False
    # DNS header: ID (2), flags (2).  QR bit of flags.
    qdcount = _read_u16_be(payload, 4)
    if qdcount == 0:
        return False
    # A question name ending in .local is a strong mDNS signal.
    name = _dns_name_decode(payload, 12)
    return name is not None and name.endswith(".local")


def _dns_name_decode(data: bytes, offset: int) -> str | None:
    """Decode a DNS (possibly compressed) name into dotted form, or None."""
    parts: list[str] = []
    while True:
        if offset >= len(data):
            return None
        length = data[offset]
        if length & 0xC0 == 0xC0:  # pointer
            if offset + 2 > len(data):
                return None
            offset = _read_u16_be(data, offset) & 0x3FFF
            continue
        if length == 0:
            return ".".join(parts)
        offset += 1
        if offset + length > len(data):
            return None
        parts.append(data[offset : offset + length].decode("utf-8", errors="replace"))
        offset += length


def _looks_like_snmp(payload: bytes) -> bool:
    """SNMP is ASN.1 BER: a SEQUENCE (0x30) followed by a version INTEGER."""
    return (
        bool(payload)
        and len(payload) >= 4
        and payload[0] == 0x30
        and payload[2] == 0x02
        and payload[3] == 0x01
    )


def _looks_like_onvif(payload: bytes) -> bool:
    upper = payload.upper()
    return b"ONVIF" in upper or b"WS-DISCOVERY" in upper or b"SOAPENV" in upper


def _classify(packet: PCAPPacket) -> str:
    payload = packet.payload
    if not payload:
        return "unknown"
    if packet.transport == "udp":
        if (packet.dst_port == SSDP_PORT or packet.src_port == SSDP_PORT) and _looks_like_ssdp(payload):
            return "ssdp"
        if (packet.dst_port == MDNS_PORT or packet.src_port == MDNS_PORT) and _looks_like_mdns(payload):
            return "mdns"
        if (packet.dst_port in SNMP_PORTS or packet.src_port in SNMP_PORTS) and _looks_like_snmp(payload):
            return "snmp"
        if (packet.dst_port in ONVIF_PORTS or packet.src_port in ONVIF_PORTS) and _looks_like_onvif(payload):
            return "onvif"
        return "unknown"
    # TCP
    if (packet.dst_port in RTSP_PORTS or packet.src_port in RTSP_PORTS) and _looks_like_rtsp(payload):
        return "rtsp"
    if (packet.dst_port in HTTP_PORTS or packet.src_port in HTTP_PORTS) and _looks_like_http(payload):
        return "onvif" if _looks_like_onvif(payload) else "http"
    # Port-agnostic content detection.
    if _looks_like_rtsp(payload):
        return "rtsp"
    if _looks_like_http(payload):
        return "onvif" if _looks_like_onvif(payload) else "http"
    return "unknown"


def _sample_lines(payload: bytes, limit: int = 4) -> list[str]:
    """Return short, header-only samples (never opaque payload bytes)."""
    out: list[str] = []
    for line in payload.split(b"\r\n")[:limit]:
        text = line.decode("utf-8", errors="replace").strip()
        if text:
            out.append(text[:120])
    return out


# ------------------------------------------------------------------ import


def _iter_records(data: bytes):
    """Yield (index, timestamp, raw packet bytes) from a PCAP byte string."""
    if len(data) < 24:
        return
    magic = int.from_bytes(data[0:4], "little")
    # magic 0xa1b2c3d4 = little-endian, 0xd4c3b2a1 = big-endian
    if magic == 0xA1B2C3D4:
        endian = "<"
    elif magic == 0xD4C3B2A1:
        endian = ">"
    else:
        # Not a classic PCAP; could be PCAP-NG.  We only support classic PCAP.
        return
    # network link type at offset 20
    link_type = int.from_bytes(data[20:24], "little" if endian == "<" else "big")
    offset = 24
    index = 0
    while offset + 16 <= len(data):
        ts_sec, ts_usec, incl_len, _orig_len = struct.unpack(endian + "IIII", data[offset : offset + 16])
        offset += 16
        if offset + incl_len > len(data):
            break
        packet_data = data[offset : offset + incl_len]
        offset += incl_len
        timestamp = ts_sec + ts_usec / 1_000_000.0
        yield index, timestamp, link_type, packet_data
        index += 1


def _parse_packet(index: int, timestamp: float, link_type: int, raw: bytes) -> PCAPPacket | None:
    pkt = PCAPPacket(index=index, timestamp=timestamp, link_type=link_type)
    offset = 0
    if link_type == LinkType.Ethernet:
        if len(raw) < 14:
            return pkt
        ethertype = _read_u16_be(raw, 12)
        pkt.ethertype = ethertype
        offset = 14
    elif link_type == LinkType.RawIP:
        offset = 0
    else:
        pkt.payload = raw
        return pkt

    if pkt.ethertype == 0x0800:
        ip = _parse_ipv4(raw, offset)
        if ip is None:
            return pkt
        pkt.src_ip = ip["src_ip"]
        pkt.dst_ip = ip["dst_ip"]
        pkt.protocol = ip["protocol"]
        body_offset = ip["header_end"]
        pkt_end = ip["packet_end"] if ip["packet_end"] <= len(raw) else len(raw)
        pkt.payload = raw[body_offset:pkt_end]
        if ip["protocol"] == 6:
            pkt.transport = "tcp"
            tcp = _parse_tcp(raw, body_offset)
            if tcp:
                pkt.src_port = tcp["src_port"]
                pkt.dst_port = tcp["dst_port"]
                pkt.payload = raw[tcp["data_start"] : pkt_end]
        elif ip["protocol"] == 17:
            pkt.transport = "udp"
            udp = _parse_udp(raw, body_offset)
            if udp:
                pkt.src_port = udp["src_port"]
                pkt.dst_port = udp["dst_port"]
                pkt.payload = raw[udp["data_start"] : pkt_end]
    elif pkt.ethertype == 0x86DD:
        # IPv6: not parsed beyond the header; payload left raw.
        pkt.payload = raw[offset + 40 :] if len(raw) > offset + 40 else b""
    return pkt


def _flow_key(pkt: PCAPPacket) -> tuple:
    return (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port, pkt.transport)


def _key_str(key: tuple) -> str:
    return f"{key[0]}:{key[1]} -> {key[2]}:{key[3]} [{key[4]}]"


def import_pcap(source: str | Path) -> PCAPImport:
    """Import a PCAP file and extract application flows.

    File import only: no live capture, no sockets.  Returns a
    :class:`PCAPImport` with flows grouped by detected application protocol.
    """
    source = str(source)
    result = PCAPImport(source=source, link_type=0, packet_count=0, flow_count=0)
    try:
        data = Path(source).read_bytes()
    except OSError as exc:
        result.error = f"cannot read {source}: {type(exc).__name__}"
        return result

    records = list(_iter_records(data))
    if not records:
        result.error = "no valid PCAP records found (not a classic PCAP file?)"
        return result

    # Link type from the global header of the first record stream.
    result.link_type = records[0][2] if records else 0
    packets: list[PCAPPacket] = []
    for index, timestamp, link_type, raw in records:
        pkt = _parse_packet(index, timestamp, link_type, raw)
        if pkt is not None:
            packets.append(pkt)
    result.packet_count = len(packets)

    # Reassemble unidirectional flows.
    flows_map: dict[tuple, PCAPFlow] = {}
    flow_order: list[tuple] = []
    for pkt in packets:
        if pkt.src_ip is None or pkt.src_port is None or pkt.dst_ip is None or pkt.dst_port is None:
            continue
        if not pkt.transport:
            continue
        key = _flow_key(pkt)
        if key not in flows_map:
            flows_map[key] = PCAPFlow(
                flow_id=f"flow-{len(flows_map)}",
                src_ip=pkt.src_ip,
                src_port=pkt.src_port,
                dst_ip=pkt.dst_ip,
                dst_port=pkt.dst_port,
                protocol=pkt.transport,
                first_timestamp=pkt.timestamp,
                last_timestamp=pkt.timestamp,
            )
            flow_order.append(key)
        flow = flows_map[key]
        flow.packets += 1
        flow.byte_count += len(pkt.payload)
        flow.payload += pkt.payload
        flow.last_timestamp = pkt.timestamp
        if len(flow.samples) < 6:
            flow.samples.extend(_sample_lines(pkt.payload))
            flow.samples = flow.samples[:6]

    # Classify each flow.
    for key in flow_order:
        flow = flows_map[key]
        # Use a representative packet (first with payload) for classification.
        rep = next(
            (
                p
                for p in packets
                if _flow_key(p) == key and p.payload and p.src_ip == key[0] and p.src_port == key[1]
            ),
            None,
        )
        flow.application = _classify(rep) if rep else "unknown"
        result.flows.append(flow)

    result.flow_count = len(result.flows)
    by_protocol: dict[str, list[PCAPFlow]] = {}
    for flow in result.flows:
        by_protocol.setdefault(flow.application, []).append(flow)
    result.by_protocol = by_protocol
    return result


def flows_by_protocol(import_result: PCAPImport, protocol: str) -> list[PCAPFlow]:
    """Convenience: flows for one application protocol."""
    return import_result.by_protocol.get(protocol, [])


# keep the module import-safe: dataclasses_asdict not needed; expose a helper
def to_dict(flow: PCAPFlow) -> dict[str, Any]:
    return dataclasses.asdict(flow)
