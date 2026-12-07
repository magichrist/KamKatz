"""Bounds-checked link and network decoding for captured frames.

``decode_frame`` never raises on hostile input: every length is checked
against the bytes that actually exist, malformed structures produce a typed
:class:`DecodedFrame` with an ``error`` reason and whatever header fields were
safely readable, and a truncated capture is flagged rather than trusted.

IPv4 fragments are *detected and labelled*, never silently reassembled: only
the first fragment's payload is exposed and later fragments carry no transport
header.  IPv6 extension-header walking is deliberately basic (hop-by-hop,
routing, fragment, destination options and AH) and records what it skipped.
"""

from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field
from typing import Any

from kamkatz.network.capture.pcapng import PcapRecord

from .models import Endpoint, PacketRef

__all__ = [
    "ArpHeader",
    "DecodedFrame",
    "EthernetHeader",
    "IcmpHeader",
    "Ipv4Header",
    "Ipv6Header",
    "TcpHeader",
    "UdpHeader",
    "decode_frame",
]

_ETHERTYPE_IPV4 = 0x0800
_ETHERTYPE_ARP = 0x0806
_ETHERTYPE_IPV6 = 0x86DD
_VLAN_ETHERTYPES = frozenset({0x8100, 0x88A8, 0x9100})
_MAX_VLAN_TAGS = 3
_LINKTYPE_ETHERNET = 1
_LINKTYPE_RAW_IP = 101
_MAX_IPV6_EXTENSIONS = 8

_TCP_FLAG_NAMES: tuple[tuple[int, str], ...] = (
    (0x100, "NS"),
    (0x080, "CWR"),
    (0x040, "ECE"),
    (0x020, "URG"),
    (0x010, "ACK"),
    (0x008, "PSH"),
    (0x004, "RST"),
    (0x002, "SYN"),
    (0x001, "FIN"),
)


def _mac(raw: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in raw)


def _ip(raw: bytes) -> str:
    return ipaddress.ip_address(raw).compressed


@dataclass(frozen=True, slots=True)
class EthernetHeader:
    destination: str
    source: str
    ethertype: int
    vlan_ids: tuple[int, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "destination": self.destination,
            "source": self.source,
            "ethertype": f"0x{self.ethertype:04x}",
            "vlans": list(self.vlan_ids),
        }


@dataclass(frozen=True, slots=True)
class ArpHeader:
    operation: int
    sender_mac: str
    sender_ip: str
    target_mac: str
    target_ip: str

    @property
    def operation_name(self) -> str:
        return {1: "request", 2: "reply"}.get(self.operation, f"op-{self.operation}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "operation": self.operation,
            "operation_name": self.operation_name,
            "sender_mac": self.sender_mac,
            "sender_ip": self.sender_ip,
            "target_mac": self.target_mac,
            "target_ip": self.target_ip,
        }


@dataclass(frozen=True, slots=True)
class Ipv4Header:
    source: str
    destination: str
    protocol: int
    ttl: int
    identification: int
    fragment_offset: int
    more_fragments: bool
    total_length: int
    header_length: int

    @property
    def is_fragment(self) -> bool:
        return self.fragment_offset > 0 or self.more_fragments

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "destination": self.destination,
            "protocol": self.protocol,
            "ttl": self.ttl,
            "identification": self.identification,
            "fragment_offset": self.fragment_offset,
            "more_fragments": self.more_fragments,
            "fragment": self.is_fragment,
            "total_length": self.total_length,
            "header_length": self.header_length,
        }


@dataclass(frozen=True, slots=True)
class Ipv6Header:
    source: str
    destination: str
    next_header: int
    hop_limit: int
    payload_length: int
    extension_headers: tuple[int, ...] = ()
    fragment_offset: int = 0
    more_fragments: bool = False

    @property
    def is_fragment(self) -> bool:
        return self.fragment_offset > 0 or self.more_fragments

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "destination": self.destination,
            "next_header": self.next_header,
            "hop_limit": self.hop_limit,
            "payload_length": self.payload_length,
            "extension_headers": list(self.extension_headers),
            "fragment_offset": self.fragment_offset,
            "more_fragments": self.more_fragments,
            "fragment": self.is_fragment,
        }


@dataclass(frozen=True, slots=True)
class TcpHeader:
    source_port: int
    destination_port: int
    sequence: int
    acknowledgement: int
    data_offset: int
    flags: tuple[str, ...]
    window: int
    checksum: int
    urgent_pointer: int

    @property
    def flag_names(self) -> frozenset[str]:
        return frozenset(self.flags)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "sequence": self.sequence,
            "acknowledgement": self.acknowledgement,
            "data_offset": self.data_offset,
            "flags": list(self.flags),
            "window": self.window,
        }


@dataclass(frozen=True, slots=True)
class UdpHeader:
    source_port: int
    destination_port: int
    length: int
    checksum: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_port": self.source_port,
            "destination_port": self.destination_port,
            "length": self.length,
            "checksum": self.checksum,
        }


@dataclass(frozen=True, slots=True)
class IcmpHeader:
    type: int
    code: int
    checksum: int
    rest: bytes = b""

    @property
    def identifier(self) -> int | None:
        if len(self.rest) >= 2 and self.type in (0, 8):
            return int.from_bytes(self.rest[:2], "big")
        return None

    @property
    def sequence(self) -> int | None:
        if len(self.rest) >= 4 and self.type in (0, 8):
            return int.from_bytes(self.rest[2:4], "big")
        return None

    def to_dict(self) -> dict[str, Any]:
        return {"type": self.type, "code": self.code, "checksum": self.checksum}


@dataclass(slots=True)
class DecodedFrame:
    """One decoded capture frame with header summaries and payload."""

    packet: PacketRef
    link_type: int
    ethernet: EthernetHeader | None = None
    arp: ArpHeader | None = None
    ipv4: Ipv4Header | None = None
    ipv6: Ipv6Header | None = None
    tcp: TcpHeader | None = None
    udp: UdpHeader | None = None
    icmp: IcmpHeader | None = None
    payload: bytes = b""
    truncated: bool = False
    error: str | None = None
    vlan_ids: tuple[int, ...] = field(default_factory=tuple)

    @property
    def transport(self) -> int | None:
        if self.tcp is not None:
            return 6
        if self.udp is not None:
            return 17
        if self.icmp is not None:
            if self.ipv6 is not None:
                return 58
            return 1
        if self.ipv4 is not None:
            return self.ipv4.protocol
        if self.ipv6 is not None:
            return self.ipv6.next_header
        return None

    @property
    def source_ip(self) -> str | None:
        if self.ipv4 is not None:
            return self.ipv4.source
        if self.ipv6 is not None:
            return self.ipv6.source
        return None

    @property
    def destination_ip(self) -> str | None:
        if self.ipv4 is not None:
            return self.ipv4.destination
        if self.ipv6 is not None:
            return self.ipv6.destination
        return None

    @property
    def source(self) -> Endpoint | None:
        address = self.source_ip
        if address is None:
            return None
        port = 0
        if self.tcp is not None:
            port = self.tcp.source_port
        elif self.udp is not None:
            port = self.udp.source_port
        return Endpoint(address, port)

    @property
    def destination(self) -> Endpoint | None:
        address = self.destination_ip
        if address is None:
            return None
        port = 0
        if self.tcp is not None:
            port = self.tcp.destination_port
        elif self.udp is not None:
            port = self.udp.destination_port
        return Endpoint(address, port)

    @property
    def is_fragment(self) -> bool:
        if self.ipv4 is not None:
            return self.ipv4.is_fragment
        if self.ipv6 is not None:
            return self.ipv6.is_fragment
        return False

    @property
    def vlan(self) -> int | None:
        return self.vlan_ids[0] if self.vlan_ids else None

    def summary(self) -> str:
        if self.error:
            return f"frame {self.packet.index}: {self.error}"
        parts: list[str] = []
        if self.ethernet is not None:
            parts.append("ethernet")
        if self.arp is not None:
            parts.append(f"arp {self.arp.operation_name}")
        if self.ipv4 is not None:
            parts.append(f"ipv4 {self.ipv4.source}->{self.ipv4.destination}")
        if self.ipv6 is not None:
            parts.append(f"ipv6 {self.ipv6.source}->{self.ipv6.destination}")
        if self.tcp is not None:
            parts.append(f"tcp {self.tcp.source_port}->{self.tcp.destination_port}")
        if self.udp is not None:
            parts.append(f"udp {self.udp.source_port}->{self.udp.destination_port}")
        if self.icmp is not None:
            parts.append(f"icmp type={self.icmp.type} code={self.icmp.code}")
        parts.append(f"{len(self.payload)} payload bytes")
        if self.truncated:
            parts.append("truncated")
        if self.is_fragment:
            parts.append("fragment")
        return f"frame {self.packet.index}: " + ", ".join(parts)

    def to_dict(self) -> dict[str, Any]:
        return {
            "packet": self.packet.to_dict(),
            "link_type": self.link_type,
            "ethernet": None if self.ethernet is None else self.ethernet.to_dict(),
            "arp": None if self.arp is None else self.arp.to_dict(),
            "ipv4": None if self.ipv4 is None else self.ipv4.to_dict(),
            "ipv6": None if self.ipv6 is None else self.ipv6.to_dict(),
            "tcp": None if self.tcp is None else self.tcp.to_dict(),
            "udp": None if self.udp is None else self.udp.to_dict(),
            "icmp": None if self.icmp is None else self.icmp.to_dict(),
            "payload_bytes": len(self.payload),
            "truncated": self.truncated,
            "error": self.error,
        }


def decode_frame(record: PcapRecord) -> DecodedFrame:
    """Decode one captured record; never raises for hostile or truncated bytes."""
    frame = DecodedFrame(
        packet=PacketRef(index=record.index, timestamp=record.timestamp),
        link_type=record.link_type,
    )
    data = record.data
    try:
        if record.link_type == _LINKTYPE_ETHERNET:
            _decode_ethernet(frame, data)
        elif record.link_type == _LINKTYPE_RAW_IP:
            if not data:
                frame.error = "empty raw-IP frame"
            elif data[0] >> 4 == 4:
                _decode_ipv4(frame, data)
            elif data[0] >> 4 == 6:
                _decode_ipv6(frame, data)
            else:
                frame.error = "raw-IP frame is neither IPv4 nor IPv6"
        else:
            frame.error = f"unsupported link type {record.link_type}"
    except (IndexError, ValueError, struct.error) as exc:  # defensive: bounds bugs become data
        frame.error = f"malformed frame: {exc}"
        frame.payload = b""
        frame.truncated = True
    return frame


# ------------------------------------------------------------------ link layer


def _decode_ethernet(frame: DecodedFrame, data: bytes) -> None:
    if len(data) < 14:
        frame.error = "truncated ethernet header"
        frame.truncated = True
        return
    destination = _mac(data[0:6])
    source = _mac(data[6:12])
    ethertype = int.from_bytes(data[12:14], "big")
    offset = 14
    vlan_ids: list[int] = []
    while ethertype in _VLAN_ETHERTYPES:
        if len(vlan_ids) >= _MAX_VLAN_TAGS or offset + 4 > len(data):
            frame.error = "truncated or over-nested VLAN stack"
            frame.truncated = True
            break
        tci = int.from_bytes(data[offset : offset + 2], "big")
        vlan_ids.append(tci & 0x0FFF)
        ethertype = int.from_bytes(data[offset + 2 : offset + 4], "big")
        offset += 4
    frame.ethernet = EthernetHeader(
        destination=destination, source=source, ethertype=ethertype, vlan_ids=tuple(vlan_ids)
    )
    frame.vlan_ids = tuple(vlan_ids)
    payload = data[offset:]
    if ethertype == _ETHERTYPE_ARP:
        _decode_arp(frame, payload)
    elif ethertype == _ETHERTYPE_IPV4:
        _decode_ipv4(frame, payload)
    elif ethertype == _ETHERTYPE_IPV6:
        _decode_ipv6(frame, payload)
    else:
        frame.payload = payload


def _decode_arp(frame: DecodedFrame, data: bytes) -> None:
    if len(data) < 8:
        frame.error = "truncated ARP header"
        frame.truncated = True
        return
    hardware_type = int.from_bytes(data[0:2], "big")
    protocol_type = int.from_bytes(data[2:4], "big")
    hardware_len = data[4]
    protocol_len = data[5]
    operation = int.from_bytes(data[6:8], "big")
    needed = 8 + 2 * hardware_len + 2 * protocol_len
    if hardware_type != 1 or protocol_type != _ETHERTYPE_IPV4 or hardware_len != 6 or protocol_len != 4:
        frame.error = "unsupported ARP address format"
        return
    if len(data) < needed:
        frame.error = "truncated ARP addresses"
        frame.truncated = True
        return
    offset = 8
    sender_mac = _mac(data[offset : offset + 6])
    offset += 6
    sender_ip = _ip(data[offset : offset + 4])
    offset += 4
    target_mac = _mac(data[offset : offset + 6])
    offset += 6
    target_ip = _ip(data[offset : offset + 4])
    frame.arp = ArpHeader(
        operation=operation,
        sender_mac=sender_mac,
        sender_ip=sender_ip,
        target_mac=target_mac,
        target_ip=target_ip,
    )


# ------------------------------------------------------------------ IPv4 / IPv6


def _decode_ipv4(frame: DecodedFrame, data: bytes) -> None:
    if len(data) < 20:
        frame.error = "truncated IPv4 header"
        frame.truncated = True
        return
    version = data[0] >> 4
    ihl = (data[0] & 0x0F) * 4
    if version != 4 or ihl < 20 or ihl > len(data):
        frame.error = "invalid IPv4 header length"
        frame.truncated = True
        return
    total_length = int.from_bytes(data[2:4], "big")
    identification = int.from_bytes(data[4:6], "big")
    fragment_field = int.from_bytes(data[6:8], "big")
    fragment_offset = (fragment_field & 0x1FFF) * 8
    more_fragments = bool(fragment_field & 0x2000)
    protocol = data[9]
    ttl = data[8]
    source = _ip(data[12:16])
    destination = _ip(data[16:20])
    header = Ipv4Header(
        source=source,
        destination=destination,
        protocol=protocol,
        ttl=ttl,
        identification=identification,
        fragment_offset=fragment_offset,
        more_fragments=more_fragments,
        total_length=total_length,
        header_length=ihl,
    )
    frame.ipv4 = header
    if total_length < ihl:
        frame.error = "IPv4 total length smaller than header"
        frame.truncated = True
        return
    payload = data[ihl:total_length]
    if len(payload) < total_length - ihl:
        frame.truncated = True
    if fragment_offset > 0:
        # Later fragment: no transport header exists here.  Never pretend to
        # reassemble; expose the bytes and let the caller decide.
        frame.payload = payload
        return
    _decode_transport(frame, protocol, payload)


def _decode_ipv6(frame: DecodedFrame, data: bytes) -> None:
    if len(data) < 40:
        frame.error = "truncated IPv6 header"
        frame.truncated = True
        return
    payload_length = int.from_bytes(data[4:6], "big")
    next_header = data[6]
    hop_limit = data[7]
    source = _ip(data[8:24])
    destination = _ip(data[24:40])
    payload = data[40 : 40 + payload_length] if payload_length else data[40:]
    if payload_length and len(payload) < payload_length:
        frame.truncated = True
    extensions: list[int] = []
    fragment_offset = 0
    more_fragments = False
    while next_header in (0, 43, 44, 51, 60) and len(extensions) < _MAX_IPV6_EXTENSIONS:
        if next_header == 44:
            if len(payload) < 8:
                frame.truncated = True
                break
            fragment_field = int.from_bytes(payload[2:4], "big")
            fragment_offset = (fragment_field >> 3) * 8
            more_fragments = bool(fragment_field & 0x1)
            extensions.append(next_header)
            next_header = payload[0]
            payload = payload[8:]
        elif next_header == 51:
            if len(payload) < 2:
                frame.truncated = True
                break
            length = (payload[1] + 2) * 4
            if length > len(payload):
                frame.truncated = True
                break
            extensions.append(next_header)
            next_header = payload[0]
            payload = payload[length:]
        else:
            if len(payload) < 2:
                frame.truncated = True
                break
            length = (payload[1] + 1) * 8
            if length > len(payload):
                frame.truncated = True
                break
            extensions.append(next_header)
            next_header = payload[0]
            payload = payload[length:]
    frame.ipv6 = Ipv6Header(
        source=source,
        destination=destination,
        next_header=next_header,
        hop_limit=hop_limit,
        payload_length=payload_length,
        extension_headers=tuple(extensions),
        fragment_offset=fragment_offset,
        more_fragments=more_fragments,
    )
    if fragment_offset > 0:
        frame.payload = payload
        return
    _decode_transport(frame, next_header, payload)


def _decode_transport(frame: DecodedFrame, protocol: int, payload: bytes) -> None:
    frame.payload = payload
    if protocol == 6:
        _decode_tcp(frame, payload)
    elif protocol == 17:
        _decode_udp(frame, payload)
    elif protocol in (1, 58):
        _decode_icmp(frame, payload)


# ------------------------------------------------------------------ transport


def _decode_tcp(frame: DecodedFrame, data: bytes) -> None:
    if len(data) < 20:
        frame.error = "truncated TCP header"
        frame.truncated = True
        return
    source_port, destination_port = struct.unpack("!HH", data[0:4])
    sequence = int.from_bytes(data[4:8], "big")
    acknowledgement = int.from_bytes(data[8:12], "big")
    data_offset = (data[12] >> 4) * 4
    flags_raw = int.from_bytes(data[12:14], "big") & 0x1FF
    flags = tuple(name for bit, name in _TCP_FLAG_NAMES if flags_raw & bit)
    if data_offset < 20 or data_offset > len(data):
        frame.error = "invalid TCP data offset"
        frame.truncated = True
        return
    window = int.from_bytes(data[14:16], "big")
    checksum = int.from_bytes(data[16:18], "big")
    urgent = int.from_bytes(data[18:20], "big")
    frame.tcp = TcpHeader(
        source_port=source_port,
        destination_port=destination_port,
        sequence=sequence,
        acknowledgement=acknowledgement,
        data_offset=data_offset,
        flags=flags,
        window=window,
        checksum=checksum,
        urgent_pointer=urgent,
    )
    frame.payload = data[data_offset:]


def _decode_udp(frame: DecodedFrame, data: bytes) -> None:
    if len(data) < 8:
        frame.error = "truncated UDP header"
        frame.truncated = True
        return
    source_port, destination_port, length, checksum = struct.unpack("!HHHH", data[0:8])
    if length and length < 8:
        frame.error = "invalid UDP length"
        frame.truncated = True
        return
    end = min(length, len(data)) if length else len(data)
    if length and length > len(data):
        frame.truncated = True
    frame.udp = UdpHeader(
        source_port=source_port,
        destination_port=destination_port,
        length=length,
        checksum=checksum,
    )
    frame.payload = data[8:end]


def _decode_icmp(frame: DecodedFrame, data: bytes) -> None:
    if len(data) < 4:
        frame.error = "truncated ICMP header"
        frame.truncated = True
        return
    frame.icmp = IcmpHeader(
        type=data[0],
        code=data[1],
        checksum=int.from_bytes(data[2:4], "big"),
        rest=bytes(data[4:]),
    )
    frame.payload = data[4:]
