"""Code-only tests for bounds-checked link/network decoding."""

from __future__ import annotations

import ipaddress
import struct

from kamkatz.network.capture.pcapng import PcapRecord
from kamkatz.network.flows.decoder import decode_frame

SRC_MAC = b"\x00\x11\x22\x33\x44\x55"
DST_MAC = b"\x66\x77\x88\x99\xaa\xbb"


def _record(data: bytes, *, link_type: int = 1, index: int = 0) -> PcapRecord:
    return PcapRecord(
        index=index,
        timestamp=1.0,
        link_type=link_type,
        captured_len=len(data),
        original_len=len(data),
        data=data,
    )


def _eth(payload: bytes, ethertype: int = 0x0800, *, vlan: int | None = None) -> bytes:
    header = DST_MAC + SRC_MAC
    if vlan is not None:
        header += struct.pack("!HH", 0x8100, vlan & 0x0FFF)
    return header + struct.pack("!H", ethertype) + payload


def _ipv4(src: str, dst: str, protocol: int, payload: bytes, *, ident: int = 1, flags_frag: int = 0) -> bytes:
    total = 20 + len(payload)
    return (
        bytes([0x45, 0])
        + struct.pack("!H", total)
        + struct.pack("!H", ident)
        + struct.pack("!H", flags_frag)
        + bytes([64, protocol])
        + b"\x00\x00"
        + ipaddress.IPv4Address(src).packed
        + ipaddress.IPv4Address(dst).packed
        + payload
    )


def _ipv6(src: str, dst: str, next_header: int, payload: bytes, *, extensions: bytes = b"") -> bytes:
    return (
        struct.pack("!IHBB", 6 << 28, len(extensions) + len(payload), next_header, 64)
        + ipaddress.IPv6Address(src).packed
        + ipaddress.IPv6Address(dst).packed
        + extensions
        + payload
    )


def _tcp(src_port: int, dst_port: int, payload: bytes = b"", *, data_offset: int = 5) -> bytes:
    return (
        struct.pack("!HHIIBBHHH", src_port, dst_port, 1000, 2000, data_offset << 4, 0x18, 4096, 0, 0)
        + payload
    )


def _udp(src_port: int, dst_port: int, payload: bytes, *, length: int | None = None) -> bytes:
    declared = 8 + len(payload) if length is None else length
    return struct.pack("!HHHH", src_port, dst_port, declared, 0) + payload


def test_ethernet_ipv4_tcp():
    frame = decode_frame(_record(_eth(_ipv4("192.168.1.10", "192.168.1.20", 6, _tcp(1234, 554, b"hello")))))
    assert frame.error is None
    assert frame.ethernet is not None
    assert frame.ethernet.ethertype == 0x0800
    assert frame.ipv4 is not None
    assert frame.ipv4.source == "192.168.1.10"
    assert frame.tcp is not None
    assert frame.tcp.source_port == 1234
    assert frame.payload == b"hello"
    assert frame.source is not None and frame.source.port == 1234
    assert frame.transport == 6


def test_vlan_tag_is_decoded():
    frame = decode_frame(_record(_eth(_ipv4("10.0.0.1", "10.0.0.2", 6, _tcp(1, 2)), vlan=42)))
    assert frame.ethernet is not None
    assert frame.ethernet.vlan_ids == (42,)
    assert frame.vlan == 42
    assert frame.ipv4 is not None


def test_arp():
    arp = (
        struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
        + b"\x00\x11\x22\x33\x44\x55"
        + ipaddress.IPv4Address("192.168.1.10").packed
        + b"\x00" * 6
        + ipaddress.IPv4Address("192.168.1.1").packed
    )
    frame = decode_frame(_record(_eth(arp, 0x0806)))
    assert frame.arp is not None
    assert frame.arp.operation_name == "request"
    assert frame.arp.sender_ip == "192.168.1.10"


def test_truncated_ethernet_is_flagged():
    frame = decode_frame(_record(b"\x00" * 8))
    assert frame.error is not None
    assert frame.truncated


def test_ipv4_first_fragment_keeps_transport_header():
    frame = decode_frame(
        _record(_eth(_ipv4("10.0.0.1", "10.0.0.2", 17, _udp(1, 2, b"abcdef"), flags_frag=0x2000)))
    )
    assert frame.ipv4 is not None and frame.ipv4.is_fragment
    assert frame.is_fragment
    assert frame.udp is not None


def test_ipv4_later_fragment_has_no_transport():
    frame = decode_frame(_record(_eth(_ipv4("10.0.0.1", "10.0.0.2", 17, b"abcdef", flags_frag=0x0001))))
    assert frame.ipv4 is not None
    assert frame.ipv4.fragment_offset == 8
    assert frame.udp is None
    assert frame.payload == b"abcdef"


def test_ipv4_declared_length_beyond_capture_is_truncated():
    packet = _ipv4("10.0.0.1", "10.0.0.2", 17, _udp(1, 2, b"data"))
    packet = packet[:24]
    frame = decode_frame(_record(_eth(packet)))
    assert frame.truncated


def test_ipv6_extension_walk():
    hop_by_hop = bytes([17, 0]) + b"\x01\x04\x00\x00\x00\x00"  # next=UDP, 8-byte header
    payload = _udp(5000, 5001, b"x")
    frame = decode_frame(
        _record(_eth(_ipv6("fe80::1", "fe80::2", 0, payload, extensions=hop_by_hop), 0x86DD))
    )
    assert frame.ipv6 is not None
    assert frame.ipv6.extension_headers == (0,)
    assert frame.ipv6.next_header == 17
    assert frame.udp is not None


def test_ipv6_fragment_is_flagged():
    fragment_header = bytes([17, 0]) + struct.pack("!H", 0x0001) + b"\x00\x00\x00\x01"
    frame = decode_frame(
        _record(_eth(_ipv6("fe80::1", "fe80::2", 44, b"payload", extensions=fragment_header), 0x86DD))
    )
    assert frame.ipv6 is not None
    assert frame.ipv6.is_fragment
    assert frame.udp is None


def test_tcp_invalid_data_offset():
    frame = decode_frame(_record(_eth(_ipv4("10.0.0.1", "10.0.0.2", 6, _tcp(1, 2, data_offset=2)))))
    assert frame.error is not None
    assert frame.tcp is None


def test_udp_bad_length():
    frame = decode_frame(_record(_eth(_ipv4("10.0.0.1", "10.0.0.2", 17, _udp(1, 2, b"", length=3)))))
    assert frame.error is not None


def test_icmp_echo():
    icmp = bytes([8, 0, 0, 0]) + struct.pack("!HH", 7, 9) + b"ping"
    frame = decode_frame(_record(_eth(_ipv4("10.0.0.1", "10.0.0.2", 1, icmp))))
    assert frame.icmp is not None
    assert frame.icmp.type == 8
    assert frame.icmp.identifier == 7
    assert frame.transport == 1


def test_raw_ip_link_type():
    frame = decode_frame(_record(_ipv4("10.0.0.1", "10.0.0.2", 17, _udp(1, 2, b"x")), link_type=101))
    assert frame.ipv4 is not None
    assert frame.udp is not None


def test_unsupported_link_type():
    frame = decode_frame(_record(b"\x00" * 20, link_type=147))
    assert frame.error is not None
    assert "link type" in frame.error


def test_hostile_bytes_never_raise():
    payloads = [
        b"",
        b"\xff",
        b"\x00" * 13,
        b"\x00" * 14,
        b"\x45" + b"\xff" * 30,
        b"\x60" + b"\xff" * 60,
        _eth(b"\x45\x00"),
        _eth(_ipv4("10.0.0.1", "10.0.0.2", 6, b"\x00" * 4)),
    ]
    for index, payload in enumerate(payloads):
        frame = decode_frame(_record(payload, index=index))
        assert isinstance(frame.to_dict(), dict)
