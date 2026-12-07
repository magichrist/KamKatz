"""Code-only tests for UDP datagram grouping."""

from __future__ import annotations

import ipaddress
import struct

from kamkatz.network.capture.pcapng import PcapRecord
from kamkatz.network.flows.decoder import decode_frame
from kamkatz.network.flows.udp import UdpGrouper

SRC_MAC = b"\x00\x11\x22\x33\x44\x55"
DST_MAC = b"\x66\x77\x88\x99\xaa\xbb"


def _frame(
    index: int,
    payload: bytes,
    *,
    source: str = "192.168.1.10",
    destination: str = "192.168.1.1",
    source_port: int = 40000,
    destination_port: int = 53,
    timestamp: float | None = None,
):
    udp = struct.pack("!HHHH", source_port, destination_port, 8 + len(payload), 0) + payload
    ip = (
        bytes([0x45, 0])
        + struct.pack("!H", 20 + len(udp))
        + b"\x00\x01"
        + b"\x40\x00"
        + bytes([64, 17])
        + b"\x00\x00"
        + ipaddress.IPv4Address(source).packed
        + ipaddress.IPv4Address(destination).packed
        + udp
    )
    record = PcapRecord(
        index=index,
        timestamp=float(index) if timestamp is None else timestamp,
        link_type=1,
        captured_len=len(DST_MAC + SRC_MAC + b"\x08\x00" + ip),
        original_len=len(DST_MAC + SRC_MAC + b"\x08\x00" + ip),
        data=DST_MAC + SRC_MAC + b"\x08\x00" + ip,
    )
    return decode_frame(record)


def test_datagram_extraction():
    grouper = UdpGrouper()
    datagrams = grouper.feed(_frame(0, b"payload"))
    assert len(datagrams) == 1
    datagram = datagrams[0]
    assert datagram.payload == b"payload"
    assert datagram.source.port == 40000
    assert datagram.destination.port == 53
    assert datagram.packet.index == 0


def test_conversation_grouping_and_counts():
    grouper = UdpGrouper()
    grouper.feed(_frame(0, b"query"))
    grouper.feed(
        _frame(
            1,
            b"answer",
            source="192.168.1.1",
            destination="192.168.1.10",
            source_port=53,
            destination_port=40000,
        )
    )
    conversations = grouper.conversations()
    assert len(conversations) == 1
    conversation = conversations[0]
    assert conversation.datagrams == 2
    assert conversation.forward_datagrams == 1
    assert conversation.reverse_datagrams == 1
    assert conversation.payload_bytes == len(b"query") + len(b"answer")


def test_idle_window_starts_new_conversation():
    grouper = UdpGrouper(idle_window=5.0)
    grouper.feed(_frame(0, b"one", timestamp=0.0))
    grouper.feed(_frame(1, b"two", timestamp=10.0))
    conversations = grouper.conversations()
    assert len(conversations) == 2
    assert conversations[0].closed is True
    assert conversations[1].closed is False


def test_non_udp_frame_is_ignored():
    grouper = UdpGrouper()
    frame = _frame(0, b"x")
    frame.udp = None
    assert grouper.feed(frame) == []
    assert grouper.conversations() == []


def test_truncated_datagram_flag_is_propagated():
    grouper = UdpGrouper()
    frame = _frame(0, b"payload")
    frame.truncated = True
    datagrams = grouper.feed(frame)
    assert datagrams[0].truncated is True


def test_max_conversations_is_bounded():
    grouper = UdpGrouper(idle_window=1.0, max_conversations=2)
    for index in range(10):
        grouper.feed(_frame(index, b"x", timestamp=float(index) * 10))
    conversations = grouper.conversations()
    assert len([item for item in conversations if item.closed]) == 2
    assert len([item for item in conversations if not item.closed]) == 1
