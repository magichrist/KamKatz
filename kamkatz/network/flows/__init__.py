"""Transport flow tracking and TCP stream reassembly.

This package turns decoded frames into conversations: normalized flow keys,
packet references, bounded TCP reassembly and UDP datagram grouping.  Every
model keeps the source packet index and timestamp so a parser observation can
always be traced back to the immutable capture.  Importing the package performs
no I/O.
"""

from __future__ import annotations

from .decoder import (
    ArpHeader,
    DecodedFrame,
    EthernetHeader,
    IcmpHeader,
    Ipv4Header,
    Ipv6Header,
    TcpHeader,
    UdpHeader,
    decode_frame,
)
from .models import (
    ByteRange,
    Endpoint,
    Flow,
    FlowDirection,
    FlowKey,
    PacketRef,
    ReassemblyError,
    StreamDirection,
    StreamSegment,
    TcpStream,
    transport_name,
)
from .tcp import ReassembledChunk, TcpReassembler
from .udp import UdpConversation, UdpDatagram, UdpGrouper

__all__ = [
    "ArpHeader",
    "ByteRange",
    "DecodedFrame",
    "Endpoint",
    "EthernetHeader",
    "Flow",
    "FlowDirection",
    "FlowKey",
    "IcmpHeader",
    "Ipv4Header",
    "Ipv6Header",
    "PacketRef",
    "ReassembledChunk",
    "ReassemblyError",
    "StreamDirection",
    "StreamSegment",
    "TcpHeader",
    "TcpReassembler",
    "TcpStream",
    "UdpConversation",
    "UdpDatagram",
    "UdpGrouper",
    "UdpHeader",
    "decode_frame",
    "transport_name",
]
