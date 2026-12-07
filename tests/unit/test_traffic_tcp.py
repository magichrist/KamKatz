"""Code-only tests for bounded TCP reassembly edge cases."""

from __future__ import annotations

import ipaddress
import struct

from kamkatz.network.capture.pcapng import PcapRecord
from kamkatz.network.flows.decoder import decode_frame
from kamkatz.network.flows.models import FlowDirection
from kamkatz.network.flows.tcp import TcpReassembler

SRC_MAC = b"\x00\x11\x22\x33\x44\x55"
DST_MAC = b"\x66\x77\x88\x99\xaa\xbb"

_FLAG_SYN = 0x02
_FLAG_ACK = 0x10
_FLAG_PSH = 0x08


def _record(data: bytes, index: int) -> PcapRecord:
    return PcapRecord(
        index=index,
        timestamp=float(index + 1),
        link_type=1,
        captured_len=len(data),
        original_len=len(data),
        data=data,
    )


def _frame(
    index: int,
    seq: int,
    payload: bytes = b"",
    *,
    flags: int = _FLAG_ACK | _FLAG_PSH,
    source: str = "192.168.1.10",
    destination: str = "192.168.1.20",
    source_port: int = 40000,
    destination_port: int = 80,
):
    tcp = (
        struct.pack("!HHIIBBHHH", source_port, destination_port, seq, 0, 5 << 4, flags, 4096, 0, 0) + payload
    )
    ip = (
        bytes([0x45, 0])
        + struct.pack("!H", 20 + len(tcp))
        + b"\x00\x01"
        + b"\x40\x00"
        + bytes([64, 6])
        + b"\x00\x00"
        + ipaddress.IPv4Address(source).packed
        + ipaddress.IPv4Address(destination).packed
        + tcp
    )
    return decode_frame(_record(DST_MAC + SRC_MAC + b"\x08\x00" + ip, index))


def _direction(reassembler: TcpReassembler) -> tuple[object, FlowDirection]:
    key = next(iter(reassembler.streams()))
    return reassembler.streams()[key], FlowDirection.FORWARD


def test_in_order_assembly():
    reassembler = TcpReassembler()
    chunks = reassembler.feed(_frame(0, 1000, b"hello "))
    chunks += reassembler.feed(_frame(1, 1006, b"world"))
    assert b"".join(chunk.data for chunk in chunks) == b"hello world"
    stream, direction = _direction(reassembler)
    state = stream.directions[direction]
    assert state.data == b"hello world"
    assert state.gaps == []
    assert state.midstream_start is True


def test_syn_starts_clean_stream():
    reassembler = TcpReassembler()
    reassembler.feed(_frame(0, 999, flags=_FLAG_SYN))
    reassembler.feed(_frame(1, 1000, b"data"))
    stream, direction = _direction(reassembler)
    assert stream.directions[direction].midstream_start is False


def test_out_of_order_segment_is_held_then_filled():
    reassembler = TcpReassembler()
    reassembler.feed(_frame(0, 1000, b"AB"))
    chunks = reassembler.feed(_frame(1, 1006, b"GH"))
    assert chunks == []
    chunks = reassembler.feed(_frame(2, 1002, b"CDEF"))
    assert b"".join(chunk.data for chunk in chunks) == b"CDEFGH"
    stream, direction = _direction(reassembler)
    state = stream.directions[direction]
    assert state.data == b"ABCDEFGH"
    assert state.out_of_order == 1
    assert state.gaps == []


def test_unfilled_gap_is_preserved_not_bridged():
    reassembler = TcpReassembler()
    reassembler.feed(_frame(0, 1000, b"AB"))
    reassembler.feed(_frame(1, 1006, b"GH"))
    stream, direction = _direction(reassembler)
    state = stream.directions[direction]
    assert state.data == b"AB"
    assert len(state.segments) == 2
    assert [segment.offset for segment in state.segments] == [0, 6]
    assert len(state.gaps) == 1
    gap = state.gaps[0]
    assert (gap.start, gap.end) == (2, 6)
    assert gap.packet_refs


def test_retransmission_is_counted_not_duplicated():
    reassembler = TcpReassembler()
    reassembler.feed(_frame(0, 1000, b"ABCDE"))
    reassembler.feed(_frame(1, 1000, b"ABCDE"))
    stream, direction = _direction(reassembler)
    state = stream.directions[direction]
    assert state.data == b"ABCDE"
    assert state.retransmissions == 1


def test_overlapping_segment_is_trimmed():
    reassembler = TcpReassembler()
    reassembler.feed(_frame(0, 1000, b"ABCDE"))
    reassembler.feed(_frame(1, 1003, b"DEFGH"))
    stream, direction = _direction(reassembler)
    state = stream.directions[direction]
    assert state.data == b"ABCDEFGH"
    assert state.retransmissions == 1


def test_sequence_wrap_is_handled():
    reassembler = TcpReassembler()
    reassembler.feed(_frame(0, 0xFFFFFFFE, b"AB"))
    reassembler.feed(_frame(1, 0x00000000, b"CD"))
    stream, direction = _direction(reassembler)
    assert stream.directions[direction].data == b"ABCD"


def test_midstream_without_syn_is_flagged():
    reassembler = TcpReassembler()
    reassembler.feed(_frame(0, 5000, b"GET / HTTP/1.1\r\n"))
    stream, direction = _direction(reassembler)
    assert stream.directions[direction].midstream_start is True


def test_bounded_stream_bytes_truncates_explicitly():
    reassembler = TcpReassembler(max_stream_bytes=8)
    reassembler.feed(_frame(0, 1000, b"0123456789"))
    stream, direction = _direction(reassembler)
    state = stream.directions[direction]
    assert state.truncated is True
    assert state.data == b"01234567"
    assert state.gaps and state.gaps[-1].start == 8


def test_bounded_pending_segments_truncates():
    reassembler = TcpReassembler(max_segments=2)
    reassembler.feed(_frame(0, 1000, b"A"))
    reassembler.feed(_frame(1, 1005, b"B"))
    reassembler.feed(_frame(2, 1010, b"C"))
    reassembler.feed(_frame(3, 1015, b"D"))
    stream, direction = _direction(reassembler)
    assert stream.directions[direction].truncated is True


def test_non_tcp_frame_is_ignored():
    reassembler = TcpReassembler()
    frame = _frame(0, 1000, b"x")
    frame.tcp = None
    assert reassembler.feed(frame) == []
    assert reassembler.streams() == {}


def test_streams_are_deterministic():
    reassembler = TcpReassembler()
    reassembler.feed(_frame(0, 1000, b"one", source="192.168.1.30", destination="192.168.1.10"))
    reassembler.feed(_frame(1, 1000, b"two", source="192.168.1.10", destination="192.168.1.20"))
    first = list(reassembler.streams())
    second = list(reassembler.streams())
    assert first == second
    assert len(first) == 2


def test_both_directions_are_tracked_separately():
    reassembler = TcpReassembler()
    reassembler.feed(_frame(0, 1000, b"request", source_port=40000, destination_port=80))
    reassembler.feed(
        _frame(
            1,
            2000,
            b"response",
            source="192.168.1.20",
            destination="192.168.1.10",
            source_port=80,
            destination_port=40000,
        )
    )
    stream = next(iter(reassembler.streams().values()))
    assert stream.data_for(FlowDirection.FORWARD) == b"request"
    assert stream.data_for(FlowDirection.REVERSE) == b"response"


def test_invalid_bounds_raise_reassembly_error():
    import pytest

    from kamkatz.network.flows.models import ReassemblyError

    with pytest.raises(ReassemblyError):
        TcpReassembler(max_stream_bytes=0)
    with pytest.raises(ReassemblyError):
        TcpReassembler(max_segments=0)
