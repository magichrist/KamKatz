"""Bounded TCP stream reassembly.

The reassembler accepts decoded frames, places segments by 32-bit sequence
number with wrap-aware arithmetic and delivers data strictly in order.  It
handles out-of-order segments, retransmissions and partial overlaps, records
sequence gaps instead of bridging them, flags midstream starts (no SYN seen)
and truncates explicitly when a memory bound is reached.  Nothing is ever
parsed across a gap as if it were contiguous: :meth:`TcpReassembler.streams`
returns the final spans separated by :class:`~.models.ByteRange` gaps.
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass, field

from .decoder import DecodedFrame
from .models import (
    ByteRange,
    FlowDirection,
    FlowKey,
    PacketRef,
    ReassemblyError,
    StreamDirection,
    StreamSegment,
    TcpStream,
)

__all__ = [
    "DEFAULT_MAX_SEGMENTS",
    "DEFAULT_MAX_STREAM_BYTES",
    "ReassembledChunk",
    "TcpReassembler",
]

#: Default per-direction reassembled byte budget.
DEFAULT_MAX_STREAM_BYTES = 8 * 1024 * 1024
#: Default per-direction segment budget (bounds packet references too).
DEFAULT_MAX_SEGMENTS = 4096

_MASK = 0xFFFFFFFF
_HALF = 0x80000000


def _signed_seq_diff(value: int, base: int) -> int:
    """Signed 32-bit difference ``value - base`` (wrap-aware)."""
    diff = (value - base) & _MASK
    if diff >= _HALF:
        diff -= 0x100000000
    return diff


@dataclass(frozen=True, slots=True)
class ReassembledChunk:
    """Newly contiguous bytes delivered for one direction of a TCP flow."""

    flow: FlowKey
    direction: FlowDirection
    offset: int
    data: bytes
    packet_refs: tuple[PacketRef, ...] = ()

    @property
    def end(self) -> int:
        return self.offset + len(self.data)

    def to_dict(self) -> dict[str, object]:
        return {
            "flow": self.flow.to_dict(),
            "direction": self.direction.value,
            "offset": self.offset,
            "length": len(self.data),
            "packets": [ref.to_dict() for ref in self.packet_refs],
        }


@dataclass(slots=True)
class _DirectionState:
    base: int | None = None
    data: bytearray = field(default_factory=bytearray)
    data_refs: list[PacketRef] = field(default_factory=list)
    pending: dict[int, tuple[bytes, PacketRef]] = field(default_factory=dict)
    pending_bytes: int = 0
    retransmissions: int = 0
    out_of_order: int = 0
    midstream_start: bool = False
    truncated: bool = False
    segments_seen: int = 0
    saw_syn: bool = False
    first_packet: PacketRef | None = None
    last_packet: PacketRef | None = None
    truncation_gap: ByteRange | None = None


class TcpReassembler:
    """Reassemble TCP flows from decoded frames within explicit memory bounds."""

    def __init__(
        self,
        *,
        max_stream_bytes: int = DEFAULT_MAX_STREAM_BYTES,
        max_segments: int = DEFAULT_MAX_SEGMENTS,
    ) -> None:
        if max_stream_bytes < 1 or max_segments < 1:
            raise ReassemblyError("max_stream_bytes and max_segments must be positive")
        self.max_stream_bytes = max_stream_bytes
        self.max_segments = max_segments
        self._directions: dict[FlowKey, dict[FlowDirection, _DirectionState]] = {}

    # ------------------------------------------------------------------ feeding
    def feed(self, frame: DecodedFrame) -> list[ReassembledChunk]:
        """Consume one decoded frame and return newly contiguous chunks."""
        tcp = frame.tcp
        source, destination = frame.source, frame.destination
        if tcp is None or source is None or destination is None:
            return []
        key = FlowKey(source, destination, 6, frame.vlan)
        direction = key.direction_of(source)
        state = self._directions.setdefault(key, {}).setdefault(direction, _DirectionState())
        packet = frame.packet
        state.segments_seen += 1
        if state.first_packet is None:
            state.first_packet = packet
        state.last_packet = packet

        flags = tcp.flag_names
        if "SYN" in flags:
            state.saw_syn = True
            if state.base is None:
                state.base = (tcp.sequence + 1) & _MASK
        payload = frame.payload
        if not payload:
            return []
        if state.base is None:
            state.base = tcp.sequence
            state.midstream_start = not state.saw_syn
        relative = _signed_seq_diff(tcp.sequence, state.base)
        if relative < 0:
            # Data before the observed stream base: cannot place it honestly.
            state.retransmissions += 1
            return []
        end = relative + len(payload)
        if end <= len(state.data):
            state.retransmissions += 1
            return []
        if relative < len(state.data):
            trim = len(state.data) - relative
            payload = payload[trim:]
            relative = len(state.data)
            state.retransmissions += 1

        chunks: list[ReassembledChunk] = []
        if relative == len(state.data):
            chunk = self._deliver(key, direction, state, payload, packet)
            if chunk is not None:
                chunks.append(chunk)
            chunks.extend(self._drain(key, direction, state))
        else:
            self._hold(state, relative, payload, packet)
        return chunks

    def _deliver(
        self,
        key: FlowKey,
        direction: FlowDirection,
        state: _DirectionState,
        payload: bytes,
        packet: PacketRef,
    ) -> ReassembledChunk | None:
        if len(state.data_refs) >= self.max_segments:
            state.truncated = True
            return None
        remaining = self.max_stream_bytes - len(state.data)
        if remaining <= 0:
            state.truncated = True
            if state.truncation_gap is None:
                state.truncation_gap = ByteRange(
                    len(state.data), len(state.data) + len(payload), [packet]
                )
            return None
        dropped = 0
        if len(payload) > remaining:
            dropped = len(payload) - remaining
            payload = payload[:remaining]
            state.truncated = True
        offset = len(state.data)
        state.data.extend(payload)
        state.data_refs.append(packet)
        if dropped:
            state.truncation_gap = ByteRange(offset + len(payload), offset + len(payload) + dropped, [packet])
        return ReassembledChunk(
            flow=key,
            direction=direction,
            offset=offset,
            data=bytes(payload),
            packet_refs=(packet,),
        )

    def _hold(self, state: _DirectionState, offset: int, payload: bytes, packet: PacketRef) -> None:
        existing = state.pending.get(offset)
        if existing is not None:
            state.retransmissions += 1
            if len(payload) > len(existing[0]):
                state.pending_bytes += len(payload) - len(existing[0])
                state.pending[offset] = (payload, packet)
            return
        if (
            len(state.pending) >= self.max_segments
            or state.pending_bytes + len(payload) > self.max_stream_bytes
        ):
            state.truncated = True
            if state.truncation_gap is None:
                state.truncation_gap = ByteRange(offset, offset + len(payload), [packet])
            return
        state.out_of_order += 1
        state.pending[offset] = (payload, packet)
        state.pending_bytes += len(payload)

    def _drain(
        self, key: FlowKey, direction: FlowDirection, state: _DirectionState
    ) -> list[ReassembledChunk]:
        chunks: list[ReassembledChunk] = []
        while state.pending:
            offset = min(state.pending)
            if offset > len(state.data):
                break
            payload, packet = state.pending.pop(offset)
            state.pending_bytes -= len(payload)
            if offset < len(state.data):
                trim = len(state.data) - offset
                if trim >= len(payload):
                    state.retransmissions += 1
                    continue
                payload = payload[trim:]
                state.retransmissions += 1
            chunk = self._deliver(key, direction, state, payload, packet)
            if chunk is not None:
                chunks.append(chunk)
        return chunks

    # ------------------------------------------------------------------ results
    def streams(self) -> dict[FlowKey, TcpStream]:
        """Finalize every tracked flow into a :class:`TcpStream`."""
        result: dict[FlowKey, TcpStream] = {}
        for key in sorted(self._directions, key=_flow_sort_key):
            stream = TcpStream(flow=key)
            for direction, state in sorted(
                self._directions[key].items(), key=lambda pair: pair[0].value
            ):
                stream.directions[direction] = self._finalize(state)
            result[key] = stream
        return result

    @staticmethod
    def _finalize(state: _DirectionState) -> StreamDirection:
        spans: list[StreamSegment] = []
        if state.data:
            spans.append(StreamSegment(0, bytes(state.data), tuple(state.data_refs)))
        for offset in sorted(state.pending):
            payload, packet = state.pending[offset]
            if spans:
                last = spans[-1]
                if offset < last.end:
                    trim = last.end - offset
                    if trim >= len(payload):
                        continue
                    payload = payload[trim:]
                    offset = last.end
                if offset == spans[-1].end:
                    previous = spans[-1]
                    spans[-1] = StreamSegment(
                        previous.offset,
                        previous.data + payload,
                        (*previous.packet_refs, packet),
                    )
                    continue
            spans.append(StreamSegment(offset, payload, (packet,)))
        gaps: list[ByteRange] = []
        for previous, following in itertools.pairwise(spans):
            if following.offset > previous.end:
                refs: list[PacketRef] = []
                if previous.packet_refs:
                    refs.append(previous.packet_refs[-1])
                if following.packet_refs:
                    refs.append(following.packet_refs[0])
                gaps.append(ByteRange(previous.end, following.offset, refs))
        if state.truncation_gap is not None:
            gaps.append(state.truncation_gap)
        return StreamDirection(
            data=bytes(state.data),
            segments=spans,
            gaps=gaps,
            retransmissions=state.retransmissions,
            out_of_order=state.out_of_order,
            midstream_start=state.midstream_start,
            truncated=state.truncated,
            segments_seen=state.segments_seen,
            first_packet=state.first_packet,
            last_packet=state.last_packet,
        )


def _flow_sort_key(key: FlowKey) -> tuple[object, ...]:
    return (
        key.endpoint_a.sort_key,
        key.endpoint_b.sort_key,
        key.transport,
        -1 if key.vlan is None else key.vlan,
    )
