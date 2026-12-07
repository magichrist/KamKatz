"""RFC 6184 H.264 RTP depacketization.

Only the payload formats that can be assembled without guessing are accepted:

* single NAL unit packets (types 1-23),
* STAP-A aggregation packets (type 24), whose ``u16`` length fields are used to
  split the aggregated NAL units,
* FU-A fragmentation units (type 28), reassembled from their start/end bits.

The interleaved-mode formats (STAP-B, MTAP16/24, FU-B) are rejected explicitly,
and every malformed or truncated payload is recorded as a
:class:`~..models.DepacketizationIssue` or yields an incomplete NAL unit.  A
payload is never treated as opaque bytes and concatenated.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field

from kamkatz.network.flows.models import PacketRef

from ..models import (
    AccessUnit,
    Codec,
    DepacketizationIssue,
    DepacketizedStream,
    NalUnit,
    RtpPacket,
)
from . import AccessUnitAssembler, NalEvent

__all__ = ["depacketize"]

_STAP_A = 24
_FU_A = 28
#: Interleaved-mode payload formats we cannot honestly assemble.
_INTERLEAVED_TYPES = {25: "STAP-B", 26: "MTAP16", 27: "MTAP24", 29: "FU-B"}


@dataclass(slots=True)
class _Fragments:
    """An FU-A NAL unit still being reassembled."""

    nal_header: int
    nal_type: int
    timestamp: int
    data: bytearray = field(default_factory=bytearray)
    refs: list[PacketRef] = field(default_factory=list)

    def close(self, *, complete: bool) -> NalUnit:
        return NalUnit(
            nal_type=self.nal_type,
            data=bytes([self.nal_header]) + bytes(self.data),
            packet_refs=tuple(self.refs),
            complete=complete,
        )


def _stap_a_units(
    payload: bytes, packet: RtpPacket, issues: list[DepacketizationIssue]
) -> list[bytes]:
    """Split a STAP-A payload into validated single NAL units."""
    units: list[bytes] = []
    offset = 1
    while offset + 2 <= len(payload):
        size = int.from_bytes(payload[offset : offset + 2], "big")
        offset += 2
        if size == 0:
            issues.append(DepacketizationIssue(packet.packet, "STAP-A NAL unit has zero length"))
            return units
        if offset + size > len(payload):
            issues.append(DepacketizationIssue(packet.packet, "STAP-A NAL unit is truncated"))
            return units
        unit = payload[offset : offset + size]
        offset += size
        if unit[0] & 0x80:
            issues.append(
                DepacketizationIssue(packet.packet, "STAP-A aggregated NAL has forbidden_zero_bit set")
            )
            continue
        unit_type = unit[0] & 0x1F
        if not 1 <= unit_type <= 23:
            issues.append(
                DepacketizationIssue(
                    packet.packet, f"STAP-A aggregates invalid NAL unit type {unit_type}"
                )
            )
            continue
        units.append(unit)
    if offset != len(payload):
        issues.append(DepacketizationIssue(packet.packet, "STAP-A has trailing bytes"))
    if not units:
        issues.append(DepacketizationIssue(packet.packet, "STAP-A carried no usable NAL unit"))
    return units


def depacketize(packets: Sequence[RtpPacket]) -> DepacketizedStream:
    """Assemble H.264 NAL units and access units from sequence-ordered packets."""
    assembler = AccessUnitAssembler()
    access_units: list[AccessUnit] = []
    issues: list[DepacketizationIssue] = []
    fragments: _Fragments | None = None
    previous_sequence: int | None = None

    def emit(nal: NalUnit, timestamp: int, marker: bool) -> None:
        access_units.extend(assembler.add(NalEvent(nal=nal, timestamp=timestamp, marker=marker)))

    def close_fragments(
        *, complete: bool, reason: str = "", packet: PacketRef | None = None
    ) -> None:
        nonlocal fragments
        if fragments is None:
            return
        if reason and packet is not None:
            issues.append(DepacketizationIssue(packet, reason))
        emit(fragments.close(complete=complete), fragments.timestamp, False)
        fragments = None

    for packet in packets:
        payload = packet.payload
        if previous_sequence is not None and ((packet.sequence - previous_sequence) & 0xFFFF) != 1:
            assembler.mark_incomplete()
            close_fragments(
                complete=False,
                reason="RTP sequence gap inside FU-A fragments",
                packet=packet.packet,
            )
        previous_sequence = packet.sequence
        if not payload:
            issues.append(DepacketizationIssue(packet.packet, "empty RTP payload"))
            assembler.mark_incomplete()
            continue
        if payload[0] & 0x80:
            issues.append(DepacketizationIssue(packet.packet, "H.264 forbidden_zero_bit is set"))
            close_fragments(complete=False)
            assembler.mark_incomplete()
            continue
        nal_type = payload[0] & 0x1F
        if 1 <= nal_type <= 23:
            close_fragments(
                complete=False,
                reason="single NAL unit interrupted an FU-A fragment",
                packet=packet.packet,
            )
            emit(
                NalUnit(nal_type, bytes(payload), (packet.packet,), True),
                packet.timestamp,
                packet.marker,
            )
        elif nal_type == _STAP_A:
            close_fragments(complete=False)
            units = _stap_a_units(payload, packet, issues)
            for index, unit in enumerate(units):
                emit(
                    NalUnit(unit[0] & 0x1F, unit, (packet.packet,), True),
                    packet.timestamp,
                    packet.marker and index == len(units) - 1,
                )
        elif nal_type == _FU_A:
            if len(payload) < 2:
                issues.append(DepacketizationIssue(packet.packet, "truncated FU-A header"))
                close_fragments(complete=False)
                assembler.mark_incomplete()
                continue
            fu_header = payload[1]
            start = bool(fu_header & 0x80)
            end = bool(fu_header & 0x40)
            fragment_type = fu_header & 0x1F
            if not 1 <= fragment_type <= 23:
                issues.append(
                    DepacketizationIssue(
                        packet.packet, f"invalid FU-A fragment type {fragment_type}"
                    )
                )
                close_fragments(complete=False)
                assembler.mark_incomplete()
                continue
            if start:
                close_fragments(
                    complete=False,
                    reason="new FU-A start before the previous fragment ended",
                    packet=packet.packet,
                )
                fragments = _Fragments(
                    nal_header=(payload[0] & 0xE0) | fragment_type,
                    nal_type=fragment_type,
                    timestamp=packet.timestamp,
                    data=bytearray(payload[2:]),
                    refs=[packet.packet],
                )
            elif fragments is None:
                issues.append(
                    DepacketizationIssue(packet.packet, "FU-A continuation without a start fragment")
                )
                assembler.mark_incomplete()
                continue
            elif fragments.nal_type != fragment_type or fragments.timestamp != packet.timestamp:
                close_fragments(
                    complete=False,
                    reason="FU-A fragment does not match the open NAL unit",
                    packet=packet.packet,
                )
                continue
            else:
                fragments.data.extend(payload[2:])
                fragments.refs.append(packet.packet)
            if end and fragments is not None:
                emit(fragments.close(complete=True), fragments.timestamp, packet.marker)
                fragments = None
        elif nal_type in _INTERLEAVED_TYPES:
            issues.append(
                DepacketizationIssue(
                    packet.packet,
                    f"{_INTERLEAVED_TYPES[nal_type]} interleaved packetization is not supported",
                )
            )
            assembler.mark_incomplete()
        else:
            issues.append(
                DepacketizationIssue(packet.packet, f"invalid H.264 NAL unit type {nal_type}")
            )
            assembler.mark_incomplete()

    last_packet = packets[-1].packet if packets else None
    close_fragments(
        complete=False,
        reason="stream ended inside an FU-A fragment",
        packet=last_packet,
    )
    access_units.extend(assembler.flush())
    return DepacketizedStream(
        codec=Codec.H264,
        access_units=tuple(access_units),
        issues=tuple(issues),
    )
