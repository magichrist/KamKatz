"""RFC 7798 H.265/HEVC RTP depacketization.

Accepted payload formats:

* single NAL unit packets (types 0-47), where the RTP payload header *is* the
  two-byte HEVC NAL header,
* aggregation packets (AP, type 48), split by their ``u16`` length fields,
* fragmentation units (FU, type 49), reassembled from the FU header's
  start/end bits and the reconstructed two-byte NAL header.

PACI packets and reserved types are rejected explicitly.  Every malformed or
truncated payload becomes an explicit issue or an incomplete NAL unit; payload
bytes are never concatenated blindly.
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

_AP = 48
_FU = 49
_PACI = 50
#: Highest NAL unit type defined by HEVC (VPS..reserved VCL/prefix/suffix).
_MAX_NAL_TYPE = 47


@dataclass(slots=True)
class _Fragments:
    """An FU NAL unit still being reassembled."""

    nal_header: bytes
    nal_type: int
    timestamp: int
    data: bytearray = field(default_factory=bytearray)
    refs: list[PacketRef] = field(default_factory=list)

    def close(self, *, complete: bool) -> NalUnit:
        return NalUnit(
            nal_type=self.nal_type,
            data=self.nal_header + bytes(self.data),
            packet_refs=tuple(self.refs),
            complete=complete,
        )


def _aggregated_units(
    payload: bytes, packet: RtpPacket, issues: list[DepacketizationIssue]
) -> list[bytes]:
    """Split an AP payload into validated NAL units (each keeps its 2-byte header)."""
    units: list[bytes] = []
    offset = 2
    while offset + 2 <= len(payload):
        size = int.from_bytes(payload[offset : offset + 2], "big")
        offset += 2
        if size < 2:
            issues.append(
                DepacketizationIssue(packet.packet, "AP aggregated NAL unit is shorter than its header")
            )
            return units
        if offset + size > len(payload):
            issues.append(DepacketizationIssue(packet.packet, "AP aggregated NAL unit is truncated"))
            return units
        unit = payload[offset : offset + size]
        offset += size
        unit_type = (unit[0] >> 1) & 0x3F
        if unit[0] & 0x80:
            issues.append(
                DepacketizationIssue(packet.packet, "AP aggregated NAL has forbidden_zero_bit set")
            )
            continue
        if unit_type > _MAX_NAL_TYPE:
            issues.append(
                DepacketizationIssue(
                    packet.packet, f"AP aggregates invalid NAL unit type {unit_type}"
                )
            )
            continue
        units.append(unit)
    if offset != len(payload):
        issues.append(DepacketizationIssue(packet.packet, "AP has trailing bytes"))
    if not units:
        issues.append(DepacketizationIssue(packet.packet, "AP carried no usable NAL unit"))
    return units


def depacketize(packets: Sequence[RtpPacket]) -> DepacketizedStream:
    """Assemble H.265 NAL units and access units from sequence-ordered packets."""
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
                reason="RTP sequence gap inside FU fragments",
                packet=packet.packet,
            )
        previous_sequence = packet.sequence
        if len(payload) < 2:
            issues.append(DepacketizationIssue(packet.packet, "truncated H.265 RTP payload header"))
            assembler.mark_incomplete()
            continue
        if payload[0] & 0x80:
            issues.append(DepacketizationIssue(packet.packet, "H.265 forbidden_zero_bit is set"))
            close_fragments(complete=False)
            assembler.mark_incomplete()
            continue
        nal_type = (payload[0] >> 1) & 0x3F
        if nal_type <= _MAX_NAL_TYPE:
            close_fragments(
                complete=False,
                reason="single NAL unit interrupted an FU fragment",
                packet=packet.packet,
            )
            emit(
                NalUnit(nal_type, bytes(payload), (packet.packet,), True),
                packet.timestamp,
                packet.marker,
            )
        elif nal_type == _AP:
            close_fragments(complete=False)
            units = _aggregated_units(payload, packet, issues)
            for index, unit in enumerate(units):
                emit(
                    NalUnit((unit[0] >> 1) & 0x3F, unit, (packet.packet,), True),
                    packet.timestamp,
                    packet.marker and index == len(units) - 1,
                )
        elif nal_type == _FU:
            if len(payload) < 3:
                issues.append(DepacketizationIssue(packet.packet, "truncated FU header"))
                close_fragments(complete=False)
                assembler.mark_incomplete()
                continue
            fu_header = payload[2]
            start = bool(fu_header & 0x80)
            end = bool(fu_header & 0x40)
            fragment_type = fu_header & 0x3F
            if fragment_type > _MAX_NAL_TYPE:
                issues.append(
                    DepacketizationIssue(
                        packet.packet, f"invalid FU fragment type {fragment_type}"
                    )
                )
                close_fragments(complete=False)
                assembler.mark_incomplete()
                continue
            if start:
                close_fragments(
                    complete=False,
                    reason="new FU start before the previous fragment ended",
                    packet=packet.packet,
                )
                header = bytes(
                    [(payload[0] & 0x81) | (fragment_type << 1), payload[1]]
                )
                fragments = _Fragments(
                    nal_header=header,
                    nal_type=fragment_type,
                    timestamp=packet.timestamp,
                    data=bytearray(payload[3:]),
                    refs=[packet.packet],
                )
            elif fragments is None:
                issues.append(
                    DepacketizationIssue(packet.packet, "FU continuation without a start fragment")
                )
                assembler.mark_incomplete()
                continue
            elif fragments.nal_type != fragment_type or fragments.timestamp != packet.timestamp:
                close_fragments(
                    complete=False,
                    reason="FU fragment does not match the open NAL unit",
                    packet=packet.packet,
                )
                continue
            else:
                fragments.data.extend(payload[3:])
                fragments.refs.append(packet.packet)
            if end and fragments is not None:
                emit(fragments.close(complete=True), fragments.timestamp, packet.marker)
                fragments = None
        elif nal_type == _PACI:
            issues.append(
                DepacketizationIssue(packet.packet, "PACI packets are not supported")
            )
            assembler.mark_incomplete()
        else:
            issues.append(
                DepacketizationIssue(packet.packet, f"reserved H.265 NAL unit type {nal_type}")
            )
            assembler.mark_incomplete()

    last_packet = packets[-1].packet if packets else None
    close_fragments(
        complete=False,
        reason="stream ended inside an FU fragment",
        packet=last_packet,
    )
    access_units.extend(assembler.flush())
    return DepacketizedStream(
        codec=Codec.H265,
        access_units=tuple(access_units),
        issues=tuple(issues),
    )
