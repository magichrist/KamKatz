"""RTCP metadata parser.

Reuses :func:`kamkatz.recon.rtp_rtcp.parse_rtcp_packet` for header semantics
and summarizes sender/receiver report statistics (loss, jitter, round-trip
fields) without ever storing media content.  SDES identity text is redacted and
truncated.
"""

from __future__ import annotations

from kamkatz.evidence.redaction import Redactor
from kamkatz.recon.rtp_rtcp import RTCPType, parse_rtcp_packet

from ..analysis.models import Confidence
from ._common import make_observation
from .registry import ParseContext

__all__ = ["RtcpParser"]

_REDACTOR = Redactor()
_TYPE_NAMES = {
    RTCPType.SR: "sender_report",
    RTCPType.RR: "receiver_report",
    RTCPType.SDES: "source_description",
    RTCPType.BYE: "goodbye",
    RTCPType.APP: "application",
}
_MAX_REPORTS = 32


def _report_blocks(raw: bytes, packet_type: int, count: int) -> list[dict[str, object]]:
    """Reception report blocks at their RFC 3550 offsets.

    The shared recon header parser treats an SR's sender info as 20 bytes and
    therefore misaligns the report-block tail; the blocks are re-derived here
    from the raw packet so loss and jitter values stay correct.
    """
    offset = 4 + (24 if packet_type == 200 else 4)
    blocks: list[dict[str, object]] = []
    for _ in range(min(count, _MAX_REPORTS)):
        if offset + 24 > len(raw):
            break
        block = raw[offset : offset + 24]
        blocks.append(
            {
                "ssrc": f"0x{int.from_bytes(block[0:4], 'big'):08x}",
                "fraction_lost": block[4],
                "packets_lost": int.from_bytes(block[5:8], "big", signed=True),
                "extended_highest_sequence": int.from_bytes(block[8:12], "big"),
                "jitter": int.from_bytes(block[12:16], "big"),
                "round_trip_delay": int.from_bytes(block[20:24], "big"),
            }
        )
        offset += 24
    return blocks


class RtcpParser:
    """Parse one RTCP packet and its report blocks."""

    id = "rtcp"
    versions = ("RFC3550",)
    safe_for_auto_parse = True

    def parse(self, context: ParseContext):
        packet = parse_rtcp_packet(context.payload)
        if packet is None:
            context.reject("rtcp: not a valid RTCP header")
            return None
        packet_type = packet.common.packet_type
        if packet_type not in _TYPE_NAMES:
            context.reject("rtcp: unknown packet type")
            return None
        name = _TYPE_NAMES[RTCPType(packet_type)]
        reports = _report_blocks(packet.raw, packet_type, packet.common.count)
        details: dict[str, object] = {
            "packet_type": name,
            "count": packet.common.count,
            "length_words": packet.common.length,
            "reports": reports,
        }
        if packet.sender_info is not None:
            details["sender"] = {
                "ssrc": f"0x{packet.sender_info.ssrc:08x}",
                "rtp_timestamp": packet.sender_info.rtp_timestamp,
                "packet_count": packet.sender_info.sender_packet_count,
                "octet_count": packet.sender_info.sender_octet_count,
            }
        sdes = []
        for chunk in packet.sdes_chunks[:8]:
            items = [
                {"type": item.item_type, "text": _REDACTOR.redact_text(item.text)[:64]}
                for item in chunk.items[:8]
            ]
            sdes.append({"ssrc": f"0x{chunk.ssrc:08x}", "items": items})
        if sdes:
            details["sdes"] = sdes
        if packet.bye_ssrcs:
            details["bye_ssrcs"] = [f"0x{ssrc:08x}" for ssrc in packet.bye_ssrcs[:16]]
        summary = f"RTCP {name} reports={len(reports)}"
        return make_observation(
            context,
            parser_id=self.id,
            parser_version=self.versions[-1],
            protocol="rtcp",
            confidence=Confidence.HIGH,
            summary=summary,
            details=details,
        )
