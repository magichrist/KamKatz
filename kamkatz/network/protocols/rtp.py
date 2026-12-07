"""RTP header metadata parser.

Header semantics are reused from :mod:`kamkatz.recon.rtp_rtcp`; this parser
adds the flow context (direction, ports, packet references) and a conservative
RTP-vs-RTCP discrimination.  Payload bytes are summarized, never stored.
"""

from __future__ import annotations

from kamkatz.recon.rtp_rtcp import RTP_PAYLOAD_TYPES, parse_rtp_packet

from ..analysis.models import Confidence
from ._common import make_observation
from .registry import ParseContext

__all__ = ["RtpParser"]


class RtpParser:
    """Parse one RTP header from a UDP datagram or interleaved TCP frame."""

    id = "rtp"
    versions = ("RFC3550",)
    safe_for_auto_parse = True

    def parse(self, context: ParseContext):
        packet = parse_rtp_packet(context.payload)
        if packet is None:
            context.reject("rtp: not a valid RTP header")
            return None
        second = context.payload[1]
        if 192 <= second <= 223 and context.destination_port % 2 == 1:
            context.reject("rtp: RTCP packet type on an odd port")
            return None
        codec, clock_rate = RTP_PAYLOAD_TYPES.get(packet.payload_type, ("dynamic", 0))
        details: dict[str, object] = {
            "ssrc": f"0x{packet.ssrc:08x}",
            "ssrc_int": packet.ssrc,
            "payload_type": packet.payload_type,
            "sequence": packet.sequence,
            "timestamp": packet.timestamp,
            "marker": packet.marker,
            "extension": packet.extension,
            "padding": packet.padding,
            "csrc_count": len(packet.csrc),
            "payload_bytes": len(packet.payload),
            "codec_hint": codec,
            "clock_rate_hint": clock_rate,
        }
        summary = f"RTP pt={packet.payload_type} seq={packet.sequence} ssrc=0x{packet.ssrc:08x}"
        even_port = context.destination_port % 2 == 0 or context.source_port % 2 == 0
        confidence = Confidence.HIGH if even_port or context.is_tcp else Confidence.MEDIUM
        return make_observation(
            context,
            parser_id=self.id,
            parser_version=self.versions[-1],
            protocol="rtp",
            confidence=confidence,
            summary=summary,
            details=details,
        )
