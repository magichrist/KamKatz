"""SDP media description parser.

The base session/media structure is reused from :func:`kamkatz.recon.rtsp.parse_sdp`;
this parser adds the RTSP correlation details the traffic analyzer needs
(payload-type maps, codec parameters, control URLs, encryption attributes) and
redacts control URLs.  SDP is found either as a raw payload or as the body of
an RTSP DESCRIBE response.
"""

from __future__ import annotations

from kamkatz.evidence.redaction import Redactor
from kamkatz.recon.rtsp import parse_sdp

from ..analysis.models import Confidence
from ._common import decode_text, make_observation, split_head_body
from .registry import ParseContext

__all__ = ["SdpParser"]

_REDACTOR = Redactor()
_MAX_MEDIA_SECTIONS = 8
_MAX_FORMATS = 16


def _extract_sdp(payload: bytes) -> str | None:
    text = decode_text(payload)
    stripped = text.lstrip()
    if stripped.startswith("v="):
        return text
    lines, body = split_head_body(payload)
    if not lines:
        return None
    header_text = "\n".join(decode_text(line) for line in lines)
    if "content-type:" in header_text.lower() and "sdp" in header_text.lower():
        return decode_text(body)
    return None


class SdpParser:
    """Parse SDP media sections, payload types and codec parameters."""

    id = "sdp"
    versions = ("RFC4566",)
    safe_for_auto_parse = True

    def parse(self, context: ParseContext):
        text = _extract_sdp(context.payload)
        if text is None:
            context.reject("sdp: no SDP body found")
            return None
        sdp = parse_sdp(text)
        if not sdp.media and not sdp.session_name:
            context.reject("sdp: empty or unparseable description")
            return None
        crypto_sections = self._crypto_sections(text)
        media: list[dict[str, object]] = []
        for index, section in enumerate(sdp.media[:_MAX_MEDIA_SECTIONS]):
            payload_types = []
            for payload_type in section.formats[:_MAX_FORMATS]:
                encoding, clock_rate = section.rtpmap.get(payload_type, ("", 0))
                payload_types.append(
                    {
                        "payload_type": payload_type,
                        "encoding": encoding,
                        "clock_rate": clock_rate,
                        "fmtp": section.fmtp.get(payload_type, "")[:256],
                    }
                )
            media.append(
                {
                    "index": index,
                    "type": section.media_type,
                    "port": section.port,
                    "protocol": section.protocol,
                    "formats": list(section.formats[:_MAX_FORMATS]),
                    "payload_types": payload_types,
                    "control": _REDACTOR.redact_url(section.control)[:256],
                    "crypto": index in crypto_sections,
                    "connection_address": section.attributes.get("connection_address", ""),
                }
            )
        details: dict[str, object] = {
            "session_name": sdp.session_name[:128],
            "connection_address": sdp.connection_address,
            "media": media,
        }
        summary = f"SDP {len(media)} media section(s)"
        if media:
            summary += ": " + ", ".join(str(item["type"]) for item in media)
        confidence = Confidence.HIGH if media else Confidence.MEDIUM
        return make_observation(
            context,
            parser_id=self.id,
            parser_version=self.versions[-1],
            protocol="sdp",
            confidence=confidence,
            summary=summary,
            details=details,
        )

    @staticmethod
    def _crypto_sections(text: str) -> set[int]:
        """Indexes of media sections carrying an ``a=crypto`` attribute."""
        sections: set[int] = set()
        index = -1
        for line in text.splitlines()[:2048]:
            if line.startswith("m="):
                index += 1
            elif line.startswith("a=crypto:") and index >= 0:
                sections.add(index)
        return sections
