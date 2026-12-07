"""DNS message metadata parser.

Names are decoded compression-safely (backwards pointers only, bounded jumps,
bounded labels), questions and answers are summarized and malformed tails are
reported instead of trusted.  TXT payloads are truncated because a capture is
untrusted input and TXT records can be arbitrarily large.
"""

from __future__ import annotations

import ipaddress

from ..analysis.models import Confidence
from ._common import decode_text, make_observation
from .registry import ParseContext

__all__ = ["DnsParser"]

_TYPE_NAMES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    41: "OPT",
    43: "DS",
    46: "RRSIG",
    47: "NSEC",
    48: "DNSKEY",
    52: "TLSA",
    64: "SVCB",
    65: "HTTPS",
    255: "ANY",
}
_MAX_QUESTIONS = 8
_MAX_ANSWERS = 32
_MAX_NAME_LENGTH = 255
_MAX_JUMPS = 32
_MAX_TXT = 64


def _read_name(data: bytes, offset: int) -> tuple[str, int] | None:
    labels: list[str] = []
    total = 0
    position = offset
    end: int | None = None
    seen: set[int] = set()
    jumps = 0
    while True:
        if position >= len(data):
            return None
        length = data[position]
        if length & 0xC0 == 0xC0:
            if position + 1 >= len(data):
                return None
            pointer = ((length & 0x3F) << 8) | data[position + 1]
            if end is None:
                end = position + 2
            if pointer >= position or pointer in seen or jumps >= _MAX_JUMPS:
                return None
            seen.add(pointer)
            jumps += 1
            position = pointer
            continue
        if length == 0:
            position += 1
            if end is None:
                end = position
            break
        if length > 63 or position + 1 + length > len(data):
            return None
        label = decode_text(data[position + 1 : position + 1 + length])
        total += len(label) + 1
        if total > _MAX_NAME_LENGTH:
            return None
        labels.append(label)
        position += 1 + length
    return ".".join(labels), end


def _rdata_summary(data: bytes, rtype: int, offset: int, length: int) -> str:
    """Render one bounded, human-readable answer value."""
    end = offset + length
    if end > len(data):
        return "<truncated>"
    raw = data[offset:end]
    if rtype == 1 and length == 4:
        return str(ipaddress.IPv4Address(raw))
    if rtype == 28 and length == 16:
        return str(ipaddress.IPv6Address(raw))
    if rtype in (2, 5, 12):
        parsed = _read_name(data, offset)
        return parsed[0] if parsed else "<malformed>"
    if rtype == 15 and length > 2:
        parsed = _read_name(data, offset + 2)
        preference = int.from_bytes(raw[:2], "big")
        return f"{preference} {parsed[0] if parsed else '<malformed>'}"
    if rtype == 16:
        return decode_text(raw[1 : 1 + min(raw[0], _MAX_TXT)]) if raw else ""
    if rtype == 33 and length > 6:
        parsed = _read_name(data, offset + 6)
        priority, weight, port = (
            int.from_bytes(raw[0:2], "big"),
            int.from_bytes(raw[2:4], "big"),
            int.from_bytes(raw[4:6], "big"),
        )
        return f"{priority} {weight} {port} {parsed[0] if parsed else '<malformed>'}"
    return f"<{length} bytes>"


class DnsParser:
    """Parse DNS queries and responses from UDP (or TCP) payloads."""

    id = "dns"
    versions = ("RFC1035",)
    safe_for_auto_parse = True

    def parse(self, context: ParseContext):
        payload = context.payload
        if len(payload) < 12:
            context.reject("dns: shorter than the fixed header")
            return None
        if context.is_tcp and len(payload) >= 14:
            # DNS over TCP carries a two-byte length prefix.
            declared = int.from_bytes(payload[:2], "big")
            if declared and declared + 2 <= len(payload):
                payload = payload[2 : 2 + declared]
        identifier = int.from_bytes(payload[0:2], "big")
        flags = int.from_bytes(payload[2:4], "big")
        questions_count = int.from_bytes(payload[4:6], "big")
        answers_count = int.from_bytes(payload[6:8], "big")
        authority_count = int.from_bytes(payload[8:10], "big")
        additional_count = int.from_bytes(payload[10:12], "big")
        port_match = bool({context.source_port, context.destination_port} & {53, 5353})
        is_response = bool(flags & 0x8000)
        opcode = (flags >> 11) & 0x0F
        rcode = flags & 0x0F
        truncated = bool(flags & 0x0200)
        offset = 12
        questions: list[dict[str, object]] = []
        for _ in range(min(questions_count, _MAX_QUESTIONS)):
            parsed = _read_name(payload, offset)
            if parsed is None or parsed[1] + 4 > len(payload):
                context.reject("dns: truncated question section")
                truncated = True
                break
            name, offset = parsed
            qtype = int.from_bytes(payload[offset : offset + 2], "big")
            qclass = int.from_bytes(payload[offset + 2 : offset + 4], "big")
            offset += 4
            questions.append(
                {
                    "name": name,
                    "type": qtype,
                    "type_name": _TYPE_NAMES.get(qtype, str(qtype)),
                    "class": qclass,
                }
            )
        answers: list[dict[str, object]] = []
        for _ in range(min(answers_count + authority_count + additional_count, _MAX_ANSWERS)):
            parsed = _read_name(payload, offset)
            if parsed is None or parsed[1] + 10 > len(payload):
                truncated = True
                break
            name, offset = parsed
            rtype = int.from_bytes(payload[offset : offset + 2], "big")
            rclass = int.from_bytes(payload[offset + 2 : offset + 4], "big")
            ttl = int.from_bytes(payload[offset + 4 : offset + 8], "big")
            rdlength = int.from_bytes(payload[offset + 8 : offset + 10], "big")
            offset += 10
            if offset + rdlength > len(payload):
                truncated = True
                break
            answers.append(
                {
                    "name": name,
                    "type": rtype,
                    "type_name": _TYPE_NAMES.get(rtype, str(rtype)),
                    "class": rclass,
                    "ttl": ttl,
                    "value": _rdata_summary(payload, rtype, offset, rdlength),
                }
            )
            offset += rdlength
        if not questions and not port_match:
            context.reject("dns: no question could be parsed outside a DNS port")
            return None
        first_question = questions[0]["name"] if questions else "<none>"
        direction = "response" if is_response else "query"
        summary = f"DNS {direction} {first_question}"
        if answers:
            summary += f" ({len(answers)} answer(s))"
        details: dict[str, object] = {
            "id": identifier,
            "response": is_response,
            "opcode": opcode,
            "rcode": rcode,
            "questions": questions,
            "answers": answers,
            "truncated": truncated,
        }
        confidence = Confidence.HIGH if questions and not truncated else Confidence.MEDIUM
        return make_observation(
            context,
            parser_id=self.id,
            parser_version=self.versions[-1],
            protocol="dns",
            confidence=confidence,
            summary=summary,
            details=details,
        )
