"""DHCP/BOOTP lease metadata parser.

Only lease metadata is summarized: message type, client MAC, offered address,
server identifier, hostname and the common network options.  Client identifiers
are hashed rather than echoed, option parsing is bounded and a missing magic
cookie is rejected instead of guessed.
"""

from __future__ import annotations

import hashlib
import ipaddress

from ..analysis.models import Confidence
from ._common import decode_text, make_observation
from .registry import ParseContext

__all__ = ["DhcpParser"]

_MAGIC_COOKIE = b"\x63\x82\x53\x63"
_MESSAGE_TYPES = {
    1: "DISCOVER",
    2: "OFFER",
    3: "REQUEST",
    4: "DECLINE",
    5: "ACK",
    6: "NAK",
    7: "RELEASE",
    8: "INFORM",
}
_MAX_OPTIONS = 64


def _ipv4(raw: bytes) -> str:
    if len(raw) != 4:
        return ""
    return str(ipaddress.IPv4Address(raw))


def _mac(raw: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in raw)


class DhcpParser:
    """Parse DHCP/BOOTP messages carried over UDP."""

    id = "dhcp"
    versions = ("RFC2131", "RFC2132")
    safe_for_auto_parse = True

    def parse(self, context: ParseContext):
        payload = context.payload
        if len(payload) < 240:
            context.reject("dhcp: shorter than the BOOTP header")
            return None
        if payload[236:240] != _MAGIC_COOKIE:
            context.reject("dhcp: magic cookie missing")
            return None
        operation = payload[0]
        if operation not in (1, 2):
            context.reject("dhcp: unknown BOOTP operation")
            return None
        hardware_length = min(payload[2], 16)
        client_mac = _mac(payload[28 : 28 + hardware_length]) if hardware_length else ""
        assigned = _ipv4(payload[16:20])
        relay = _ipv4(payload[24:28])
        options: dict[str, object] = {}
        offset = 240
        while offset < len(payload) and len(options) < _MAX_OPTIONS:
            code = payload[offset]
            offset += 1
            if code == 0:
                continue
            if code == 255:
                break
            if offset >= len(payload):
                break
            length = payload[offset]
            offset += 1
            if offset + length > len(payload):
                break
            value = payload[offset : offset + length]
            offset += length
            if code == 53 and length >= 1:
                options["message_type"] = _MESSAGE_TYPES.get(value[0], str(value[0]))
            elif code == 50:
                options["requested_ip"] = _ipv4(value)
            elif code == 51 and length >= 4:
                options["lease_seconds"] = int.from_bytes(value[:4], "big")
            elif code == 54:
                options["server_id"] = _ipv4(value)
            elif code == 12:
                options["hostname"] = decode_text(value)[:128]
            elif code == 15:
                options["domain"] = decode_text(value)[:128]
            elif code == 61:
                options["client_id_sha256"] = hashlib.sha256(value).hexdigest()[:16]
            elif code == 55:
                options["parameter_request"] = list(value[:32])
            elif code == 1:
                options["subnet_mask"] = _ipv4(value)
            elif code == 3 and length >= 4:
                options["router"] = _ipv4(value[:4])
            elif code == 6 and length >= 4:
                options["dns"] = _ipv4(value[:4])
            elif code == 43:
                options["vendor_bytes"] = length
        message_type = str(options.get("message_type", "UNKNOWN"))
        summary = f"DHCP {message_type} {client_mac or '<no mac>'}"
        if assigned:
            summary += f" -> {assigned}"
        details: dict[str, object] = {
            "operation": "request" if operation == 1 else "reply",
            "message_type": message_type,
            "transaction_id": f"{int.from_bytes(payload[4:8], 'big'):08x}",
            "client_mac": client_mac,
            "assigned_ip": assigned,
            "relay_address": relay,
            "options": options,
        }
        confidence = Confidence.HIGH if options else Confidence.MEDIUM
        return make_observation(
            context,
            parser_id=self.id,
            parser_version=self.versions[-1],
            protocol="dhcp",
            confidence=confidence,
            summary=summary,
            details=details,
        )
