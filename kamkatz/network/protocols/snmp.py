"""Read-only SNMP BER-lite parser.

Only the structure needed to describe a message is decoded: version, PDU type,
request id, error status and varbind OIDs with bounded value summaries.  The
community string is never echoed - it is a credential - and SNMPv3 security
parameters are reported as present without being interpreted.  No request is
sent; this parser only looks at captured bytes.
"""

from __future__ import annotations

from ..analysis.models import Confidence
from ._common import decode_text, make_observation
from .registry import ParseContext

__all__ = ["SnmpParser"]

_PDU_NAMES = {
    0xA0: "get-request",
    0xA1: "get-next-request",
    0xA2: "response",
    0xA3: "set-request",
    0xA4: "trap-v1",
    0xA5: "get-bulk-request",
    0xA6: "inform-request",
    0xA7: "trap-v2",
    0xA8: "report",
}
_VALUE_NAMES = {
    0x02: "integer",
    0x03: "bit-string",
    0x04: "octet-string",
    0x05: "null",
    0x06: "oid",
    0x40: "ip-address",
    0x41: "counter32",
    0x42: "gauge32",
    0x43: "timeticks",
    0x44: "opaque",
    0x45: "counter64",
    0x46: "gauge64",
}
_MAX_VARBINDS = 32
_MAX_OID_ARCS = 32
_MAX_VALUE_CHARS = 64


def _tlv(data: bytes, offset: int) -> tuple[int, bytes, int] | None:
    if offset + 2 > len(data):
        return None
    tag = data[offset]
    length = data[offset + 1]
    position = offset + 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 4 or position + count > len(data):
            return None
        length = int.from_bytes(data[position : position + count], "big")
        position += count
    if length > len(data) - position:
        return None
    return tag, data[position : position + length], position + length


def _decode_oid(raw: bytes) -> str:
    if not raw:
        return ""
    first = raw[0]
    arcs = [2, first - 80] if first >= 80 else [first // 40, first % 40]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
            if len(arcs) >= _MAX_OID_ARCS:
                break
    return ".".join(str(arc) for arc in arcs)


def _value_summary(tag: int, value: bytes) -> str:
    name = _VALUE_NAMES.get(tag, f"tag-0x{tag:02x}")
    if tag == 0x02 and value:
        return f"{name} {int.from_bytes(value, 'big', signed=True)}"
    if tag in (0x41, 0x42, 0x43, 0x45, 0x46) and value:
        return f"{name} {int.from_bytes(value, 'big')}"
    if tag == 0x40 and len(value) == 4:
        return f"{name} {value[0]}.{value[1]}.{value[2]}.{value[3]}"
    if tag == 0x06:
        return f"{name} {_decode_oid(value)}"
    if tag == 0x04:
        text = decode_text(value[:_MAX_VALUE_CHARS])
        return f"{name} {text!r}"
    if tag == 0x05:
        return name
    return f"{name} ({len(value)} bytes)"


class SnmpParser:
    """Parse SNMP v1/v2c messages and v3 envelopes read-only."""

    id = "snmp"
    versions = ("1", "2c", "3")
    safe_for_auto_parse = True

    def parse(self, context: ParseContext):
        payload = context.payload
        outer = _tlv(payload, 0)
        if outer is None or outer[0] != 0x30:
            context.reject("snmp: not a BER sequence")
            return None
        message = outer[1]
        offset = 0
        version_tlv = _tlv(message, offset)
        if version_tlv is None or version_tlv[0] != 0x02 or not version_tlv[1]:
            context.reject("snmp: missing version")
            return None
        version = int.from_bytes(version_tlv[1], "big", signed=True)
        offset = version_tlv[2]
        if version == 3:
            return self._parse_v3(context, message, offset)
        community_tlv = _tlv(message, offset)
        if community_tlv is None or community_tlv[0] != 0x04:
            context.reject("snmp: missing community")
            return None
        offset = community_tlv[2]
        pdu_tlv = _tlv(message, offset)
        if pdu_tlv is None or pdu_tlv[0] not in _PDU_NAMES:
            context.reject("snmp: unknown PDU")
            return None
        pdu_tag, pdu_body, _ = pdu_tlv
        details = self._parse_pdu(pdu_body)
        details["version"] = {0: "1", 1: "2c"}.get(version, str(version))
        details["community"] = "[REDACTED]"
        details["pdu"] = _PDU_NAMES[pdu_tag]
        summary = f"SNMP {details['version']} {_PDU_NAMES[pdu_tag]}"
        return make_observation(
            context,
            parser_id=self.id,
            parser_version=self.versions[1] if version == 1 else self.versions[0],
            protocol="snmp",
            confidence=Confidence.HIGH,
            summary=summary,
            details=details,
        )

    @staticmethod
    def _parse_pdu(body: bytes) -> dict[str, object]:
        details: dict[str, object] = {}
        offset = 0
        for name in ("request_id", "error_status", "error_index"):
            tlv = _tlv(body, offset)
            if tlv is None or tlv[0] != 0x02:
                return details
            details[name] = int.from_bytes(tlv[1], "big", signed=True)
            offset = tlv[2]
        varbinds_tlv = _tlv(body, offset)
        varbinds: list[dict[str, object]] = []
        if varbinds_tlv is not None and varbinds_tlv[0] == 0x30:
            content = varbinds_tlv[1]
            position = 0
            while len(varbinds) < _MAX_VARBINDS:
                entry = _tlv(content, position)
                if entry is None or entry[0] != 0x30:
                    break
                position = entry[2]
                inner = entry[1]
                oid_tlv = _tlv(inner, 0)
                if oid_tlv is None or oid_tlv[0] != 0x06:
                    continue
                value_tlv = _tlv(inner, oid_tlv[2])
                if value_tlv is None:
                    varbinds.append({"oid": _decode_oid(oid_tlv[1]), "value": "<missing>"})
                    continue
                varbinds.append(
                    {
                        "oid": _decode_oid(oid_tlv[1]),
                        "value": _value_summary(value_tlv[0], value_tlv[1]),
                    }
                )
        details["varbinds"] = varbinds
        return details

    def _parse_v3(self, context: ParseContext, message: bytes, offset: int):
        header = _tlv(message, offset)
        if header is None or header[0] != 0x30:
            context.reject("snmp: v3 global data missing")
            return None
        security = _tlv(message, header[2])
        details: dict[str, object] = {
            "version": "3",
            "security_parameters_present": bool(security and security[0] == 0x04),
            "security_parameters": "[REDACTED]",
            "pdu": "opaque",
        }
        return make_observation(
            context,
            parser_id=self.id,
            parser_version=self.versions[2],
            protocol="snmp",
            confidence=Confidence.MEDIUM,
            summary="SNMP 3 message",
            details=details,
        )
