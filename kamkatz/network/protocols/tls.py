"""TLS record and handshake metadata parser.

Only what is visible on the wire is reported: record types, handshake kinds,
SNI, offered/selected versions, cipher suites, ALPN and certificate
subject/issuer/validity parsed from DER.  Application data is explicitly
reported as encrypted - this parser never claims to decrypt anything and never
attempts key exchange.
"""

from __future__ import annotations

import hashlib

from ..analysis.models import Confidence
from ._common import decode_text, make_observation
from .registry import ParseContext

__all__ = ["TlsParser"]

_CONTENT_TYPES = {
    20: "change_cipher_spec",
    21: "alert",
    22: "handshake",
    23: "application_data",
    24: "heartbeat",
}
_HANDSHAKE_TYPES = {
    1: "client_hello",
    2: "server_hello",
    4: "new_session_ticket",
    8: "encrypted_extensions",
    11: "certificate",
    12: "server_key_exchange",
    13: "certificate_request",
    14: "server_hello_done",
    15: "certificate_verify",
    16: "client_key_exchange",
    20: "finished",
    24: "key_update",
}
_MAX_RECORDS = 16
_MAX_HANDSHAKES = 8
_MAX_EXTENSIONS = 32
_MAX_CIPHER_SUITES = 32
_MAX_CERT_BYTES = 65_536

_NAME_OIDS = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "1.2.840.113549.1.9.1": "emailAddress",
}


def _version_name(value: int) -> str:
    return {
        0x0300: "SSL 3.0",
        0x0301: "TLS 1.0",
        0x0302: "TLS 1.1",
        0x0303: "TLS 1.2",
        0x0304: "TLS 1.3",
    }.get(value, f"0x{value:04x}")


def _der(data: bytes, offset: int) -> tuple[int, bytes, int] | None:
    """Read one DER TLV; returns (tag, value, next offset) or None."""
    if offset + 2 > len(data):
        return None
    tag = data[offset]
    length = data[offset + 1]
    position = offset + 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or count > 3 or position + count > len(data):
            return None
        length = int.from_bytes(data[position : position + count], "big")
        position += count
    if length > len(data) - position:
        return None
    return tag, data[position : position + length], position + length


def _der_oid(raw: bytes) -> str:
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
            if len(arcs) >= 32:
                break
    return ".".join(str(arc) for arc in arcs)


def _der_text(tag: int, value: bytes) -> str:
    if tag in (0x0C, 0x13, 0x16, 0x14, 0x1A):
        return decode_text(value)[:128]
    if tag == 0x1E:  # BMPString
        try:
            return value.decode("utf-16-be", "replace")[:128]
        except (UnicodeError, ValueError):
            return ""
    return ""


def _parse_name(der: bytes) -> dict[str, list[str]]:
    """Parse an X.509 Name into {short attribute: [values]}."""
    result: dict[str, list[str]] = {}
    content = der
    offset = 0
    for _ in range(32):
        rdn = _der(content, offset)
        if rdn is None or rdn[0] != 0x31:
            break
        offset = rdn[2]
        inner = rdn[1]
        position = 0
        while position < len(inner):
            attribute = _der(inner, position)
            if attribute is None or attribute[0] != 0x30:
                break
            position = attribute[2]
            oid = _der(attribute[1], 0)
            if oid is None or oid[0] != 0x06:
                continue
            value = _der(attribute[1], oid[2])
            if value is None:
                continue
            label = _NAME_OIDS.get(_der_oid(oid[1]), _der_oid(oid[1]))
            text = _der_text(value[0], value[1])
            if text:
                result.setdefault(label, []).append(text)
    return result


def _parse_time(der: bytes, offset: int) -> tuple[str, int]:
    parsed = _der(der, offset)
    if parsed is None or parsed[0] not in (0x17, 0x18):
        return "", offset
    tag, raw, following = parsed
    text = decode_text(raw)
    if tag == 0x17 and len(text) >= 12 and text.endswith("Z"):
        year = int(text[0:2])
        year += 2000 if year < 50 else 1900
        return f"{year:04d}-{text[2:4]}-{text[4:6]}T{text[6:8]}:{text[8:10]}:{text[10:12]}Z", following
    if tag == 0x18 and len(text) >= 14 and text.endswith("Z"):
        return f"{text[0:4]}-{text[4:6]}-{text[6:8]}T{text[8:10]}:{text[10:12]}:{text[12:14]}Z", following
    return text[:32], following


def _parse_certificate(raw: bytes) -> dict[str, object]:
    """Extract subject, issuer and validity from one DER certificate."""
    result: dict[str, object] = {}
    outer = _der(raw, 0)
    if outer is None or outer[0] != 0x30:
        return result
    tbs = _der(outer[1], 0)
    if tbs is None or tbs[0] != 0x30:
        return result
    content = tbs[1]
    offset = 0
    first = _der(content, offset)
    if first is not None and first[0] == 0xA0:
        offset = first[2]
    for _ in range(2):  # serialNumber, signature
        skipped = _der(content, offset)
        if skipped is None:
            return result
        offset = skipped[2]
    issuer = _der(content, offset)
    if issuer is None or issuer[0] != 0x30:
        return result
    result["issuer"] = _parse_name(issuer[1])
    offset = issuer[2]
    validity = _der(content, offset)
    if validity is None or validity[0] != 0x30:
        return result
    not_before, after = _parse_time(validity[1], 0)
    not_after, _ = _parse_time(validity[1], after)
    result["not_before"] = not_before
    result["not_after"] = not_after
    offset = validity[2]
    subject = _der(content, offset)
    if subject is not None and subject[0] == 0x30:
        result["subject"] = _parse_name(subject[1])
    result["sha256"] = hashlib.sha256(raw).hexdigest()
    return result


def _parse_alpn(data: bytes) -> list[str]:
    protocols: list[str] = []
    if len(data) < 2:
        return protocols
    total = int.from_bytes(data[0:2], "big")
    position = 2
    end = min(len(data), 2 + total)
    while position < end and len(protocols) < 16:
        length = data[position]
        position += 1
        if position + length > end:
            break
        protocols.append(decode_text(data[position : position + length])[:64])
        position += length
    return protocols


def _parse_sni(data: bytes) -> str:
    if len(data) < 2:
        return ""
    total = int.from_bytes(data[0:2], "big")
    position = 2
    end = min(len(data), 2 + total)
    while position + 3 <= end:
        name_type = data[position]
        length = int.from_bytes(data[position + 1 : position + 3], "big")
        position += 3
        if position + length > end:
            break
        if name_type == 0:
            return decode_text(data[position : position + length])[:255]
        position += length
    return ""


def _parse_extensions(data: bytes, details: dict[str, object], *, client: bool) -> None:
    position = 0
    count = 0
    while position + 4 <= len(data) and count < _MAX_EXTENSIONS:
        etype = int.from_bytes(data[position : position + 2], "big")
        length = int.from_bytes(data[position + 2 : position + 4], "big")
        position += 4
        if position + length > len(data):
            break
        extension = data[position : position + length]
        position += length
        count += 1
        if etype == 0:
            sni = _parse_sni(extension)
            if sni:
                details["sni"] = sni
        elif etype == 16:
            protocols = _parse_alpn(extension)
            if protocols:
                details.setdefault("alpn", []).extend(protocols)
        elif etype == 43:
            if client and extension:
                length_byte = extension[0]
                values = [
                    _version_name(int.from_bytes(extension[i : i + 2], "big"))
                    for i in range(1, min(len(extension), 1 + length_byte), 2)
                ]
                if values:
                    details["offered_versions"] = values
            elif not client and len(extension) >= 2:
                details["selected_version"] = _version_name(int.from_bytes(extension[:2], "big"))


def _parse_client_hello(body: bytes, details: dict[str, object]) -> None:
    if len(body) < 34:
        return
    details["legacy_version"] = _version_name(int.from_bytes(body[0:2], "big"))
    position = 34
    if position >= len(body):
        return
    session_length = body[position]
    position += 1 + session_length
    if position + 2 > len(body):
        return
    suites_length = int.from_bytes(body[position : position + 2], "big")
    position += 2
    if position + suites_length > len(body):
        return
    suites = [
        f"0x{int.from_bytes(body[i : i + 2], 'big'):04x}"
        for i in range(position, min(position + suites_length, position + 2 * _MAX_CIPHER_SUITES), 2)
    ]
    details["cipher_suites"] = suites
    position += suites_length
    if position >= len(body):
        return
    compression_length = body[position]
    position += 1 + compression_length
    if position + 2 > len(body):
        return
    extensions_length = int.from_bytes(body[position : position + 2], "big")
    position += 2
    _parse_extensions(body[position : position + extensions_length], details, client=True)


def _parse_server_hello(body: bytes, details: dict[str, object]) -> None:
    if len(body) < 38:
        return
    details["legacy_version"] = _version_name(int.from_bytes(body[0:2], "big"))
    position = 34
    session_length = body[position]
    position += 1 + session_length
    if position + 3 > len(body):
        return
    details["selected_cipher_suite"] = f"0x{int.from_bytes(body[position : position + 2], 'big'):04x}"
    position += 3
    if position + 2 > len(body):
        return
    extensions_length = int.from_bytes(body[position : position + 2], "big")
    position += 2
    _parse_extensions(body[position : position + extensions_length], details, client=False)


def _parse_certificates(body: bytes) -> list[dict[str, object]]:
    """Parse the first certificate of a TLS 1.2 or TLS 1.3 certificate message."""
    der: bytes | None = None
    if len(body) >= 3:
        declared = int.from_bytes(body[0:3], "big")
        if 0 < declared <= len(body) - 3:
            entry = _der_entry(body, 3, declared)
            der = entry
    if der is None and len(body) >= 4:
        context_length = body[0]
        start = 1 + context_length
        if start + 3 <= len(body):
            declared = int.from_bytes(body[start : start + 3], "big")
            if 0 < declared <= len(body) - start - 3:
                der = _der_entry(body, start + 3, declared)
    if der is None or len(der) > _MAX_CERT_BYTES:
        return []
    parsed = _parse_certificate(der)
    return [parsed] if parsed else []


def _der_entry(body: bytes, offset: int, limit: int) -> bytes | None:
    if offset + 3 > len(body):
        return None
    length = int.from_bytes(body[offset : offset + 3], "big")
    start = offset + 3
    if length < 1 or length > limit or start + length > len(body):
        return None
    return body[start : start + length]


class TlsParser:
    """Report TLS record/handshake metadata without any decryption claim."""

    id = "tls"
    versions = ("TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3")
    safe_for_auto_parse = True

    def parse(self, context: ParseContext):
        if not context.is_tcp:
            context.reject("tls: not a TCP payload")
            return None
        payload = context.payload
        if len(payload) < 5:
            context.reject("tls: shorter than a record header")
            return None
        records: list[dict[str, object]] = []
        handshake = bytearray()
        application_records = 0
        truncated = False
        offset = 0
        while offset + 5 <= len(payload) and len(records) < _MAX_RECORDS:
            content_type = payload[offset]
            version = int.from_bytes(payload[offset + 1 : offset + 3], "big")
            length = int.from_bytes(payload[offset + 3 : offset + 5], "big")
            if content_type not in _CONTENT_TYPES or not 0x0300 <= version <= 0x0304 or length > 18_432:
                break
            available = len(payload) - offset - 5
            if length > available:
                length = available
                truncated = True
            body = payload[offset + 5 : offset + 5 + length]
            records.append(
                {
                    "content_type": _CONTENT_TYPES[content_type],
                    "version": _version_name(version),
                    "length": length,
                }
            )
            if content_type == 22:
                handshake.extend(body)
            elif content_type == 23:
                application_records += 1
            offset += 5 + length
        if not records:
            context.reject("tls: no valid TLS record")
            return None

        details: dict[str, object] = {"records": records}
        handshake_types: list[str] = []
        position = 0
        message_index = 0
        while position + 4 <= len(handshake) and message_index < _MAX_HANDSHAKES:
            htype = handshake[position]
            hlength = int.from_bytes(handshake[position + 1 : position + 4], "big")
            position += 4
            body = bytes(handshake[position : position + hlength])
            if len(body) < hlength:
                truncated = True
            position += hlength
            message_index += 1
            name = _HANDSHAKE_TYPES.get(htype, f"type-{htype}")
            handshake_types.append(name)
            if htype == 1:
                _parse_client_hello(body, details)
            elif htype == 2:
                _parse_server_hello(body, details)
            elif htype == 11:
                certificates = _parse_certificates(body)
                if certificates:
                    details["certificates"] = certificates
        details["handshake"] = handshake_types
        details["application_data_records"] = application_records
        details["decrypted"] = False
        details["truncated"] = truncated
        if application_records:
            details["note"] = "TLS application data is encrypted and is not decrypted"
        sni = str(details.get("sni", ""))
        summary = "TLS " + (", ".join(handshake_types) or records[0]["content_type"])
        if sni:
            summary += f" SNI={sni}"
        confidence = Confidence.HIGH if handshake_types else Confidence.MEDIUM
        return make_observation(
            context,
            parser_id=self.id,
            parser_version=self.versions[-1],
            protocol="tls",
            confidence=confidence,
            summary=summary,
            details=details,
        )
