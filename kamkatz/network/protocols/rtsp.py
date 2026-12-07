"""RTSP request/response metadata parser.

Methods, status codes, selected headers and transport negotiation parameters
are reported.  URIs and credentials are redacted, and the RTSP session token is
replaced by a short digest reference so streams can still be correlated without
leaking the token.
"""

from __future__ import annotations

import hashlib

from kamkatz.evidence.redaction import Redactor

from ..analysis.models import Confidence
from ._common import decode_text, make_observation, split_head_body
from .registry import ParseContext

__all__ = ["RtspParser"]

_REDACTOR = Redactor()

_METHODS = frozenset(
    {
        "OPTIONS",
        "DESCRIBE",
        "ANNOUNCE",
        "SETUP",
        "PLAY",
        "PAUSE",
        "TEARDOWN",
        "GET_PARAMETER",
        "SET_PARAMETER",
        "REDIRECT",
        "RECORD",
    }
)
_KEEP_HEADERS = frozenset(
    {
        "cseq",
        "session",
        "transport",
        "content-type",
        "content-length",
        "user-agent",
        "server",
        "public",
        "www-authenticate",
        "authorization",
        "content-base",
        "range",
    }
)
_MAX_HEADERS = 48
_MAX_HEADER_CHARS = 512


def _session_ref(token: str) -> str:
    digest = hashlib.sha256(token.encode("utf-8", "replace")).hexdigest()[:8]
    return f"session-{digest}"


def _parse_transport(value: str) -> dict[str, object]:
    """Parse an RTSP Transport header into correlation-friendly fields."""
    result: dict[str, object] = {}
    parts = [part.strip() for part in value.split(";")]
    if not parts:
        return result
    first = parts[0].split()
    if first:
        result["protocol"] = first[0]
    for part in parts[1:]:
        name, separator, raw = part.partition("=")
        if not separator:
            if part in ("unicast", "multicast"):
                result["cast"] = part
            continue
        key = name.strip().lower()
        if key in ("client_port", "server_port", "interleaved"):
            numbers = []
            for token in raw.split("-")[:2]:
                if token.isdigit():
                    numbers.append(int(token))
            if numbers:
                result[key] = numbers
        elif key in ("mode", "ttl"):
            result[key] = raw[:64]
    return result


class RtspParser:
    """Parse RTSP metadata from a TCP payload."""

    id = "rtsp"
    versions = ("RTSP/1.0",)
    safe_for_auto_parse = True

    def parse(self, context: ParseContext):
        if not context.is_tcp:
            context.reject("rtsp: not a TCP payload")
            return None
        payload = context.payload
        if len(payload) < 10:
            context.reject("rtsp: payload too short")
            return None
        lines, body = split_head_body(payload)
        if not lines or not lines[0]:
            context.reject("rtsp: empty start line")
            return None
        first = decode_text(lines[0])
        details: dict[str, object] = {}
        if first.startswith("RTSP/"):
            parts = first.split(" ", 2)
            if len(parts) < 2 or not parts[1].isdigit():
                context.reject("rtsp: malformed status line")
                return None
            details.update(
                {
                    "kind": "response",
                    "version": parts[0],
                    "status": int(parts[1]),
                    "reason": (parts[2] if len(parts) > 2 else "")[:128],
                }
            )
            summary = f"RTSP response {details['status']}"
        else:
            parts = first.split(" ")
            if len(parts) != 3 or parts[0] not in _METHODS or not parts[2].startswith("RTSP/"):
                context.reject("rtsp: not an RTSP start line")
                return None
            uri = _REDACTOR.redact_url(parts[1])
            details.update({"kind": "request", "method": parts[0], "uri": uri, "version": parts[2]})
            summary = f"RTSP {parts[0]} {uri}"
        headers = self._headers(lines[1:])
        if "session" in headers:
            headers["session"] = _session_ref(headers["session"])
        if "transport" in headers:
            details["transport"] = _parse_transport(headers["transport"])
        details["headers"] = headers
        details["body_bytes"] = len(body)
        confidence = Confidence.HIGH if headers else Confidence.MEDIUM
        return make_observation(
            context,
            parser_id=self.id,
            parser_version=self.versions[-1],
            protocol="rtsp",
            confidence=confidence,
            summary=summary,
            details=details,
        )

    @staticmethod
    def _headers(lines: list[bytes]) -> dict[str, str]:
        headers: dict[str, str] = {}
        for line in lines:
            if len(headers) >= _MAX_HEADERS:
                break
            name, separator, value = line.partition(b":")
            if not separator:
                continue
            key = decode_text(name).strip().lower()
            if key not in _KEEP_HEADERS:
                continue
            raw = f"{key}: {decode_text(value).strip()}"
            redacted = _REDACTOR.redact_text(raw)
            headers[key] = redacted.partition(": ")[2][:_MAX_HEADER_CHARS]
        return headers
