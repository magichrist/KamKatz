"""HTTP request/response metadata parser.

Only metadata is extracted: method, redacted target, status, selected headers
and body length.  Authorization, cookie and challenge values are redacted with
the evidence redactor; paths keep their structure but secrets inside them are
masked.  Nothing is executed or fetched.
"""

from __future__ import annotations

from kamkatz.evidence.redaction import Redactor

from ..analysis.models import Confidence
from ._common import decode_text, make_observation, split_head_body
from .registry import ParseContext

__all__ = ["HttpParser"]

_REDACTOR = Redactor()

_METHODS = frozenset(
    {
        b"GET",
        b"HEAD",
        b"POST",
        b"PUT",
        b"DELETE",
        b"OPTIONS",
        b"TRACE",
        b"CONNECT",
        b"PATCH",
    }
)

_KEEP_HEADERS = frozenset(
    {
        "host",
        "user-agent",
        "server",
        "content-type",
        "content-length",
        "location",
        "www-authenticate",
        "authorization",
        "set-cookie",
        "cookie",
        "x-powered-by",
        "public",
        "allow",
    }
)
_MAX_HEADERS = 64
_MAX_HEADER_CHARS = 512


class HttpParser:
    """Parse HTTP/1.x metadata from a TCP payload."""

    id = "http"
    versions = ("1.0", "1.1")
    safe_for_auto_parse = True

    def parse(self, context: ParseContext):
        if not context.is_tcp:
            context.reject("http: not a TCP payload")
            return None
        payload = context.payload
        if len(payload) < 8:
            context.reject("http: payload too short")
            return None
        lines, body = split_head_body(payload)
        if not lines or not lines[0]:
            context.reject("http: empty start line")
            return None
        details: dict[str, object] = {}
        first = lines[0]
        summary = ""
        if first.startswith(b"HTTP/"):
            parts = first.split(b" ", 2)
            if len(parts) < 2 or not parts[1].isdigit():
                context.reject("http: malformed status line")
                return None
            status = int(parts[1])
            version = decode_text(parts[0][5:])
            reason = decode_text(parts[2]) if len(parts) > 2 else ""
            details.update(
                {
                    "kind": "response",
                    "version": version,
                    "status": status,
                    "reason": reason[:_MAX_HEADER_CHARS],
                }
            )
            summary = f"HTTP response {status}"
        else:
            parts = first.split(b" ")
            if len(parts) != 3 or parts[0] not in _METHODS or not parts[2].startswith(b"HTTP/"):
                context.reject("http: not an HTTP start line")
                return None
            method = decode_text(parts[0])
            target = _REDACTOR.redact_url(decode_text(parts[1]))
            version = decode_text(parts[2][5:])
            details.update(
                {
                    "kind": "request",
                    "version": version,
                    "method": method,
                    "target": target,
                }
            )
            summary = f"HTTP {method} {target}"
        headers = self._headers(lines[1:])
        details["headers"] = headers
        details["body_bytes"] = len(body)
        confidence = Confidence.HIGH if headers or body else Confidence.MEDIUM
        return make_observation(
            context,
            parser_id=self.id,
            parser_version=self.versions[-1],
            protocol="http",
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
