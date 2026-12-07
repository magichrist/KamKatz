"""Shared, bounds-checked helpers for protocol parsers.

Everything here treats its input as hostile: lengths are checked against the
bytes that exist, text decoding is lossy instead of raising and observation
identifiers are derived from bounded content so identical captures produce
identical ids.
"""

from __future__ import annotations

from typing import Any

from ..analysis.models import Confidence, ProtocolObservation, stable_id
from .registry import ParseContext

__all__ = [
    "MAX_HEADER_BYTES",
    "decode_text",
    "make_observation",
    "split_head_body",
]

#: Upper bound on header text one parser will decode from a single payload.
MAX_HEADER_BYTES = 65_536
#: Evidence references kept on one observation.
MAX_EVIDENCE_REFS = 16


def decode_text(raw: bytes) -> str:
    """Lossy UTF-8 decoding that never raises on hostile bytes."""
    return raw.decode("utf-8", "replace")


def split_head_body(payload: bytes, *, max_bytes: int = MAX_HEADER_BYTES) -> tuple[list[bytes], bytes]:
    """Split an HTTP-like message at the first blank line, bounded in size."""
    window = payload[:max_bytes]
    head, separator, body = window.partition(b"\r\n\r\n")
    if not separator:
        head, separator, body = window.partition(b"\n\n")
    lines = head.replace(b"\r\n", b"\n").split(b"\n")
    return lines, body


def make_observation(
    context: ParseContext,
    *,
    parser_id: str,
    parser_version: str,
    protocol: str,
    confidence: Confidence,
    summary: str,
    details: dict[str, Any] | None = None,
) -> ProtocolObservation:
    """Build a deterministic observation with bounded packet evidence."""
    refs = context.packet_refs[:MAX_EVIDENCE_REFS]
    safe_details = details or {}
    return ProtocolObservation(
        observation_id=stable_id(
            parser_id,
            context.flow.to_dict(),
            context.direction.value,
            context.stream_offset,
            [ref.index for ref in refs],
            summary,
        ),
        flow=context.flow,
        direction=context.direction,
        parser_id=parser_id,
        parser_version=parser_version,
        protocol=protocol,
        confidence=confidence,
        packet_refs=refs,
        summary=summary,
        stream_offset=context.stream_offset,
        details=safe_details,
    )
