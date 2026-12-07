"""Protocol parser registry and the shared parse context.

A parser declares what it understands (``id``, ``versions``), whether it is
safe to run automatically over untrusted traffic and how to parse one payload.
Parsers never raise for hostile input: they return ``None`` and may record a
reason on the context so the analyzer can report why evidence was rejected.
Registration order never matters: iteration is sorted by parser id.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from ..analysis.models import ProtocolObservation
from ..flows.models import FlowDirection, FlowKey, PacketRef

__all__ = [
    "ParseContext",
    "ParserRegistry",
    "ProtocolParser",
]


@dataclass(slots=True)
class ParseContext:
    """One payload offered to the parsers, with its flow and packet evidence."""

    flow: FlowKey
    direction: FlowDirection
    payload: bytes
    packet_refs: tuple[PacketRef, ...] = ()
    source_port: int = 0
    destination_port: int = 0
    transport: int = 0
    stream_offset: int = 0
    reasons: list[str] = field(default_factory=list)

    @property
    def is_tcp(self) -> bool:
        return self.transport == 6

    @property
    def is_udp(self) -> bool:
        return self.transport == 17

    @property
    def timestamp(self) -> float | None:
        return self.packet_refs[0].timestamp if self.packet_refs else None

    def reject(self, reason: str) -> None:
        """Record why a parser declined this payload (bounded)."""
        if len(self.reasons) < 32:
            self.reasons.append(reason)


@runtime_checkable
class ProtocolParser(Protocol):
    """Contract every protocol parser implements."""

    id: str
    versions: tuple[str, ...]
    safe_for_auto_parse: bool

    def parse(self, context: ParseContext) -> ProtocolObservation | None:
        """Return an observation, or ``None`` when not applicable/malformed."""
        ...


class ParserRegistry:
    """Deterministic registry of protocol parsers keyed by parser id."""

    def __init__(self) -> None:
        self._parsers: dict[str, ProtocolParser] = {}

    def register(self, parser: ProtocolParser, *, replace: bool = False) -> None:
        parser_id = str(parser.id)
        if not parser_id:
            raise ValueError("parser id must not be empty")
        if parser_id in self._parsers and not replace:
            raise ValueError(f"parser already registered: {parser_id}")
        self._parsers[parser_id] = parser

    def get(self, parser_id: str) -> ProtocolParser | None:
        return self._parsers.get(parser_id)

    def parsers(self) -> tuple[ProtocolParser, ...]:
        return tuple(self._parsers[key] for key in sorted(self._parsers))

    def auto_parsers(self) -> tuple[ProtocolParser, ...]:
        return tuple(parser for parser in self.parsers() if parser.safe_for_auto_parse)

    def parse(
        self,
        context: ParseContext,
        *,
        include_unsafe: bool = False,
        parser_ids: frozenset[str] = frozenset(),
    ) -> list[ProtocolObservation]:
        """Run parsers over one payload in deterministic id order.

        ``parser_ids`` restricts the run to selected parser ids (empty means
        every parser); ``include_unsafe`` enables parsers that are not safe for
        automatic parsing of untrusted traffic.
        """
        observations: list[ProtocolObservation] = []
        for parser in self.parsers():
            if parser_ids and parser.id not in parser_ids:
                continue
            if not include_unsafe and not parser.safe_for_auto_parse:
                continue
            try:
                observation = parser.parse(context)
            except (ValueError, IndexError, KeyError, UnicodeError, OverflowError) as exc:
                # Parsers must not raise; a bug or hostile edge becomes a reason,
                # never an aborted analysis.
                context.reject(f"{parser.id}: {type(exc).__name__}: {exc}")
                continue
            if observation is not None:
                observations.append(observation)
        return observations
