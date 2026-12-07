"""Vendor protocol parser registry hook.

Vendor-specific parsers are evidence-backed extensions: each declares its
vendor and implements the same :class:`~.registry.ProtocolParser` contract as
the built-in parsers.  The registry itself is empty - a vendor parser is only
added when there is real protocol evidence for it.
"""

from __future__ import annotations

from .registry import ParserRegistry, ProtocolParser

__all__ = ["VendorParserRegistry"]


class VendorParserRegistry:
    """Collect vendor parsers without changing built-in parser behaviour."""

    def __init__(self) -> None:
        self._parsers: dict[str, dict[str, ProtocolParser]] = {}

    def register(self, vendor: str, parser: ProtocolParser, *, replace: bool = False) -> None:
        vendor_id = str(vendor).strip()
        if not vendor_id:
            raise ValueError("vendor id must not be empty")
        bucket = self._parsers.setdefault(vendor_id, {})
        if parser.id in bucket and not replace:
            raise ValueError(f"vendor parser already registered: {vendor_id}/{parser.id}")
        bucket[parser.id] = parser

    def get(self, vendor: str, parser_id: str) -> ProtocolParser | None:
        return self._parsers.get(vendor, {}).get(parser_id)

    def vendors(self) -> tuple[str, ...]:
        return tuple(sorted(self._parsers))

    def parsers(self) -> tuple[ProtocolParser, ...]:
        return tuple(
            self._parsers[vendor][parser_id]
            for vendor in sorted(self._parsers)
            for parser_id in sorted(self._parsers[vendor])
        )

    def register_with(self, registry: ParserRegistry, *, replace: bool = False) -> None:
        """Register every vendor parser in a shared parser registry."""
        for parser in self.parsers():
            registry.register(parser, replace=replace)
