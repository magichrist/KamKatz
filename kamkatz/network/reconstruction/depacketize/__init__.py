"""Shared machinery for RTP payload depacketizers.

Each codec module (``h264``/``h265``) parses its own RFC payload formats and
emits :class:`NalEvent` records; :class:`AccessUnitAssembler` groups them into
access units using the RTP marker bit and RTP timestamp changes, and marks a
unit incomplete whenever a NAL unit or an intervening packet was lost.
"""

from __future__ import annotations

from dataclasses import dataclass

from ..models import AccessUnit, Codec, NalUnit

__all__ = ["SUPPORTED_CODECS", "AccessUnitAssembler", "NalEvent"]

#: Codecs with a depacketizer whose fixture suite passes.  H.265 is enabled
#: only because single NAL/AP/FU, missing-fragment, out-of-order and truncation
#: fixtures pass in tests/unit/test_reconstruction_h265.py; if one regresses,
#: remove it here and the pipeline reports UNSUPPORTED_CODEC instead of guessing.
SUPPORTED_CODECS: frozenset[Codec] = frozenset({Codec.H264, Codec.H265})


@dataclass(slots=True)
class NalEvent:
    """One assembled NAL unit with the RTP facts needed to group it."""

    nal: NalUnit
    timestamp: int
    marker: bool


class AccessUnitAssembler:
    """Group NAL events into access units.

    A unit closes on the marker bit or when the RTP timestamp changes.  A unit
    is complete only when every NAL inside it is complete, no sequence gap was
    reported inside it, and it was closed by a marker or by a following
    timestamp (the trailing unit needs the marker to be trusted).
    """

    def __init__(self) -> None:
        self._units: list[NalUnit] = []
        self._timestamp: int | None = None
        self._forced_incomplete = False
        self._saw_marker = False

    def add(self, event: NalEvent) -> list[AccessUnit]:
        closed: list[AccessUnit] = []
        if self._timestamp is not None and event.timestamp != self._timestamp:
            closed.append(self._close(require_marker=False))
        if self._timestamp is None:
            self._timestamp = event.timestamp
        self._units.append(event.nal)
        self._saw_marker = event.marker
        if event.marker:
            closed.append(self._close(require_marker=True))
        return closed

    def mark_incomplete(self) -> None:
        """Flag the currently open unit as damaged (a packet gap was observed)."""
        if self._units:
            self._forced_incomplete = True

    def flush(self) -> list[AccessUnit]:
        """Close the trailing unit; without a marker it is not trusted complete."""
        if not self._units:
            return []
        return [self._close(require_marker=True)]

    def _close(self, *, require_marker: bool) -> AccessUnit:
        complete = (
            not self._forced_incomplete
            and all(nal.complete for nal in self._units)
            and (self._saw_marker or not require_marker)
        )
        unit = AccessUnit(
            timestamp=self._timestamp if self._timestamp is not None else 0,
            nal_units=tuple(self._units),
            complete=complete,
        )
        self._units = []
        self._timestamp = None
        self._forced_incomplete = False
        self._saw_marker = False
        return unit
