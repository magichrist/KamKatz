"""Annex B serialization of reconstructed access units.

Annex B is the elementary-stream format every H.264/H.265 decoder and player
accepts: each NAL unit is prefixed with a start code.  Parameter sets (SPS/PPS
for H.264; VPS/SPS/PPS for H.265) are *retained* where the capture carried them
and also collected for container codec configuration.

Incomplete NAL units are skipped by default - writing a truncated slice would
produce a stream that looks valid but decodes to garbage.  Callers that
explicitly want them can opt in and get the same result marked accordingly.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from .models import AccessUnit, Codec, NalUnit

__all__ = [
    "ANNEX_B_START_CODE",
    "AnnexBResult",
    "collect_parameter_sets",
    "required_parameter_set_types",
    "to_annex_b",
]

#: Four-byte Annex B start code (unambiguous even after zero-valued payload bytes).
ANNEX_B_START_CODE = b"\x00\x00\x00\x01"

#: NAL types that carry codec configuration per codec.
_PARAMETER_SET_TYPES: dict[Codec, frozenset[int]] = {
    Codec.H264: frozenset({7, 8}),
    Codec.H265: frozenset({32, 33, 34}),
}

#: The minimum parameter sets needed before a stream is decodable.
_REQUIRED_PARAMETER_SETS: dict[Codec, frozenset[int]] = {
    Codec.H264: frozenset({7, 8}),
    Codec.H265: frozenset({33, 34}),
}


@dataclass(slots=True)
class AnnexBResult:
    """Serialized Annex B bytes plus what was kept, skipped and recognized."""

    data: bytes = b""
    nal_units: int = 0
    skipped_incomplete: int = 0
    parameter_sets: dict[int, tuple[bytes, ...]] = field(default_factory=dict)

    def has_required_parameter_sets(self, codec: Codec) -> bool:
        """True when the configuration needed for playback was observed."""
        required = required_parameter_set_types(codec)
        return all(self.parameter_sets.get(nal_type) for nal_type in required)


def required_parameter_set_types(codec: Codec) -> frozenset[int]:
    """NAL types that must be present before a stream is decodable."""
    return _REQUIRED_PARAMETER_SETS.get(codec, frozenset())


def collect_parameter_sets(
    nal_units: Iterable[NalUnit], codec: Codec
) -> dict[int, tuple[bytes, ...]]:
    """Unique, first-seen parameter-set payloads keyed by NAL type."""
    known = _PARAMETER_SET_TYPES.get(codec, frozenset())
    buckets: dict[int, list[bytes]] = {}
    for nal in nal_units:
        if not nal.complete or nal.nal_type not in known:
            continue
        bucket = buckets.setdefault(nal.nal_type, [])
        if nal.data not in bucket:
            bucket.append(nal.data)
    return {nal_type: tuple(buckets[nal_type]) for nal_type in sorted(buckets)}


def to_annex_b(
    access_units: Iterable[AccessUnit],
    *,
    codec: Codec,
    include_incomplete: bool = False,
) -> AnnexBResult:
    """Serialize access units into one Annex B byte stream.

    Start codes are emitted before every accepted NAL unit in access-unit
    order, so SPS/PPS/VPS that the capture contained stay in their original
    position relative to the slices they configure.
    """
    chunks: list[bytes] = []
    written = 0
    skipped = 0
    accepted: list[NalUnit] = []
    for unit in access_units:
        for nal in unit.nal_units:
            if not nal.complete and not include_incomplete:
                skipped += 1
                continue
            chunks.append(ANNEX_B_START_CODE)
            chunks.append(nal.data)
            written += 1
            accepted.append(nal)
    return AnnexBResult(
        data=b"".join(chunks),
        nal_units=written,
        skipped_incomplete=skipped,
        parameter_sets=collect_parameter_sets(accepted, codec),
    )
