"""Deterministic semantic diff between two traffic records of one asset.

Only meaning is compared: protocol sets, external destinations, media stream
attributes, finding counts, DNS/NTP behaviour and hardware snapshot references.
Capture timestamps, endpoint listings and media volume counters are excluded on
purpose - they change with capture length and retiming, not with device
behaviour, and would drown the signal in noise.

The output is fully ordered so identical inputs produce identical diffs,
independent of the order in which the records' collections were built.
"""

from __future__ import annotations

from collections.abc import Mapping

from .models import (
    ChangeKind,
    CorrelationDiffError,
    MediaStreamSummary,
    TrafficChange,
    TrafficDiff,
    TrafficRecord,
)

__all__ = ["diff_records"]

#: Media stream attributes compared between captures.  Volume counters
#: (packets, sequence gaps) are deliberately absent: they scale with capture
#: length rather than with stream behaviour.
_STREAM_FIELDS: tuple[str, ...] = (
    "source",
    "destination",
    "transport",
    "codec",
    "payload_type",
    "ssrc",
    "reconstruction",
)


def _set_changes(field: str, before: tuple[str, ...], after: tuple[str, ...]) -> list[TrafficChange]:
    old, new = set(before), set(after)
    changes = [TrafficChange(ChangeKind.ADDED, field, None, item) for item in sorted(new - old)]
    changes.extend(
        TrafficChange(ChangeKind.REMOVED, field, item, None) for item in sorted(old - new)
    )
    return changes


def _finding_changes(before: Mapping[str, int], after: Mapping[str, int]) -> list[TrafficChange]:
    changes: list[TrafficChange] = []
    for bucket in sorted(set(before) | set(after)):
        old = int(before.get(bucket, 0))
        new = int(after.get(bucket, 0))
        if old == new:
            continue
        if old == 0:
            kind = ChangeKind.ADDED
        elif new == 0:
            kind = ChangeKind.REMOVED
        else:
            kind = ChangeKind.CHANGED
        changes.append(TrafficChange(kind, f"finding.{bucket}", old, new))
    return changes


def _stream_changes(
    before: tuple[MediaStreamSummary, ...], after: tuple[MediaStreamSummary, ...]
) -> list[TrafficChange]:
    old = {stream.stream_id: stream for stream in before}
    new = {stream.stream_id: stream for stream in after}
    changes: list[TrafficChange] = []
    for stream_id in sorted(set(old) | set(new)):
        field = f"media_stream[{stream_id}]"
        if stream_id not in old:
            changes.append(TrafficChange(ChangeKind.ADDED, field, None, new[stream_id].to_dict()))
            continue
        if stream_id not in new:
            changes.append(TrafficChange(ChangeKind.REMOVED, field, old[stream_id].to_dict(), None))
            continue
        for name in _STREAM_FIELDS:
            old_value = getattr(old[stream_id], name)
            new_value = getattr(new[stream_id], name)
            if old_value != new_value:
                changes.append(
                    TrafficChange(ChangeKind.CHANGED, f"{field}.{name}", old_value, new_value)
                )
    return changes


def diff_records(
    before: TrafficRecord,
    after: TrafficRecord,
    *,
    asset_id: str | None = None,
) -> TrafficDiff:
    """Compare two records that describe the same asset.

    ``asset_id`` disambiguates when the records carry several identities;
    without it they must share exactly one.
    """
    if not isinstance(before, TrafficRecord) or not isinstance(after, TrafficRecord):
        raise TypeError("before and after must be TrafficRecord values")
    shared = tuple(sorted(set(before.asset_ids) & set(after.asset_ids)))
    if asset_id is None:
        if len(shared) != 1:
            raise CorrelationDiffError(
                "records must share exactly one asset id to be compared; pass asset_id explicitly"
            )
        asset = shared[0]
    else:
        asset = str(asset_id).strip()
        if asset not in shared:
            raise CorrelationDiffError(f"asset {asset!r} is not present in both records")

    changes: list[TrafficChange] = []
    changes.extend(_set_changes("protocol", before.protocols, after.protocols))
    changes.extend(
        _set_changes(
            "external_destination", before.external_destinations, after.external_destinations
        )
    )
    changes.extend(_set_changes("dns", before.dns_observations, after.dns_observations))
    changes.extend(_set_changes("ntp", before.ntp_observations, after.ntp_observations))
    changes.extend(
        _set_changes("hardware_snapshot", before.hardware_snapshots, after.hardware_snapshots)
    )
    changes.extend(_finding_changes(before.finding_counts, after.finding_counts))
    changes.extend(_stream_changes(before.media_streams, after.media_streams))
    return TrafficDiff(
        asset_id=asset,
        from_capture=before.capture_id,
        to_capture=after.capture_id,
        changes=tuple(changes),
    )
