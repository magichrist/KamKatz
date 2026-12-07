"""Code-only tests for deterministic semantic record diffs."""

from __future__ import annotations

import pytest

from kamkatz.network.correlation.diff import diff_records
from kamkatz.network.correlation.models import (
    ChangeKind,
    CorrelationDiffError,
    CorrelationValidationError,
    MediaStreamSummary,
    TrafficChange,
    TrafficDiff,
    TrafficRecord,
    traffic_record_id,
)

SHA_A = "a" * 64
SHA_B = "b" * 64


def _record(
    *,
    capture_id: str = "cap-1",
    sha256: str = SHA_A,
    assets: tuple[str, ...] = ("cam-1",),
    observed_at: str = "2026-01-01T00:00:00Z",
    **overrides,
) -> TrafficRecord:
    values = {
        "record_id": traffic_record_id(sha256, assets),
        "asset_ids": assets,
        "asset_confidence": {asset: "operator" for asset in assets},
        "capture_id": capture_id,
        "capture_sha256": sha256,
        "observed_at": observed_at,
        "observation_point": "interface:en0",
    }
    values.update(overrides)
    return TrafficRecord(**values)


def _fields(diff: TrafficDiff) -> list[tuple[str, str]]:
    return [(change.kind.value, change.field) for change in diff.changes]


def _stream(stream_id: str = "stream-1", **overrides) -> MediaStreamSummary:
    values = {
        "stream_id": stream_id,
        "source": "10.0.0.5:50000",
        "destination": "10.0.0.2:40000",
        "transport": "udp_rtp",
        "codec": "h264",
        "payload_type": 96,
        "ssrc": 1,
        "packets": 10,
        "sequence_gaps": 0,
        "reconstruction": "reconstructed_complete",
    }
    values.update(overrides)
    return MediaStreamSummary(**values)


def test_protocol_added_and_removed() -> None:
    before = _record(protocols=("dns", "rtsp"))
    after = _record(capture_id="cap-2", sha256=SHA_B, protocols=("rtp", "rtsp"))
    diff = diff_records(before, after)
    assert _fields(diff) == [("added", "protocol"), ("removed", "protocol")]
    added = diff.changes[0]
    assert (added.before, added.after) == (None, "rtp")
    assert diff.changes[1].before == "dns"


def test_external_destinations_dns_ntp_and_hardware() -> None:
    before = _record(
        external_destinations=("93.184.216.34",),
        dns_observations=("query:cam.local:A", "query:old.local:A"),
        ntp_observations=("peer:10.0.0.1:v4:server:stratum=2",),
        hardware_snapshots=("cam-1@2026-01-01T00:00:00Z",),
    )
    after = _record(
        capture_id="cap-2",
        sha256=SHA_B,
        external_destinations=("1.1.1.1",),
        dns_observations=("query:cam.local:A", "query:new.local:A"),
        ntp_observations=(),
        hardware_snapshots=("cam-1@2026-02-01T00:00:00Z",),
    )
    diff = diff_records(before, after)
    fields = _fields(diff)
    assert ("added", "external_destination") in fields
    assert ("removed", "external_destination") in fields
    assert ("added", "dns") in fields
    assert ("removed", "dns") in fields
    assert ("removed", "ntp") in fields
    assert ("added", "hardware_snapshot") in fields
    assert ("removed", "hardware_snapshot") in fields


def test_media_stream_added_removed_and_changed() -> None:
    before = _record(media_streams=(_stream(),))
    after = _record(
        capture_id="cap-2",
        sha256=SHA_B,
        media_streams=(
            _stream(codec="h265", reconstruction="reconstructed_with_gaps"),
            _stream("stream-2"),
        ),
    )
    diff = diff_records(before, after)
    changes = {(change.kind.value, change.field): change for change in diff.changes}
    assert ("changed", "media_stream[stream-1].codec") in changes
    assert changes[("changed", "media_stream[stream-1].codec")].before == "h264"
    assert changes[("changed", "media_stream[stream-1].codec")].after == "h265"
    assert ("changed", "media_stream[stream-1].reconstruction") in changes
    assert ("added", "media_stream[stream-2]") in changes


def test_finding_counts_change_with_zero_boundaries() -> None:
    before = _record(finding_counts={"anomalous": 1})
    after = _record(capture_id="cap-2", sha256=SHA_B, finding_counts={"anomalous": 2, "exposure": 1})
    diff = diff_records(before, after)
    changes = {(change.kind.value, change.field): change for change in diff.changes}
    assert changes[("changed", "finding.anomalous")].before == 1
    assert changes[("changed", "finding.anomalous")].after == 2
    assert changes[("added", "finding.exposure")].before == 0
    assert changes[("added", "finding.exposure")].after == 1


def test_ordering_is_deterministic_regardless_of_input_order() -> None:
    before_one = _record(protocols=("rtsp", "dns"), external_destinations=("2.2.2.2", "1.1.1.1"))
    before_two = _record(protocols=("dns", "rtsp"), external_destinations=("1.1.1.1", "2.2.2.2"))
    after = _record(capture_id="cap-2", sha256=SHA_B, protocols=("rtp",))
    first = diff_records(before_one, after)
    second = diff_records(before_two, after)
    assert first.to_dict() == second.to_dict()
    keys = [change.sort_key for change in first.changes]
    assert keys == sorted(keys)


def test_timestamps_and_volume_counters_are_not_noise() -> None:
    before = _record(
        media_streams=(_stream(packets=10),),
        observed_at="2026-01-01T00:00:00Z",
    )
    after = _record(
        capture_id="cap-2",
        sha256=SHA_B,
        media_streams=(_stream(packets=99, sequence_gaps=4),),
        observed_at="2027-06-01T00:00:00Z",
    )
    diff = diff_records(before, after)
    assert diff.changes == ()
    assert diff.changed is False


def test_shared_asset_is_required() -> None:
    with pytest.raises(CorrelationDiffError):
        diff_records(_record(assets=("cam-1",)), _record(assets=("cam-2",)))
    with pytest.raises(CorrelationDiffError):
        diff_records(
            _record(assets=("cam-1",)),
            _record(assets=("cam-1", "nvr-1")),
            asset_id="nvr-2",
        )


def test_explicit_asset_disambiguates_multi_asset_records() -> None:
    before = _record(assets=("cam-1", "nvr-1"))
    after = _record(assets=("cam-1", "nvr-1"), capture_id="cap-2", sha256=SHA_B)
    with pytest.raises(CorrelationDiffError):
        diff_records(before, after)
    diff = diff_records(before, after, asset_id="nvr-1")
    assert diff.asset_id == "nvr-1"


def test_summary_counts() -> None:
    diff = diff_records(
        _record(protocols=("dns",)),
        _record(capture_id="cap-2", sha256=SHA_B, protocols=("rtp", "rtsp")),
    )
    assert diff.summary == {"added": 2, "removed": 1, "total": 3}


def test_diff_round_trips() -> None:
    diff = diff_records(
        _record(protocols=("dns",)),
        _record(capture_id="cap-2", sha256=SHA_B, protocols=("rtp",)),
    )
    assert TrafficDiff.from_dict(diff.to_dict()) == diff
    assert TrafficChange.from_dict(diff.changes[0].to_dict()) == diff.changes[0]


def test_change_kind_is_normalized() -> None:
    change = TrafficChange(ChangeKind.ADDED, "protocol", None, "rtp")
    assert change.kind is ChangeKind.ADDED
    with pytest.raises(CorrelationValidationError):
        TrafficChange("bogus", "protocol")
