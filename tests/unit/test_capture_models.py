"""Code-only tests for the capture domain model."""

from __future__ import annotations

import pytest

from kamkatz.network.capture.models import (
    MAX_SNAPLEN,
    CaptureBackendError,
    CaptureCounters,
    CaptureError,
    CaptureFilter,
    CaptureJobError,
    CaptureLimits,
    CaptureManifestError,
    CaptureSource,
    CaptureSourceType,
    CaptureStatus,
    CaptureValidationError,
    FilterKind,
    link_type_name,
)


def test_status_enum_has_exactly_the_nine_lifecycle_states() -> None:
    assert [status.name for status in CaptureStatus] == [
        "PLANNED",
        "PREFLIGHTED",
        "RUNNING",
        "STOPPING",
        "FINALIZING",
        "COMPLETE",
        "INTERRUPTED",
        "FAILED",
        "CANCELLED",
    ]
    assert {status.terminal for status in CaptureStatus} == {True, False}
    assert {status for status in CaptureStatus if status.terminal} == {
        CaptureStatus.COMPLETE,
        CaptureStatus.INTERRUPTED,
        CaptureStatus.FAILED,
        CaptureStatus.CANCELLED,
    }


def test_source_type_enum_values() -> None:
    assert [item.value for item in CaptureSourceType] == [
        "interface",
        "span",
        "tap",
        "lab-bridge",
        "import",
    ]


def test_limits_default_to_unbounded():
    limits = CaptureLimits()
    assert limits.duration_seconds is None
    assert limits.max_bytes is None
    assert limits.max_packets is None
    assert limits.snaplen == 0
    assert limits.ring_enabled is False
    assert limits.min_free_bytes > 0


@pytest.mark.parametrize(
    "kwargs",
    [
        {"duration_seconds": 0},
        {"duration_seconds": -1},
        {"duration_seconds": float("inf")},
        {"max_bytes": 0},
        {"max_bytes": -5},
        {"max_packets": 0},
        {"snaplen": -1},
        {"snaplen": MAX_SNAPLEN + 1},
        {"buffer_bytes": 0},
        {"min_free_bytes": -1},
    ],
)
def test_limits_reject_invalid_values(kwargs):
    with pytest.raises(CaptureValidationError):
        CaptureLimits(**kwargs)


def test_ring_requires_both_size_and_file_count():
    with pytest.raises(CaptureValidationError):
        CaptureLimits(ring_max_bytes=1024)
    with pytest.raises(CaptureValidationError):
        CaptureLimits(ring_files=4)
    limits = CaptureLimits(ring_max_bytes=1024, ring_files=4)
    assert limits.ring_enabled is True


def test_limits_roundtrip_through_dict():
    limits = CaptureLimits(duration_seconds=5, max_bytes=2048, max_packets=10, snaplen=96)
    assert CaptureLimits.from_dict(limits.to_dict()) == limits


def test_filter_normalizes_whitespace_and_kind():
    capture = CaptureFilter(expression="  tcp   port 554 ")
    assert capture.expression == "tcp   port 554"
    assert capture.normalized == "tcp port 554"
    assert capture.kind is FilterKind.CAPTURE
    display = CaptureFilter(expression="http.request", kind="display")
    assert display.kind is FilterKind.DISPLAY
    assert display.is_display is True


def test_filter_rejects_empty_expression_and_unknown_kind():
    with pytest.raises(CaptureValidationError):
        CaptureFilter(expression="   ")
    with pytest.raises(CaptureValidationError):
        CaptureFilter(expression="tcp", kind="query")


def test_counters_keep_unavailable_values_as_none():
    counters = CaptureCounters(packet_count=3, byte_count=300)
    assert counters.dropped_packets is None
    assert counters.to_dict()["dropped_packets"] is None
    with pytest.raises(CaptureValidationError):
        CaptureCounters(packet_count=-1)


def test_source_roundtrip():
    source = CaptureSource(
        type=CaptureSourceType.SPAN,
        interface_id="mac-aabbccddeeff",
        interface_name="en0",
        link_type=1,
        addresses=("192.0.2.5",),
        visibility_note="mirror only",
    )
    assert CaptureSource.from_dict(source.to_dict()) == source


def test_source_rejects_unknown_type():
    with pytest.raises(CaptureValidationError):
        CaptureSource(type="magic")


def test_error_hierarchy():
    assert issubclass(CaptureValidationError, CaptureError)
    assert issubclass(CaptureValidationError, ValueError)
    assert issubclass(CaptureManifestError, CaptureError)
    assert issubclass(CaptureJobError, CaptureError)
    assert not issubclass(CaptureBackendError, ValueError)


@pytest.mark.parametrize(
    ("link_type", "expected"),
    [(1, "ethernet"), (0, "null"), (101, "raw-ip"), (9999, "dlt-9999")],
)
def test_link_type_name(link_type, expected):
    assert link_type_name(link_type) == expected
