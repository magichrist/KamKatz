"""Typed domain model for the capture subsystem.

Everything here is import-safe and I/O-free: importing this module opens no
interface, starts no subprocess and creates no capture handle.  Values are
validated at construction so an invalid capture request can never reach a
backend or be persisted in a job or manifest record.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

__all__ = [
    "DEFAULT_MIN_FREE_BYTES",
    "MAX_SNAPLEN",
    "CaptureBackendError",
    "CaptureCounters",
    "CaptureError",
    "CaptureFilter",
    "CaptureIntegrityError",
    "CaptureInterfaceError",
    "CaptureJobError",
    "CaptureLimitError",
    "CaptureLimits",
    "CaptureManifestError",
    "CaptureRequest",
    "CaptureScopeError",
    "CaptureSource",
    "CaptureSourceType",
    "CaptureStatus",
    "CaptureValidationError",
    "FilterKind",
    "link_type_name",
    "utc_now",
]

#: Largest snap length we accept; also the per-packet read ceiling in readers.
MAX_SNAPLEN = 262_144
#: Free space that must remain on the output device before a capture starts.
DEFAULT_MIN_FREE_BYTES = 64 * 1024 * 1024

_TERMINAL_STATUSES = frozenset(
    {
        "complete",
        "interrupted",
        "failed",
        "cancelled",
    }
)


class CaptureError(Exception):
    """Base error for capture planning, execution and artifact handling."""


class CaptureValidationError(CaptureError, ValueError):
    """A capture request, limit or filter is structurally invalid."""


class CaptureLimitError(CaptureError):
    """A resource limit (concurrency, size, disk) would be exceeded."""


class CaptureScopeError(CaptureError):
    """The capture target is not authorized by the active scope."""


class CaptureBackendError(CaptureError):
    """A capture backend is unavailable, failed or could not be stopped."""


class CaptureInterfaceError(CaptureError):
    """No usable capture interface matches the selector."""


class CaptureJobError(CaptureError):
    """A job record is invalid or the requested transition is illegal."""


class CaptureManifestError(CaptureError, ValueError):
    """A capture manifest is missing, malformed or unsupported."""


class CaptureIntegrityError(CaptureError):
    """A capture artifact does not match its recorded hash or size."""


class CaptureStatus(str, Enum):
    """Lifecycle states persisted for every capture job."""

    PLANNED = "planned"
    PREFLIGHTED = "preflighted"
    RUNNING = "running"
    STOPPING = "stopping"
    FINALIZING = "finalizing"
    COMPLETE = "complete"
    INTERRUPTED = "interrupted"
    FAILED = "failed"
    CANCELLED = "cancelled"

    @property
    def terminal(self) -> bool:
        """Whether the state can never leave itself."""
        return self.value in _TERMINAL_STATUSES


class CaptureSourceType(str, Enum):
    """Where a capture observes traffic."""

    INTERFACE = "interface"
    SPAN = "span"
    TAP = "tap"
    LAB_BRIDGE = "lab-bridge"
    IMPORT = "import"


class FilterKind(str, Enum):
    """Which stage a filter applies to."""

    #: BPF applied by the kernel/backend while packets are captured.
    CAPTURE = "capture"
    #: Applied later when reading a saved file (Wireshark, tcpdump -r).
    DISPLAY = "display"


def utc_now() -> str:
    """Current UTC time as an RFC3339 string with a ``Z`` suffix."""
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


_LINK_TYPE_NAMES: dict[int, str] = {
    0: "null",
    1: "ethernet",
    9: "ppp",
    12: "raw",
    101: "raw-ip",
    105: "ieee802-11",
    113: "linux-sll",
    127: "radiotap",
    276: "linux-sll2",
}


def link_type_name(link_type: int) -> str:
    """Human-readable DLT name for a numeric link type."""
    return _LINK_TYPE_NAMES.get(link_type, f"dlt-{link_type}")


def _require_int(value: Any, label: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CaptureValidationError(f"{label} must be an integer")
    if value < minimum:
        raise CaptureValidationError(f"{label} must be >= {minimum}")
    return value


def _require_optional_int(value: Any, label: str, *, minimum: int = 1) -> int | None:
    if value is None:
        return None
    return _require_int(value, label, minimum=minimum)


def _require_positive_number(value: Any, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CaptureValidationError(f"{label} must be a number")
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise CaptureValidationError(f"{label} must be a finite positive number")
    return number


def _require_text(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise CaptureValidationError(f"{label} must be a string")
    return value


@dataclass(frozen=True, slots=True)
class CaptureSource:
    """One resolved capture vantage point."""

    type: CaptureSourceType
    interface_id: str = ""
    interface_name: str = ""
    link_type: int = 1
    addresses: tuple[str, ...] = ()
    visibility_note: str = ""

    def __post_init__(self) -> None:
        try:
            source_type = CaptureSourceType(self.type)
        except ValueError as exc:
            raise CaptureValidationError(f"unknown capture source type: {self.type!r}") from exc
        object.__setattr__(self, "type", source_type)
        _require_text(self.interface_id, "interface_id")
        _require_text(self.interface_name, "interface_name")
        _require_text(self.visibility_note, "visibility_note")
        object.__setattr__(
            self, "link_type", _require_int(self.link_type, "link_type", minimum=0)
        )
        addresses = tuple(self.addresses or ())
        for address in addresses:
            _require_text(address, "address")
        object.__setattr__(self, "addresses", addresses)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.type.value,
            "interface_id": self.interface_id,
            "interface_name": self.interface_name,
            "link_type": self.link_type,
            "addresses": list(self.addresses),
            "visibility_note": self.visibility_note,
        }

    @classmethod
    def from_dict(cls, data: Any) -> CaptureSource:
        if not isinstance(data, dict):
            raise CaptureValidationError("capture source must be a mapping")
        return cls(
            type=data.get("type", CaptureSourceType.INTERFACE.value),
            interface_id=data.get("interface_id", ""),
            interface_name=data.get("interface_name", ""),
            link_type=data.get("link_type", 1),
            addresses=tuple(data.get("addresses", ())),
            visibility_note=data.get("visibility_note", ""),
        )


@dataclass(frozen=True, slots=True)
class CaptureLimits:
    """Bounded resource envelope for one capture.

    ``None`` means "not limited by this control"; a zero snap length means
    "capture the whole packet".  Ring buffering requires both
    ``ring_max_bytes`` and ``ring_files`` so rotation can never be configured
    half-way.
    """

    duration_seconds: float | None = None
    max_bytes: int | None = None
    max_packets: int | None = None
    snaplen: int = 0
    buffer_bytes: int | None = None
    ring_max_bytes: int | None = None
    ring_files: int | None = None
    min_free_bytes: int = DEFAULT_MIN_FREE_BYTES

    def __post_init__(self) -> None:
        if self.duration_seconds is not None:
            object.__setattr__(
                self,
                "duration_seconds",
                _require_positive_number(self.duration_seconds, "duration_seconds"),
            )
        for label in ("max_bytes", "max_packets", "buffer_bytes"):
            object.__setattr__(
                self, label, _require_optional_int(getattr(self, label), label, minimum=1)
            )
        snaplen = _require_int(self.snaplen, "snaplen", minimum=0)
        if snaplen > MAX_SNAPLEN:
            raise CaptureValidationError(f"snaplen must be <= {MAX_SNAPLEN}")
        object.__setattr__(self, "snaplen", snaplen)
        ring_max = _require_optional_int(self.ring_max_bytes, "ring_max_bytes", minimum=1)
        ring_files = _require_optional_int(self.ring_files, "ring_files", minimum=1)
        if (ring_max is None) != (ring_files is None):
            raise CaptureValidationError(
                "ring buffering needs both ring_max_bytes and ring_files"
            )
        object.__setattr__(self, "ring_max_bytes", ring_max)
        object.__setattr__(self, "ring_files", ring_files)
        object.__setattr__(
            self, "min_free_bytes", _require_int(self.min_free_bytes, "min_free_bytes", minimum=0)
        )

    @property
    def ring_enabled(self) -> bool:
        return self.ring_max_bytes is not None

    def to_dict(self) -> dict[str, Any]:
        return {
            "duration_seconds": self.duration_seconds,
            "max_bytes": self.max_bytes,
            "max_packets": self.max_packets,
            "snaplen": self.snaplen,
            "buffer_bytes": self.buffer_bytes,
            "ring_max_bytes": self.ring_max_bytes,
            "ring_files": self.ring_files,
            "min_free_bytes": self.min_free_bytes,
        }

    @classmethod
    def from_dict(cls, data: Any) -> CaptureLimits:
        if data is None:
            return cls()
        if not isinstance(data, dict):
            raise CaptureValidationError("capture limits must be a mapping")
        return cls(
            duration_seconds=data.get("duration_seconds"),
            max_bytes=data.get("max_bytes"),
            max_packets=data.get("max_packets"),
            snaplen=data.get("snaplen", 0),
            buffer_bytes=data.get("buffer_bytes"),
            ring_max_bytes=data.get("ring_max_bytes"),
            ring_files=data.get("ring_files"),
            min_free_bytes=data.get("min_free_bytes", DEFAULT_MIN_FREE_BYTES),
        )


@dataclass(frozen=True, slots=True)
class CaptureFilter:
    """One effective filter plus its normalized representation and stage.

    ``expression`` is the string handed to the backend verbatim (as a single
    argv element); ``normalized`` is whitespace-canonical for manifests and
    comparisons.  Capture filters are BPF; display filters are applied later
    when reading a saved file and must never be passed to a backend.
    """

    expression: str
    normalized: str = ""
    kind: FilterKind | str = FilterKind.CAPTURE

    def __post_init__(self) -> None:
        expression = _require_text(self.expression, "expression").strip()
        if not expression:
            raise CaptureValidationError("capture filter expression must not be empty")
        normalized = self.normalized.strip() if isinstance(self.normalized, str) else ""
        object.__setattr__(self, "expression", expression)
        object.__setattr__(self, "normalized", normalized or " ".join(expression.split()))
        try:
            kind = FilterKind(self.kind)
        except ValueError as exc:
            raise CaptureValidationError(f"unknown filter kind: {self.kind!r}") from exc
        object.__setattr__(self, "kind", kind)

    @property
    def is_display(self) -> bool:
        return self.kind is FilterKind.DISPLAY

    def to_dict(self) -> dict[str, Any]:
        return {
            "expression": self.expression,
            "normalized": self.normalized,
            "kind": self.kind.value,
        }

    @classmethod
    def from_dict(cls, data: Any) -> CaptureFilter:
        if not isinstance(data, dict):
            raise CaptureValidationError("capture filter must be a mapping")
        return cls(
            expression=data.get("expression", ""),
            normalized=data.get("normalized", ""),
            kind=data.get("kind", FilterKind.CAPTURE.value),
        )


@dataclass(frozen=True, slots=True)
class CaptureCounters:
    """Observed capture counters; unavailable values stay ``None``.

    A backend that cannot report dropped packets must leave
    ``dropped_packets`` as ``None`` - never zero - so reports can say
    "unavailable" instead of implying a clean capture.
    """

    packet_count: int | None = None
    byte_count: int | None = None
    dropped_packets: int | None = None
    rotation_segments: tuple[str, ...] = ()
    elapsed_seconds: float | None = None

    def __post_init__(self) -> None:
        for label in ("packet_count", "byte_count", "dropped_packets"):
            value = getattr(self, label)
            if value is not None:
                object.__setattr__(self, label, _require_int(value, label, minimum=0))
        segments = tuple(self.rotation_segments or ())
        for segment in segments:
            _require_text(segment, "rotation segment")
        object.__setattr__(self, "rotation_segments", segments)
        if self.elapsed_seconds is not None:
            object.__setattr__(
                self,
                "elapsed_seconds",
                _require_positive_number(self.elapsed_seconds, "elapsed_seconds"),
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "packet_count": self.packet_count,
            "byte_count": self.byte_count,
            "dropped_packets": self.dropped_packets,
            "rotation_segments": list(self.rotation_segments),
            "elapsed_seconds": self.elapsed_seconds,
        }


@dataclass(frozen=True, slots=True)
class CaptureRequest:
    """Everything a backend needs to start one capture."""

    source: CaptureSource
    output_path: Path
    filter: CaptureFilter
    limits: CaptureLimits = field(default_factory=CaptureLimits)

    def __post_init__(self) -> None:
        if not isinstance(self.source, CaptureSource):
            raise CaptureValidationError("source must be a CaptureSource")
        if not isinstance(self.filter, CaptureFilter):
            raise CaptureValidationError("filter must be a CaptureFilter")
        if self.filter.is_display:
            raise CaptureValidationError(
                "a display filter cannot be used to capture; compile a BPF capture filter"
            )
        if not isinstance(self.limits, CaptureLimits):
            raise CaptureValidationError("limits must be CaptureLimits")
        output = Path(self.output_path)
        if not str(output):
            raise CaptureValidationError("output_path must not be empty")
        object.__setattr__(self, "output_path", output)
