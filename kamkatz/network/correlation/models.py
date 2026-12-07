"""Typed models for capture-to-asset correlation and per-asset traffic history.

A :class:`TrafficRecord` is the durable memory of one capture: which asset
identities it was linked to (and with what confidence), what the capture
observed, and which derivative artifacts and hardware snapshots it can be
traced back to.  Records never hold packet payloads - only semantic summaries -
and every collection is normalized and sorted so re-correlating the same
capture produces a byte-identical document.

:class:`TrafficDiff` compares two records of the same asset semantically:
timestamps and capture-volume counters are deliberately excluded, and changes
are sorted deterministically.

Nothing in this module performs I/O.  Every document is JSON-serialisable and
round-trips through ``to_dict``/``from_dict``.
"""

from __future__ import annotations

import contextlib
import hashlib
import ipaddress
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from ..analysis.models import MediaStreamRecord

__all__ = [
    "UNATTRIBUTED_PREFIX",
    "ChangeKind",
    "CorrelationDiffError",
    "CorrelationError",
    "CorrelationIdentityError",
    "CorrelationIntegrityError",
    "CorrelationLinkError",
    "CorrelationLookupError",
    "CorrelationValidationError",
    "MatchConfidence",
    "MediaStreamSummary",
    "TrafficChange",
    "TrafficDiff",
    "TrafficEndpoint",
    "TrafficRecord",
    "canonical_json",
    "traffic_record_id",
]

#: Prefix of candidate identities that could not be attributed to a known asset.
UNATTRIBUTED_PREFIX = "unattributed:"

_SHA256_HEX = frozenset("0123456789abcdef")

_MATCH_RANKS: dict[str, int] = {
    "unattributed": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "confirmed": 4,
    "operator": 5,
}


# --------------------------------------------------------------------- errors


class CorrelationError(Exception):
    """Base error for correlation, history and diff operations."""


class CorrelationValidationError(CorrelationError, ValueError):
    """A record, change or diff cannot be constructed from the supplied values."""


class CorrelationIntegrityError(CorrelationError):
    """A capture hash cannot be verified or the journal is structurally corrupt."""


class CorrelationIdentityError(CorrelationError):
    """Asset identity evidence is invalid or cannot be resolved."""


class CorrelationLinkError(CorrelationError):
    """A record cannot be linked to the traffic history."""


class CorrelationLookupError(CorrelationError, LookupError):
    """A requested record, capture or asset does not exist in the history."""


class CorrelationDiffError(CorrelationError, ValueError):
    """Two records cannot be compared (for example, they share no asset)."""


# --------------------------------------------------------------------- helpers


def _require_text(value: Any, label: str, *, allow_empty: bool = True) -> str:
    if not isinstance(value, str):
        raise CorrelationValidationError(f"{label} must be a string")
    if not allow_empty and not value.strip():
        raise CorrelationValidationError(f"{label} must not be empty")
    return value


def _require_sha256(value: Any, label: str, *, allow_empty: bool = False) -> str:
    text = str(value or "").strip().lower()
    if not text and allow_empty:
        return text
    if len(text) != 64 or not set(text) <= _SHA256_HEX:
        raise CorrelationValidationError(f"{label} must be 64 lowercase hexadecimal characters")
    return text


def _require_int(value: Any, label: str, *, minimum: int = 0, maximum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CorrelationValidationError(f"{label} must be an integer")
    if value < minimum or (maximum is not None and value > maximum):
        bound = f"{minimum}..{maximum}" if maximum is not None else f">= {minimum}"
        raise CorrelationValidationError(f"{label} must be in {bound}, got {value}")
    return value


def _string_items(value: Any, label: str) -> tuple[str, ...]:
    """Normalize a string or sequence of strings into a de-duplicated tuple."""
    if value is None:
        return ()
    if isinstance(value, str):
        items: tuple[Any, ...] = (value,)
    elif isinstance(value, (list, tuple, set, frozenset)):
        items = tuple(value)
    else:
        raise CorrelationValidationError(f"{label} must be a sequence of strings")
    collected: list[str] = []
    for item in items:
        if not isinstance(item, str):
            raise CorrelationValidationError(f"{label} entries must be strings")
        text = item.strip()
        if text:
            collected.append(text)
    return tuple(dict.fromkeys(collected))


def _sorted_items(value: Any, label: str) -> tuple[str, ...]:
    return tuple(sorted(_string_items(value, label)))


def _jsonable(value: Any) -> Any:
    """Copy ``value`` into JSON-native types without losing determinism."""
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted((_jsonable(item) for item in value), key=str)
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    return str(value)


def canonical_json(document: Any) -> str:
    """Canonical JSON used for content hashes (sorted keys, no whitespace)."""
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str)


def traffic_record_id(capture_sha256: str, asset_ids: Iterable[str]) -> str:
    """Deterministic record id derived from the capture hash and asset set."""
    digest = hashlib.sha256(
        canonical_json([str(capture_sha256).lower(), sorted(set(asset_ids))]).encode("utf-8")
    ).hexdigest()
    return f"traffic-{digest[:12]}"


# --------------------------------------------------------------------- enums


class MatchConfidence(str, Enum):
    """How strongly an observed identifier supports one asset identity.

    ``UNATTRIBUTED`` is not a weak match - it means no asset identifier was
    matched at all and the identity is only an ``unattributed:<ip>`` candidate.
    A port or banner alone can never produce anything stronger.
    """

    OPERATOR = "operator"
    CONFIRMED = "confirmed"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNATTRIBUTED = "unattributed"

    @property
    def rank(self) -> int:
        return _MATCH_RANKS[self.value]

    @property
    def attributed(self) -> bool:
        return self is not MatchConfidence.UNATTRIBUTED


class ChangeKind(str, Enum):
    """Direction of one semantic change between two traffic records."""

    ADDED = "added"
    REMOVED = "removed"
    CHANGED = "changed"


# --------------------------------------------------------------------- record parts


@dataclass(frozen=True, slots=True)
class TrafficEndpoint:
    """One observed address/port/transport triple, normalized for comparison."""

    address: str
    port: int = 0
    transport: str = ""

    def __post_init__(self) -> None:
        address = _require_text(self.address, "endpoint address", allow_empty=False).strip()
        with contextlib.suppress(ValueError):
            address = str(ipaddress.ip_address(address))
        object.__setattr__(self, "address", address)
        object.__setattr__(self, "port", _require_int(self.port, "endpoint port", maximum=65535))
        object.__setattr__(self, "transport", str(self.transport or "").strip().lower())

    @property
    def sort_key(self) -> tuple[int, int, str, int, str]:
        try:
            parsed = ipaddress.ip_address(self.address)
        except ValueError:
            return (9, 0, self.address, self.port, self.transport)
        return (parsed.version, int(parsed), str(parsed), self.port, self.transport)

    def to_dict(self) -> dict[str, Any]:
        return {"address": self.address, "port": self.port, "transport": self.transport}

    @classmethod
    def from_dict(cls, data: Any) -> TrafficEndpoint:
        if not isinstance(data, Mapping):
            raise CorrelationValidationError("traffic endpoint must be a mapping")
        return cls(
            address=data.get("address", ""),
            port=data.get("port", 0),
            transport=data.get("transport", ""),
        )

    def __str__(self) -> str:
        label = f"{self.address}:{self.port}" if self.port else self.address
        return f"{label}/{self.transport}" if self.transport else label


@dataclass(frozen=True, slots=True)
class MediaStreamSummary:
    """Compact, diffable view of one :class:`MediaStreamRecord`.

    Volume counters (packets, sequence gaps) are kept for display but are not
    compared by the diff: they vary with capture length, not with behaviour.
    """

    stream_id: str
    asset_id: str = ""
    source: str = ""
    destination: str = ""
    transport: str = ""
    codec: str = ""
    payload_type: int | None = None
    ssrc: int | None = None
    packets: int = 0
    sequence_gaps: int = 0
    reconstruction: str = ""

    def __post_init__(self) -> None:
        _require_text(self.stream_id, "stream_id", allow_empty=False)
        for label in ("asset_id", "source", "destination", "transport", "codec", "reconstruction"):
            _require_text(getattr(self, label), label)
        if self.payload_type is not None:
            object.__setattr__(
                self,
                "payload_type",
                _require_int(self.payload_type, "payload_type", maximum=0x7F),
            )
        if self.ssrc is not None:
            object.__setattr__(self, "ssrc", _require_int(self.ssrc, "ssrc", maximum=0xFFFFFFFF))
        object.__setattr__(self, "packets", _require_int(self.packets, "packets"))
        object.__setattr__(self, "sequence_gaps", _require_int(self.sequence_gaps, "sequence_gaps"))

    @classmethod
    def from_record(cls, record: MediaStreamRecord) -> MediaStreamSummary:
        if not isinstance(record, MediaStreamRecord):
            raise TypeError("record must be a MediaStreamRecord")
        return cls(
            stream_id=record.stream_id,
            asset_id=record.asset_id,
            source=str(record.source),
            destination=str(record.destination),
            transport=record.transport.value,
            codec=record.codec,
            payload_type=record.payload_type,
            ssrc=record.ssrc,
            packets=record.packets,
            sequence_gaps=record.sequence_gaps,
            reconstruction=record.reconstruction.value,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "stream_id": self.stream_id,
            "asset_id": self.asset_id,
            "source": self.source,
            "destination": self.destination,
            "transport": self.transport,
            "codec": self.codec,
            "payload_type": self.payload_type,
            "ssrc": self.ssrc,
            "packets": self.packets,
            "sequence_gaps": self.sequence_gaps,
            "reconstruction": self.reconstruction,
        }

    @classmethod
    def from_dict(cls, data: Any) -> MediaStreamSummary:
        if not isinstance(data, Mapping):
            raise CorrelationValidationError("media stream summary must be a mapping")
        return cls(
            stream_id=data.get("stream_id", ""),
            asset_id=data.get("asset_id", ""),
            source=data.get("source", ""),
            destination=data.get("destination", ""),
            transport=data.get("transport", ""),
            codec=data.get("codec", ""),
            payload_type=data.get("payload_type"),
            ssrc=data.get("ssrc"),
            packets=data.get("packets", 0),
            sequence_gaps=data.get("sequence_gaps", 0),
            reconstruction=data.get("reconstruction", ""),
        )


# --------------------------------------------------------------------- record


@dataclass(frozen=True, slots=True)
class TrafficRecord:
    """One capture correlated to asset identities and summarized for history.

    ``asset_ids`` is a single identity namespace: attributed asset ids first,
    then ``unattributed:<ip>`` candidates for local observations that could not
    be matched to an asset.  ``asset_confidence`` carries the confidence of
    every id in the tuple.  ``capture_sha256`` is mandatory - a record for a
    capture whose hash is unknown can never be constructed, let alone linked.
    """

    record_id: str
    asset_ids: tuple[str, ...] = ()
    capture_id: str = ""
    capture_sha256: str = ""
    observed_at: str = ""
    observation_point: str = ""
    endpoints: tuple[TrafficEndpoint, ...] = ()
    protocols: tuple[str, ...] = ()
    media_streams: tuple[MediaStreamSummary, ...] = ()
    external_destinations: tuple[str, ...] = ()
    dns_observations: tuple[str, ...] = ()
    ntp_observations: tuple[str, ...] = ()
    finding_counts: Mapping[str, int] = field(default_factory=dict)
    reconstruction_artifacts: tuple[str, ...] = ()
    hardware_snapshots: tuple[str, ...] = ()
    asset_confidence: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _require_text(self.record_id, "record_id", allow_empty=False)
        _require_text(self.capture_id, "capture_id")
        _require_text(self.observed_at, "observed_at")
        _require_text(self.observation_point, "observation_point")
        object.__setattr__(self, "capture_sha256", _require_sha256(self.capture_sha256, "capture_sha256"))

        asset_ids = _string_items(self.asset_ids, "asset_ids")
        object.__setattr__(self, "asset_ids", asset_ids)
        known_assets = set(asset_ids)

        confidence: dict[str, str] = {}
        for key, value in dict(self.asset_confidence or {}).items():
            asset = str(key).strip()
            if asset not in known_assets:
                raise CorrelationValidationError(
                    f"asset_confidence references {asset!r}, which is not in asset_ids"
                )
            try:
                level = MatchConfidence(str(value).strip().lower())
            except ValueError as exc:
                raise CorrelationValidationError(f"unknown match confidence: {value!r}") from exc
            confidence[asset] = level.value
        object.__setattr__(self, "asset_confidence", dict(sorted(confidence.items())))

        endpoints = tuple(self.endpoints or ())
        for endpoint in endpoints:
            if not isinstance(endpoint, TrafficEndpoint):
                raise CorrelationValidationError("endpoints must be TrafficEndpoint values")
        unique_endpoints = {
            (item.address, item.port, item.transport): item for item in endpoints
        }
        object.__setattr__(
            self,
            "endpoints",
            tuple(sorted(unique_endpoints.values(), key=lambda item: item.sort_key)),
        )
        object.__setattr__(self, "protocols", _sorted_items(self.protocols, "protocols"))

        streams = tuple(self.media_streams or ())
        for stream in streams:
            if not isinstance(stream, MediaStreamSummary):
                raise CorrelationValidationError("media_streams must be MediaStreamSummary values")
        ordered_streams = tuple(sorted(streams, key=lambda item: item.stream_id))
        if len({item.stream_id for item in ordered_streams}) != len(ordered_streams):
            raise CorrelationValidationError("media stream ids must be unique within a record")
        object.__setattr__(self, "media_streams", ordered_streams)

        object.__setattr__(
            self,
            "external_destinations",
            _sorted_items(self.external_destinations, "external_destinations"),
        )
        object.__setattr__(self, "dns_observations", _sorted_items(self.dns_observations, "dns_observations"))
        object.__setattr__(self, "ntp_observations", _sorted_items(self.ntp_observations, "ntp_observations"))

        counts: dict[str, int] = {}
        for key, value in dict(self.finding_counts or {}).items():
            name = str(key).strip()
            if not name:
                raise CorrelationValidationError("finding count names must not be empty")
            counts[name] = _require_int(value, f"finding count {name!r}")
        object.__setattr__(self, "finding_counts", dict(sorted(counts.items())))

        artifacts = _sorted_items(self.reconstruction_artifacts, "reconstruction_artifacts")
        for artifact in artifacts:
            _require_sha256(artifact, "reconstruction artifact sha256")
        object.__setattr__(self, "reconstruction_artifacts", artifacts)
        object.__setattr__(
            self, "hardware_snapshots", _sorted_items(self.hardware_snapshots, "hardware_snapshots")
        )

    # ------------------------------------------------------------------ derived
    @property
    def capture_short(self) -> str:
        return self.capture_sha256[:16]

    def confidence(self, asset_id: str) -> MatchConfidence:
        value = self.asset_confidence.get(asset_id)
        return MatchConfidence(value) if value else MatchConfidence.UNATTRIBUTED

    def content_sha256(self) -> str:
        """Hash of the canonical record document (used by the journal)."""
        return hashlib.sha256(canonical_json(self.to_dict()).encode("utf-8")).hexdigest()

    # ------------------------------------------------------------------ serialization
    def to_dict(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "asset_ids": list(self.asset_ids),
            "asset_confidence": dict(sorted(self.asset_confidence.items())),
            "capture_id": self.capture_id,
            "capture_sha256": self.capture_sha256,
            "observed_at": self.observed_at,
            "observation_point": self.observation_point,
            "endpoints": [item.to_dict() for item in self.endpoints],
            "protocols": list(self.protocols),
            "media_streams": [item.to_dict() for item in self.media_streams],
            "external_destinations": list(self.external_destinations),
            "dns_observations": list(self.dns_observations),
            "ntp_observations": list(self.ntp_observations),
            "finding_counts": dict(sorted(self.finding_counts.items())),
            "reconstruction_artifacts": list(self.reconstruction_artifacts),
            "hardware_snapshots": list(self.hardware_snapshots),
        }

    @classmethod
    def from_dict(cls, data: Any) -> TrafficRecord:
        if not isinstance(data, Mapping):
            raise CorrelationValidationError("traffic record must be a mapping")
        endpoints = data.get("endpoints") or ()
        if not isinstance(endpoints, (list, tuple)):
            raise CorrelationValidationError("endpoints must be a list")
        streams = data.get("media_streams") or ()
        if not isinstance(streams, (list, tuple)):
            raise CorrelationValidationError("media_streams must be a list")
        return cls(
            record_id=data.get("record_id", ""),
            asset_ids=tuple(data.get("asset_ids") or ()),
            capture_id=data.get("capture_id", ""),
            capture_sha256=data.get("capture_sha256", ""),
            observed_at=data.get("observed_at", ""),
            observation_point=data.get("observation_point", ""),
            endpoints=tuple(TrafficEndpoint.from_dict(item) for item in endpoints),
            protocols=tuple(data.get("protocols") or ()),
            media_streams=tuple(MediaStreamSummary.from_dict(item) for item in streams),
            external_destinations=tuple(data.get("external_destinations") or ()),
            dns_observations=tuple(data.get("dns_observations") or ()),
            ntp_observations=tuple(data.get("ntp_observations") or ()),
            finding_counts=data.get("finding_counts") or {},
            reconstruction_artifacts=tuple(data.get("reconstruction_artifacts") or ()),
            hardware_snapshots=tuple(data.get("hardware_snapshots") or ()),
            asset_confidence=data.get("asset_confidence") or {},
        )


# --------------------------------------------------------------------- diff


@dataclass(frozen=True, slots=True)
class TrafficChange:
    """One semantic difference between two records."""

    kind: ChangeKind
    field: str
    before: Any = None
    after: Any = None

    def __post_init__(self) -> None:
        try:
            kind = ChangeKind(self.kind)
        except ValueError as exc:
            raise CorrelationValidationError(f"unknown change kind: {self.kind!r}") from exc
        object.__setattr__(self, "kind", kind)
        _require_text(self.field, "change field", allow_empty=False)
        object.__setattr__(self, "before", _jsonable(self.before))
        object.__setattr__(self, "after", _jsonable(self.after))

    @property
    def sort_key(self) -> tuple[str, str, str, str]:
        return (self.field, self.kind.value, str(self.before), str(self.after))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind.value,
            "field": self.field,
            "before": self.before,
            "after": self.after,
        }

    @classmethod
    def from_dict(cls, data: Any) -> TrafficChange:
        if not isinstance(data, Mapping):
            raise CorrelationValidationError("traffic change must be a mapping")
        return cls(
            kind=data.get("kind", ChangeKind.CHANGED.value),
            field=data.get("field", ""),
            before=data.get("before"),
            after=data.get("after"),
        )


@dataclass(frozen=True, slots=True)
class TrafficDiff:
    """Deterministic semantic comparison of two records of the same asset."""

    asset_id: str
    from_capture: str
    to_capture: str
    changes: tuple[TrafficChange, ...] = ()

    def __post_init__(self) -> None:
        _require_text(self.asset_id, "asset_id", allow_empty=False)
        _require_text(self.from_capture, "from_capture")
        _require_text(self.to_capture, "to_capture")
        changes = tuple(self.changes or ())
        for change in changes:
            if not isinstance(change, TrafficChange):
                raise CorrelationValidationError("changes must be TrafficChange values")
        unique: dict[tuple[str, str, str, str], TrafficChange] = {}
        for change in changes:
            unique.setdefault(change.sort_key, change)
        object.__setattr__(self, "changes", tuple(sorted(unique.values(), key=lambda item: item.sort_key)))

    @property
    def changed(self) -> bool:
        return bool(self.changes)

    @property
    def summary(self) -> dict[str, int]:
        """Counts per change kind plus ``total``, with sorted keys."""
        counts: dict[str, int] = {"total": len(self.changes)}
        for change in self.changes:
            counts[change.kind.value] = counts.get(change.kind.value, 0) + 1
        return dict(sorted(counts.items()))

    def to_dict(self) -> dict[str, Any]:
        return {
            "asset_id": self.asset_id,
            "from_capture": self.from_capture,
            "to_capture": self.to_capture,
            "changed": self.changed,
            "summary": self.summary,
            "changes": [change.to_dict() for change in self.changes],
        }

    @classmethod
    def from_dict(cls, data: Any) -> TrafficDiff:
        if not isinstance(data, Mapping):
            raise CorrelationValidationError("traffic diff must be a mapping")
        return cls(
            asset_id=data.get("asset_id", ""),
            from_capture=data.get("from_capture", ""),
            to_capture=data.get("to_capture", ""),
            changes=tuple(TrafficChange.from_dict(item) for item in data.get("changes") or ()),
        )
