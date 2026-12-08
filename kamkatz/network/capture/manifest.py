"""Capture manifests: provenance, counters and integrity for one capture.

The shape follows section 8 of the capture-engine blueprint.  Manifests are
written ``0600`` inside ``0700`` directories and replaced atomically; every
value that could not be measured stays ``None``/empty instead of being
invented (in particular ``dropped_packets`` is ``null`` when the backend
cannot report drops).

Integrity policy for ring-buffer captures is explicit:

* a single-file capture stores ``sha256``/``size_bytes`` of that file and no
  ``segments``;
* a rotated capture stores one :class:`CaptureSegmentIntegrity` per segment,
  and ``sha256``/``size_bytes`` are an aggregate over the deterministic
  segment document (see :func:`aggregate_segment_hash`).

:func:`verify_capture` accepts either the file itself or, for rotated
captures, the directory containing the segments.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path
from typing import Any

from kamkatz.storage.io import write_private_json

from .models import CaptureManifestError, CaptureSourceType

__all__ = [
    "CAPTURE_MANIFEST_SCHEMA_VERSION",
    "CaptureManifest",
    "CaptureManifestCounters",
    "CaptureManifestIntegrity",
    "CaptureManifestSource",
    "CaptureManifestTiming",
    "CaptureManifestTool",
    "CaptureSegmentIntegrity",
    "ManifestStatus",
    "aggregate_segment_hash",
    "hash_capture_file",
    "integrity_for_files",
    "load_manifest",
    "verify_capture",
    "write_manifest",
]

#: Version of the manifest document implemented here.
CAPTURE_MANIFEST_SCHEMA_VERSION = "1.0"

_HASH_CHUNK = 1024 * 1024
_SHA256_HEX_LENGTH = 64


class ManifestStatus(str, Enum):
    """Lifecycle marker stored in a manifest.

    The blueprint documents the terminal values ``complete``, ``interrupted``,
    ``failed`` and ``imported``; the in-progress values exist so a manifest
    written before the backend starts is never mistaken for a finished one.
    """

    PLANNED = "planned"
    RUNNING = "running"
    COMPLETE = "complete"
    INTERRUPTED = "interrupted"
    FAILED = "failed"
    CANCELLED = "cancelled"
    IMPORTED = "imported"


def _text(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise CaptureManifestError(f"{label} must be a string")
    return value


def _non_negative(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise CaptureManifestError(f"{label} must be a non-negative integer")
    return value


def _optional_non_negative(value: Any, label: str) -> int | None:
    if value is None:
        return None
    return _non_negative(value, label)


def _string_tuple(value: Any, label: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)):
        raise CaptureManifestError(f"{label} must be a list of strings")
    result = tuple(_text(item, label) for item in value)
    return result


def _validate_sha256(value: str, label: str) -> str:
    digest = value.strip().lower()
    if digest and (len(digest) != _SHA256_HEX_LENGTH or any(c not in "0123456789abcdef" for c in digest)):
        raise CaptureManifestError(f"{label} must be 64 lowercase hexadecimal characters")
    return digest


@dataclass(frozen=True, slots=True)
class CaptureManifestSource:
    """Where the capture was taken, as recorded at capture time."""

    type: CaptureSourceType
    interface_id: str = ""
    interface_name_at_capture: str = ""
    link_type: str = "ethernet"
    addresses: tuple[str, ...] = ()
    visibility_note: str = ""

    def __post_init__(self) -> None:
        try:
            source_type = CaptureSourceType(self.type)
        except ValueError as exc:
            raise CaptureManifestError(f"unknown capture source type: {self.type!r}") from exc
        object.__setattr__(self, "type", source_type)
        _text(self.interface_id, "interface_id")
        _text(self.interface_name_at_capture, "interface_name_at_capture")
        _text(self.link_type, "link_type")
        object.__setattr__(self, "addresses", _string_tuple(self.addresses, "addresses"))
        _text(self.visibility_note, "visibility_note")

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.type.value,
            "interface_id": self.interface_id,
            "interface_name_at_capture": self.interface_name_at_capture,
            "link_type": self.link_type,
            "addresses": list(self.addresses),
            "visibility_note": self.visibility_note,
        }

    @classmethod
    def from_dict(cls, data: Any) -> CaptureManifestSource:
        if not isinstance(data, dict):
            raise CaptureManifestError("manifest source must be a mapping")
        if "type" not in data:
            raise CaptureManifestError("manifest source is missing 'type'")
        return cls(
            type=data["type"],
            interface_id=data.get("interface_id", ""),
            interface_name_at_capture=data.get("interface_name_at_capture", ""),
            link_type=data.get("link_type", "unknown"),
            addresses=tuple(data.get("addresses", ())),
            visibility_note=data.get("visibility_note", ""),
        )


@dataclass(frozen=True, slots=True)
class CaptureManifestTiming:
    """Capture time bounds and precision provenance."""

    started_at: str
    ended_at: str | None = None
    timestamp_precision: str = "backend-reported"
    clock_source: str = ""

    def __post_init__(self) -> None:
        _text(self.started_at, "started_at")
        if not self.started_at:
            raise CaptureManifestError("started_at must not be empty")
        if self.ended_at is not None:
            _text(self.ended_at, "ended_at")
        _text(self.timestamp_precision, "timestamp_precision")
        _text(self.clock_source, "clock_source")

    def to_dict(self) -> dict[str, Any]:
        return {
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "timestamp_precision": self.timestamp_precision,
            "clock_source": self.clock_source,
        }

    @classmethod
    def from_dict(cls, data: Any) -> CaptureManifestTiming:
        if not isinstance(data, dict):
            raise CaptureManifestError("manifest timing must be a mapping")
        return cls(
            started_at=_text(data.get("started_at", ""), "started_at"),
            ended_at=data.get("ended_at"),
            timestamp_precision=data.get("timestamp_precision", "backend-reported"),
            clock_source=data.get("clock_source", ""),
        )


@dataclass(frozen=True, slots=True)
class CaptureManifestCounters:
    """Capture counters as recorded in the manifest."""

    format: str = "pcapng"
    filter: str = ""
    snaplen: int = 0
    packet_count: int | None = 0
    byte_count: int | None = 0
    dropped_packets: int | None = None
    rotation_segments: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _text(self.format, "format")
        _text(self.filter, "filter")
        object.__setattr__(self, "snaplen", _non_negative(self.snaplen, "snaplen"))
        object.__setattr__(
            self, "packet_count", _optional_non_negative(self.packet_count, "packet_count")
        )
        object.__setattr__(
            self, "byte_count", _optional_non_negative(self.byte_count, "byte_count")
        )
        object.__setattr__(
            self,
            "dropped_packets",
            _optional_non_negative(self.dropped_packets, "dropped_packets"),
        )
        object.__setattr__(
            self,
            "rotation_segments",
            _string_tuple(self.rotation_segments, "rotation_segments"),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "filter": self.filter,
            "snaplen": self.snaplen,
            "packet_count": self.packet_count,
            "byte_count": self.byte_count,
            "dropped_packets": self.dropped_packets,
            "rotation_segments": list(self.rotation_segments),
        }

    @classmethod
    def from_dict(cls, data: Any) -> CaptureManifestCounters:
        if not isinstance(data, dict):
            raise CaptureManifestError("manifest capture counters must be a mapping")
        return cls(
            format=data.get("format", "pcapng"),
            filter=data.get("filter", ""),
            snaplen=data.get("snaplen", 0),
            packet_count=data.get("packet_count"),
            byte_count=data.get("byte_count"),
            dropped_packets=data.get("dropped_packets"),
            rotation_segments=tuple(data.get("rotation_segments", ())),
        )


@dataclass(frozen=True, slots=True)
class CaptureSegmentIntegrity:
    """Hash and size of one rotated capture segment."""

    name: str
    sha256: str
    size_bytes: int

    def __post_init__(self) -> None:
        _text(self.name, "segment name")
        if not self.name:
            raise CaptureManifestError("segment name must not be empty")
        object.__setattr__(self, "sha256", _validate_sha256(self.sha256, "segment sha256"))
        object.__setattr__(self, "size_bytes", _non_negative(self.size_bytes, "segment size"))

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "sha256": self.sha256, "size_bytes": self.size_bytes}

    @classmethod
    def from_dict(cls, data: Any) -> CaptureSegmentIntegrity:
        if not isinstance(data, dict):
            raise CaptureManifestError("manifest segment must be a mapping")
        return cls(
            name=data.get("name", ""),
            sha256=data.get("sha256", ""),
            size_bytes=data.get("size_bytes", 0),
        )


@dataclass(frozen=True, slots=True)
class CaptureManifestIntegrity:
    """Hashes covering the capture artifact(s)."""

    sha256: str = ""
    size_bytes: int = 0
    segments: tuple[CaptureSegmentIntegrity, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "sha256", _validate_sha256(self.sha256, "sha256"))
        object.__setattr__(self, "size_bytes", _non_negative(self.size_bytes, "size_bytes"))
        object.__setattr__(self, "segments", tuple(self.segments))

    def to_dict(self) -> dict[str, Any]:
        return {
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "segments": [segment.to_dict() for segment in self.segments],
        }

    @classmethod
    def from_dict(cls, data: Any) -> CaptureManifestIntegrity:
        if data is None:
            return cls()
        if not isinstance(data, dict):
            raise CaptureManifestError("manifest integrity must be a mapping")
        segments = data.get("segments", ())
        if not isinstance(segments, (list, tuple)):
            raise CaptureManifestError("manifest integrity segments must be a list")
        return cls(
            sha256=data.get("sha256", ""),
            size_bytes=data.get("size_bytes", 0),
            segments=tuple(CaptureSegmentIntegrity.from_dict(item) for item in segments),
        )


@dataclass(frozen=True, slots=True)
class CaptureManifestTool:
    """Versions of the software that produced the capture."""

    kamkatz_version: str = ""
    backend: str = ""
    backend_version: str = ""

    def __post_init__(self) -> None:
        _text(self.kamkatz_version, "kamkatz_version")
        _text(self.backend, "backend")
        _text(self.backend_version, "backend_version")

    def to_dict(self) -> dict[str, Any]:
        return {
            "kamkatz_version": self.kamkatz_version,
            "backend": self.backend,
            "backend_version": self.backend_version,
        }

    @classmethod
    def from_dict(cls, data: Any) -> CaptureManifestTool:
        if data is None:
            return cls()
        if not isinstance(data, dict):
            raise CaptureManifestError("manifest tool must be a mapping")
        return cls(
            kamkatz_version=data.get("kamkatz_version", ""),
            backend=data.get("backend", ""),
            backend_version=data.get("backend_version", ""),
        )


@dataclass(frozen=True, slots=True)
class CaptureManifest:
    """The complete provenance record for one capture artifact."""

    capture_id: str
    source: CaptureManifestSource
    timing: CaptureManifestTiming
    tool: CaptureManifestTool = field(default_factory=CaptureManifestTool)
    asset_ids: tuple[str, ...] = ()
    scope_id: str = ""
    operator: str = ""
    capture: CaptureManifestCounters = field(default_factory=CaptureManifestCounters)
    integrity: CaptureManifestIntegrity = field(default_factory=CaptureManifestIntegrity)
    status: ManifestStatus | str = ManifestStatus.PLANNED
    schema_version: str = CAPTURE_MANIFEST_SCHEMA_VERSION

    def __post_init__(self) -> None:
        _text(self.capture_id, "capture_id")
        if not self.capture_id:
            raise CaptureManifestError("capture_id must not be empty")
        if not isinstance(self.source, CaptureManifestSource):
            raise CaptureManifestError("source must be a CaptureManifestSource")
        if not isinstance(self.timing, CaptureManifestTiming):
            raise CaptureManifestError("timing must be a CaptureManifestTiming")
        if not isinstance(self.tool, CaptureManifestTool):
            raise CaptureManifestError("tool must be a CaptureManifestTool")
        if not isinstance(self.capture, CaptureManifestCounters):
            raise CaptureManifestError("capture must be CaptureManifestCounters")
        if not isinstance(self.integrity, CaptureManifestIntegrity):
            raise CaptureManifestError("integrity must be CaptureManifestIntegrity")
        object.__setattr__(self, "asset_ids", _string_tuple(self.asset_ids, "asset_ids"))
        _text(self.scope_id, "scope_id")
        _text(self.operator, "operator")
        try:
            status = ManifestStatus(self.status)
        except ValueError as exc:
            raise CaptureManifestError(f"unknown manifest status: {self.status!r}") from exc
        object.__setattr__(self, "status", status)
        if self.schema_version != CAPTURE_MANIFEST_SCHEMA_VERSION:
            raise CaptureManifestError(
                f"unsupported manifest schema_version {self.schema_version!r} "
                f"(this build writes {CAPTURE_MANIFEST_SCHEMA_VERSION!r})"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "capture_id": self.capture_id,
            "asset_ids": list(self.asset_ids),
            "scope_id": self.scope_id,
            "operator": self.operator,
            "source": self.source.to_dict(),
            "timing": self.timing.to_dict(),
            "capture": self.capture.to_dict(),
            "integrity": self.integrity.to_dict(),
            "tool": self.tool.to_dict(),
            "status": self.status.value,
        }

    def with_status(self, status: ManifestStatus | str) -> CaptureManifest:
        return replace(self, status=status)

    @classmethod
    def from_dict(cls, data: Any) -> CaptureManifest:
        if not isinstance(data, dict):
            raise CaptureManifestError("manifest must be a JSON object")
        version = data.get("schema_version", CAPTURE_MANIFEST_SCHEMA_VERSION)
        if version != CAPTURE_MANIFEST_SCHEMA_VERSION:
            raise CaptureManifestError(
                f"unsupported manifest schema_version {version!r} "
                f"(this build reads {CAPTURE_MANIFEST_SCHEMA_VERSION!r})"
            )
        try:
            source = CaptureManifestSource.from_dict(data["source"])
            timing = CaptureManifestTiming.from_dict(data["timing"])
        except KeyError as exc:
            raise CaptureManifestError(f"manifest is missing field {exc.args[0]!r}") from exc
        return cls(
            capture_id=data.get("capture_id", ""),
            source=source,
            timing=timing,
            tool=CaptureManifestTool.from_dict(data.get("tool")),
            asset_ids=tuple(data.get("asset_ids", ())),
            scope_id=data.get("scope_id", ""),
            operator=data.get("operator", ""),
            capture=CaptureManifestCounters.from_dict(data.get("capture", {})),
            integrity=CaptureManifestIntegrity.from_dict(data.get("integrity")),
            status=data.get("status", ManifestStatus.PLANNED.value),
            schema_version=version,
        )


def write_manifest(path: str | Path, manifest: CaptureManifest) -> Path:
    """Write ``manifest`` as private, atomically replaced JSON."""
    if not isinstance(manifest, CaptureManifest):
        raise TypeError("manifest must be a CaptureManifest")
    return write_private_json(path, manifest.to_dict())


def load_manifest(path: str | Path) -> CaptureManifest:
    """Read and validate one manifest document."""
    target = Path(path)
    try:
        text = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise CaptureManifestError(f"cannot read manifest {target}: {exc}") from exc
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise CaptureManifestError(f"manifest {target} is not valid JSON: {exc}") from exc
    return CaptureManifest.from_dict(data)


def hash_capture_file(path: str | Path, *, chunk_size: int = _HASH_CHUNK) -> tuple[str, int]:
    """Stream one file through SHA-256; return ``(hexdigest, byte_count)``."""
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size < 1:
        raise ValueError("chunk_size must be a positive integer")
    digest = hashlib.sha256()
    size = 0
    with Path(path).open("rb") as handle:
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def aggregate_segment_hash(segments: tuple[CaptureSegmentIntegrity, ...]) -> str:
    """Deterministic aggregate over segment entries in rotation order.

    The document is ``name:sha256:size`` joined by newlines; hashing it means
    adding, removing, reordering or modifying any segment changes the result.
    """
    document = "\n".join(
        f"{segment.name}:{segment.sha256}:{segment.size_bytes}" for segment in segments
    )
    return hashlib.sha256(document.encode("utf-8")).hexdigest()


def integrity_for_files(paths: list[str | Path] | tuple[str | Path, ...]) -> CaptureManifestIntegrity:
    """Compute integrity metadata for one file or a rotated set of files."""
    files = [Path(item) for item in paths]
    if not files:
        return CaptureManifestIntegrity()
    if len(files) == 1:
        digest, size = hash_capture_file(files[0])
        return CaptureManifestIntegrity(sha256=digest, size_bytes=size)
    segments_list: list[CaptureSegmentIntegrity] = []
    for item in files:
        digest, size = hash_capture_file(item)
        segments_list.append(
            CaptureSegmentIntegrity(name=item.name, sha256=digest, size_bytes=size)
        )
    segments = tuple(segments_list)
    return CaptureManifestIntegrity(
        sha256=aggregate_segment_hash(segments),
        size_bytes=sum(segment.size_bytes for segment in segments),
        segments=segments,
    )


def verify_capture(path: str | Path, manifest: CaptureManifest) -> bool:
    """True when the artifact(s) at ``path`` still match ``manifest``.

    A missing file, a directory where a file is expected, or any mismatch
    answers ``False`` rather than raising.
    """
    if not isinstance(manifest, CaptureManifest):
        raise TypeError("manifest must be a CaptureManifest")
    integrity = manifest.integrity
    if not integrity.sha256:
        return False
    target = Path(path)
    try:
        if integrity.segments:
            if target.is_dir():
                for segment in integrity.segments:
                    digest, size = hash_capture_file(target / segment.name)
                    if digest != segment.sha256 or size != segment.size_bytes:
                        return False
                return (
                    aggregate_segment_hash(integrity.segments) == integrity.sha256
                    and sum(segment.size_bytes for segment in integrity.segments)
                    == integrity.size_bytes
                )
            digest, size = hash_capture_file(target)
            for segment in integrity.segments:
                if segment.name == target.name:
                    return digest == segment.sha256 and size == segment.size_bytes
            return False
        digest, size = hash_capture_file(target)
        return digest == integrity.sha256 and size == integrity.size_bytes
    except OSError:
        return False
