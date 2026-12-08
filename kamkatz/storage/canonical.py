"""Canonical asset, evidence and artifact records shared by every subsystem.

Every KamKatz subsystem (discovery, traffic, firmware, camera operations,
vulnerability correlation, reporting) speaks the same vocabulary defined here:
one :class:`Engagement` owns :class:`Asset` records, assets expose
:class:`Endpoint` records, identity is expressed as :class:`IdentityHypothesis`
records, and work produces :class:`Run`, :class:`Finding`, :class:`Evidence`,
:class:`Artifact` and the specialised artifacts (:class:`FirmwareImage`,
:class:`Capture`, :class:`MediaArtifact`).

Design rules enforced by this module:

* IDs are opaque and stable (``asset-<hex>``); they never encode an address.
* Content hashes identify *content*; logical assets keep their own identity key
  (:func:`derive_identity_key`), which is derived from hardware evidence and
  never from an IP address.
* Every record carries a ``schema_version``; a document from a newer build is
  rejected with a clear compatibility message instead of being guessed at.
* Derived artifacts reference their source artifact hashes plus the
  transformation metadata that produced them.

Nothing here opens a socket, executes content or depends on the CLI/TUI.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, fields
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any, ClassVar

from .io import iter_unsafe_paths, read_json_document, write_private_json

__all__ = [
    "CANONICAL_BUNDLE_FORMAT",
    "SCHEMA_VERSION",
    "SUPPORTED_SCHEMA_VERSIONS",
    "Artifact",
    "Asset",
    "CanonicalBundle",
    "CanonicalBundleError",
    "CanonicalError",
    "CanonicalIntegrityError",
    "CanonicalRecord",
    "CanonicalSchemaError",
    "CanonicalValidationError",
    "Capture",
    "Endpoint",
    "Engagement",
    "Evidence",
    "Finding",
    "FirmwareImage",
    "IdentityHypothesis",
    "MediaArtifact",
    "Relationship",
    "Run",
    "ToolExecution",
    "VulnerabilityReference",
    "content_hash",
    "derive_identity_key",
    "export_canonical_bundle",
    "import_canonical_bundle",
    "new_id",
    "utc_now",
]

#: Version of the canonical record format implemented by this module.
SCHEMA_VERSION = 1
SUPPORTED_SCHEMA_VERSIONS: frozenset[int] = frozenset({SCHEMA_VERSION})
#: Marker for a canonical engagement bundle.
CANONICAL_BUNDLE_FORMAT = "kamkatz-canonical-bundle"

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*(?:[-_.:][A-Za-z0-9]+)*$")
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_IPV6_RE = re.compile(r"^[0-9a-fA-F:]+$")


class CanonicalError(ValueError):
    """Base error for the canonical model."""


class CanonicalValidationError(CanonicalError):
    """A record cannot be constructed from the supplied values."""


class CanonicalSchemaError(CanonicalError):
    """A document version is unsupported, usually because it is newer."""


class CanonicalBundleError(CanonicalError):
    """A canonical bundle is malformed or unsafe."""


class CanonicalIntegrityError(CanonicalBundleError):
    """A canonical bundle fails its manifest hash check."""


def utc_now() -> str:
    """Current UTC time as an ISO-8601 string (``Z`` suffix, second precision)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def new_id(prefix: str) -> str:
    """Return a fresh opaque, stable-looking identifier such as ``asset-1f2e...``.

    The value deliberately carries no address, timestamp or sequence that could
    be mistaken for identity: the logical record is the identity, the id is a
    handle.
    """
    text = str(prefix).strip().lower()
    if not text or not re.fullmatch(r"[a-z][a-z0-9_]*", text):
        raise CanonicalValidationError(f"invalid id prefix {prefix!r}")
    return f"{text}-{uuid.uuid4().hex}"


def content_hash(data: bytes | bytearray | memoryview | str) -> str:
    """SHA-256 of ``data``; text is hashed as UTF-8."""
    if isinstance(data, str):
        payload = data.encode("utf-8")
    elif isinstance(data, (bytes, bytearray, memoryview)):
        payload = bytes(data)
    else:
        raise TypeError("content_hash expects bytes or str")
    return hashlib.sha256(payload).hexdigest()


def derive_identity_key(
    *,
    mac: str = "",
    serial: str = "",
    vendor: str = "",
    model: str = "",
) -> str:
    """Stable logical-asset key from hardware/model evidence, never an address.

    A MAC or serial dominates (they survive an address change).  Vendor+model is
    the weakest fallback and is only used when no hardware identifier exists.
    """
    parts: list[str] = []
    if mac.strip():
        parts.append("mac:" + re.sub(r"[^0-9a-f]", "", mac.strip().lower()))
    if serial.strip():
        parts.append("serial:" + serial.strip().lower())
    if not parts and (vendor.strip() or model.strip()):
        parts.append("model:" + f"{vendor.strip().lower()}|{model.strip().lower()}")
    if not parts:
        raise CanonicalValidationError(
            "identity requires a MAC, serial or at least a vendor/model"
        )
    digest = hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()
    return f"id-{digest[:24]}"


def _looks_like_bare_address(value: str) -> bool:
    text = value.strip().strip("[]")
    if _IPV4_RE.fullmatch(text):
        return all(0 <= int(part) <= 255 for part in text.split("."))
    return bool(_IPV6_RE.fullmatch(text)) and text.count(":") >= 2


def _require_text(value: Any, label: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise CanonicalValidationError(f"{label} must be a string")
    if not allow_empty and not value.strip():
        raise CanonicalValidationError(f"{label} must not be empty")
    return value


def _require_id(value: Any, label: str) -> str:
    text = _require_text(value, label)
    if not _ID_RE.fullmatch(text):
        raise CanonicalValidationError(f"{label} {text!r} is not a valid opaque id")
    return text


def _require_hash(value: Any, label: str) -> str:
    text = _require_text(value, label, allow_empty=True).strip().lower()
    if text and not _SHA256_RE.fullmatch(text):
        raise CanonicalValidationError(f"{label} must be empty or a SHA-256 hex digest")
    return text


def _text_tuple(values: Any, label: str) -> tuple[str, ...]:
    if values is None:
        return ()
    if isinstance(values, str):
        values = (values,)
    try:
        items = list(values)
    except TypeError as exc:
        raise CanonicalValidationError(f"{label} must be a sequence of strings") from exc
    seen: dict[str, None] = {}
    for item in items:
        if not isinstance(item, str) or not item:
            raise CanonicalValidationError(f"{label} entries must be non-empty strings")
        seen.setdefault(item, None)
    return tuple(seen)


def _freeze_mapping(value: Any, label: str) -> Mapping[str, Any]:
    if value is None:
        return MappingProxyType({})
    if not isinstance(value, Mapping):
        raise CanonicalValidationError(f"{label} must be a mapping")
    return MappingProxyType(dict(value))


def _freeze_events(values: Any, label: str) -> tuple[Mapping[str, Any], ...]:
    if values is None:
        return ()
    if isinstance(values, Mapping):
        values = (values,)
    if isinstance(values, (str, bytes)):
        raise CanonicalValidationError(f"{label} must be a sequence of mappings")
    try:
        items = list(values)
    except TypeError as exc:
        raise CanonicalValidationError(f"{label} must be a sequence of mappings") from exc
    events: list[Mapping[str, Any]] = []
    for item in items:
        if not isinstance(item, Mapping):
            raise CanonicalValidationError(f"{label} entries must be mappings")
        events.append(MappingProxyType(dict(item)))
    return tuple(events)


def _jsonable(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted((_jsonable(item) for item in value), key=str)
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    return str(value)


def _document_version(document: Mapping[str, Any]) -> int:
    raw = document.get("schema_version", SCHEMA_VERSION)
    try:
        return int(raw)
    except (TypeError, ValueError) as exc:
        raise CanonicalSchemaError(f"invalid schema_version {raw!r}") from exc


class CanonicalRecord:
    """Mixin implementing versioned ``to_dict``/``from_dict`` for every record."""

    schema_version: int

    #: Section name used by the canonical bundle.
    section: ClassVar[str] = ""

    def to_dict(self) -> dict[str, Any]:
        document: dict[str, Any] = {}
        for item in fields(self):
            if item.name == "schema_version":
                continue
            document[item.name] = _jsonable(getattr(self, item.name))
        document["schema_version"] = self.schema_version
        return document

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None):
        if not isinstance(data, Mapping):
            raise CanonicalValidationError(f"{cls.__name__} must be built from a mapping")
        version = _document_version(data)
        if version > SCHEMA_VERSION:
            raise CanonicalSchemaError(
                f"{cls.__name__}: schema_version {version} is newer than this build "
                f"supports ({SCHEMA_VERSION}); upgrade KamKatz to read it"
            )
        if version not in SUPPORTED_SCHEMA_VERSIONS:
            supported = ", ".join(str(item) for item in sorted(SUPPORTED_SCHEMA_VERSIONS))
            raise CanonicalSchemaError(
                f"{cls.__name__}: unsupported schema_version {version} (supported: {supported})"
            )
        known = {item.name for item in fields(cls)}
        kwargs = {
            key: value
            for key, value in data.items()
            if key in known and key != "schema_version"
        }
        try:
            return cls(schema_version=version, **kwargs)
        except TypeError as exc:
            raise CanonicalValidationError(f"{cls.__name__}: {exc}") from exc


# --------------------------------------------------------------------------- entities
@dataclass(frozen=True, slots=True, kw_only=True)
class Engagement(CanonicalRecord):
    """One authorized assessment: who runs it and under which scope policy."""

    section: ClassVar[str] = "engagements"

    engagement_id: str
    name: str
    operator: str = ""
    scope_policy_id: str = ""
    status: str = "active"
    created_at: str = field(default_factory=utc_now)
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_id(self.engagement_id, "engagement_id")
        _require_text(self.name, "name")
        if self.status not in ("active", "closed", "archived"):
            raise CanonicalValidationError(f"unknown engagement status {self.status!r}")


@dataclass(frozen=True, slots=True, kw_only=True)
class Asset(CanonicalRecord):
    """A logical device.  ``identity_key`` is the identity; addresses are mutable."""

    section: ClassVar[str] = "assets"

    asset_id: str
    identity_key: str
    addresses: tuple[str, ...] = ()
    macs: tuple[str, ...] = ()
    role: str = "unknown"
    vendor: str = ""
    model: str = ""
    firmware: str = ""
    confidence: float = 0.0
    first_seen: str = field(default_factory=utc_now)
    last_seen: str = field(default_factory=utc_now)
    tags: tuple[str, ...] = ()
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_id(self.asset_id, "asset_id")
        _require_text(self.identity_key, "identity_key")
        if _looks_like_bare_address(self.identity_key):
            raise CanonicalValidationError(
                "identity_key must not be a bare IP address: addresses change, identity does not"
            )
        if not 0.0 <= float(self.confidence) <= 1.0:
            raise CanonicalValidationError("confidence must be between 0 and 1")
        object.__setattr__(self, "addresses", _text_tuple(self.addresses, "addresses"))
        object.__setattr__(self, "macs", _text_tuple(self.macs, "macs"))
        object.__setattr__(self, "tags", _text_tuple(self.tags, "tags"))


@dataclass(frozen=True, slots=True, kw_only=True)
class Endpoint(CanonicalRecord):
    """One observed address/port/service on an asset."""

    section: ClassVar[str] = "endpoints"

    endpoint_id: str
    asset_id: str
    address: str
    port: int
    transport: str = "tcp"
    service: str = ""
    protocol: str = ""
    observed_at: str = field(default_factory=utc_now)
    evidence_ids: tuple[str, ...] = ()
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_id(self.endpoint_id, "endpoint_id")
        _require_id(self.asset_id, "asset_id")
        _require_text(self.address, "address")
        if isinstance(self.port, bool) or not isinstance(self.port, int) or not 0 <= self.port <= 65535:
            raise CanonicalValidationError("port must be an integer in 0..65535")
        object.__setattr__(self, "evidence_ids", _text_tuple(self.evidence_ids, "evidence_ids"))


@dataclass(frozen=True, slots=True, kw_only=True)
class IdentityHypothesis(CanonicalRecord):
    """A candidate identity for an asset, with evidence and its data-pack version."""

    section: ClassVar[str] = "identity_hypotheses"

    hypothesis_id: str
    asset_id: str
    kind: str
    candidate: str
    confidence: float = 0.0
    evidence: tuple[str, ...] = ()
    contradictory_evidence: tuple[str, ...] = ()
    rule_version: str = ""
    data_pack_version: str = ""
    observed_at: str = field(default_factory=utc_now)
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_id(self.hypothesis_id, "hypothesis_id")
        _require_id(self.asset_id, "asset_id")
        _require_text(self.kind, "kind")
        _require_text(self.candidate, "candidate")
        if not 0.0 <= float(self.confidence) <= 1.0:
            raise CanonicalValidationError("confidence must be between 0 and 1")
        object.__setattr__(self, "evidence", _text_tuple(self.evidence, "evidence"))
        object.__setattr__(
            self, "contradictory_evidence", _text_tuple(self.contradictory_evidence, "contradictory_evidence")
        )


@dataclass(frozen=True, slots=True, kw_only=True)
class Relationship(CanonicalRecord):
    """A directed, evidence-backed link between two assets."""

    section: ClassVar[str] = "relationships"

    relationship_id: str
    source_asset_id: str
    target_asset_id: str
    relation_type: str
    confidence: float = 0.0
    evidence_ids: tuple[str, ...] = ()
    valid_from: str = ""
    valid_to: str = ""
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_id(self.relationship_id, "relationship_id")
        _require_id(self.source_asset_id, "source_asset_id")
        _require_id(self.target_asset_id, "target_asset_id")
        _require_text(self.relation_type, "relation_type")
        if self.source_asset_id == self.target_asset_id:
            raise CanonicalValidationError("a relationship must join two different assets")
        if not 0.0 <= float(self.confidence) <= 1.0:
            raise CanonicalValidationError("confidence must be between 0 and 1")
        object.__setattr__(self, "evidence_ids", _text_tuple(self.evidence_ids, "evidence_ids"))


@dataclass(frozen=True, slots=True, kw_only=True)
class Run(CanonicalRecord):
    """One bounded unit of work (a scan, a capture, a firmware analysis)."""

    section: ClassVar[str] = "runs"

    run_id: str
    engagement_id: str = ""
    action_class: str = "offline-analysis"
    operator: str = ""
    started_at: str = field(default_factory=utc_now)
    ended_at: str = ""
    tool_versions: Mapping[str, Any] = field(default_factory=dict)
    config_hash: str = ""
    status: str = "running"
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_id(self.run_id, "run_id")
        if self.engagement_id:
            _require_id(self.engagement_id, "engagement_id")
        _require_text(self.action_class, "action_class")
        if self.status not in ("running", "completed", "partial", "failed", "cancelled"):
            raise CanonicalValidationError(f"unknown run status {self.status!r}")
        object.__setattr__(self, "config_hash", _require_hash(self.config_hash, "config_hash"))
        object.__setattr__(self, "tool_versions", _freeze_mapping(self.tool_versions, "tool_versions"))


@dataclass(frozen=True, slots=True, kw_only=True)
class Finding(CanonicalRecord):
    """A security finding tied to an asset/component with lifecycle timestamps."""

    section: ClassVar[str] = "findings"

    finding_id: str
    asset_id: str
    title: str
    component_id: str = ""
    severity: str = "info"
    technical_state: str = "unknown"
    confidence: float = 0.0
    references: tuple[str, ...] = ()
    remediation: str = ""
    evidence_ids: tuple[str, ...] = ()
    first_seen: str = field(default_factory=utc_now)
    last_seen: str = field(default_factory=utc_now)
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_id(self.finding_id, "finding_id")
        _require_id(self.asset_id, "asset_id")
        _require_text(self.title, "title")
        if not 0.0 <= float(self.confidence) <= 1.0:
            raise CanonicalValidationError("confidence must be between 0 and 1")
        object.__setattr__(self, "references", _text_tuple(self.references, "references"))
        object.__setattr__(self, "evidence_ids", _text_tuple(self.evidence_ids, "evidence_ids"))


@dataclass(frozen=True, slots=True, kw_only=True)
class Evidence(CanonicalRecord):
    """An immutable evidence item and its chain-of-custody metadata."""

    section: ClassVar[str] = "evidence"

    evidence_id: str
    evidence_type: str
    source_artifact_sha256: str = ""
    asset_id: str = ""
    run_id: str = ""
    finding_ids: tuple[str, ...] = ()
    collected_at: str = field(default_factory=utc_now)
    clock_source: str = ""
    tool_name: str = ""
    tool_version: str = ""
    tool_config_hash: str = ""
    original_sha256: str = ""
    derived_sha256: str = ""
    redaction_state: str = "redacted"
    custody_events: tuple[Mapping[str, Any], ...] = ()
    storage_location: str = ""
    access_classification: str = "internal"
    retention: Mapping[str, Any] = field(default_factory=dict)
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_id(self.evidence_id, "evidence_id")
        _require_text(self.evidence_type, "evidence_type")
        for label in ("source_artifact_sha256", "tool_config_hash", "original_sha256", "derived_sha256"):
            object.__setattr__(self, label, _require_hash(getattr(self, label), label))
        for label in ("asset_id", "run_id"):
            value = getattr(self, label)
            if value:
                _require_id(value, label)
        if self.redaction_state not in ("raw", "redacted", "withheld"):
            raise CanonicalValidationError(f"unknown redaction_state {self.redaction_state!r}")
        object.__setattr__(self, "finding_ids", _text_tuple(self.finding_ids, "finding_ids"))
        object.__setattr__(self, "custody_events", _freeze_events(self.custody_events, "custody_events"))
        object.__setattr__(self, "retention", _freeze_mapping(self.retention, "retention"))


@dataclass(frozen=True, slots=True, kw_only=True)
class Artifact(CanonicalRecord):
    """A content-addressed blob and the lineage that produced it."""

    section: ClassVar[str] = "artifacts"

    artifact_id: str
    artifact_type: str
    sha256: str
    size: int = 0
    object_key: str = ""
    source_artifact_sha256s: tuple[str, ...] = ()
    transformation: Mapping[str, Any] = field(default_factory=dict)
    immutable: bool = True
    retention: Mapping[str, Any] = field(default_factory=dict)
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_id(self.artifact_id, "artifact_id")
        _require_text(self.artifact_type, "artifact_type")
        object.__setattr__(self, "sha256", _require_hash(self.sha256, "sha256"))
        if not self.sha256:
            raise CanonicalValidationError("artifact sha256 is required: blobs are content-addressed")
        if isinstance(self.size, bool) or not isinstance(self.size, int) or self.size < 0:
            raise CanonicalValidationError("size must be a non-negative integer")
        sources = _text_tuple(self.source_artifact_sha256s, "source_artifact_sha256s")
        for source in sources:
            _require_hash(source, "source_artifact_sha256s entry")
        object.__setattr__(self, "source_artifact_sha256s", sources)
        object.__setattr__(self, "transformation", _freeze_mapping(self.transformation, "transformation"))
        object.__setattr__(self, "retention", _freeze_mapping(self.retention, "retention"))


@dataclass(frozen=True, slots=True, kw_only=True)
class FirmwareImage(CanonicalRecord):
    """An original firmware blob and its derived analysis artifacts."""

    section: ClassVar[str] = "firmware_images"

    firmware_id: str
    original_sha256: str
    claimed_vendor: str = ""
    claimed_model: str = ""
    claimed_version: str = ""
    extracted_tree_ref: str = ""
    inventory_refs: tuple[str, ...] = ()
    sbom_refs: tuple[str, ...] = ()
    analysis_status: str = "pending"
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_id(self.firmware_id, "firmware_id")
        object.__setattr__(self, "original_sha256", _require_hash(self.original_sha256, "original_sha256"))
        if not self.original_sha256:
            raise CanonicalValidationError("firmware original_sha256 is required")
        object.__setattr__(self, "inventory_refs", _text_tuple(self.inventory_refs, "inventory_refs"))
        object.__setattr__(self, "sbom_refs", _text_tuple(self.sbom_refs, "sbom_refs"))


@dataclass(frozen=True, slots=True, kw_only=True)
class Capture(CanonicalRecord):
    """A packet capture manifest linked to the assets it observed."""

    section: ClassVar[str] = "captures"

    capture_id: str
    sha256: str
    interface: str = ""
    capture_filter: str = ""
    started_at: str = ""
    ended_at: str = ""
    packet_count: int = 0
    dropped_count: int = 0
    asset_ids: tuple[str, ...] = ()
    status: str = "complete"
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_id(self.capture_id, "capture_id")
        object.__setattr__(self, "sha256", _require_hash(self.sha256, "sha256"))
        for label in ("packet_count", "dropped_count"):
            value = getattr(self, label)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise CanonicalValidationError(f"{label} must be a non-negative integer")
        object.__setattr__(self, "asset_ids", _text_tuple(self.asset_ids, "asset_ids"))


@dataclass(frozen=True, slots=True, kw_only=True)
class MediaArtifact(CanonicalRecord):
    """Media reconstructed from a capture, with its quality report."""

    section: ClassVar[str] = "media_artifacts"

    media_id: str
    source_capture_id: str
    codec: str = ""
    time_range: str = ""
    output_sha256: str = ""
    quality_report: Mapping[str, Any] = field(default_factory=dict)
    status: str = "partial"
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_id(self.media_id, "media_id")
        _require_id(self.source_capture_id, "source_capture_id")
        object.__setattr__(self, "output_sha256", _require_hash(self.output_sha256, "output_sha256"))
        object.__setattr__(self, "quality_report", _freeze_mapping(self.quality_report, "quality_report"))


@dataclass(frozen=True, slots=True, kw_only=True)
class VulnerabilityReference(CanonicalRecord):
    """A normalized advisory record with independent provenance."""

    section: ClassVar[str] = "vulnerability_references"

    reference_id: str
    provider: str
    provider_ids: tuple[str, ...] = ()
    cve: str = ""
    title: str = ""
    affected_ranges: tuple[str, ...] = ()
    source_timestamp: str = ""
    score_metadata: Mapping[str, Any] = field(default_factory=dict)
    provenance: Mapping[str, Any] = field(default_factory=dict)
    data_pack_version: str = ""
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_id(self.reference_id, "reference_id")
        _require_text(self.provider, "provider")
        if self.cve and not re.fullmatch(r"CVE-\d{4}-\d{4,}", self.cve.upper()):
            raise CanonicalValidationError(f"invalid CVE id {self.cve!r}")
        object.__setattr__(self, "provider_ids", _text_tuple(self.provider_ids, "provider_ids"))
        object.__setattr__(self, "affected_ranges", _text_tuple(self.affected_ranges, "affected_ranges"))
        object.__setattr__(self, "score_metadata", _freeze_mapping(self.score_metadata, "score_metadata"))
        object.__setattr__(self, "provenance", _freeze_mapping(self.provenance, "provenance"))


@dataclass(frozen=True, slots=True, kw_only=True)
class ToolExecution(CanonicalRecord):
    """One recorded external-tool invocation with sanitized arguments."""

    section: ClassVar[str] = "tool_executions"

    execution_id: str
    tool_name: str
    tool_version: str = ""
    sanitized_args: tuple[str, ...] = ()
    started_at: str = field(default_factory=utc_now)
    ended_at: str = ""
    exit_code: int | None = None
    resource_use: Mapping[str, Any] = field(default_factory=dict)
    output_artifact_ids: tuple[str, ...] = ()
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_id(self.execution_id, "execution_id")
        _require_text(self.tool_name, "tool_name")
        object.__setattr__(self, "sanitized_args", _text_tuple(self.sanitized_args, "sanitized_args"))
        object.__setattr__(
            self, "output_artifact_ids", _text_tuple(self.output_artifact_ids, "output_artifact_ids")
        )
        object.__setattr__(self, "resource_use", _freeze_mapping(self.resource_use, "resource_use"))


#: Every canonical section in stable order.
BUNDLE_SECTIONS: tuple[str, ...] = tuple(
    sorted(
        {
            record.section
            for record in (
                Engagement,
                Asset,
                Endpoint,
                IdentityHypothesis,
                Relationship,
                Run,
                Finding,
                Evidence,
                Artifact,
                FirmwareImage,
                Capture,
                MediaArtifact,
                VulnerabilityReference,
                ToolExecution,
            )
        }
    )
)


# --------------------------------------------------------------------------- bundle
@dataclass(slots=True)
class CanonicalBundle:
    """One imported canonical engagement bundle."""

    schema_version: int = SCHEMA_VERSION
    app_version: str = ""
    created_at: str = ""
    sections: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    manifest: dict[str, Any] = field(default_factory=dict)
    source_path: str = ""

    def section(self, name: str) -> list[dict[str, Any]]:
        return [dict(item) for item in self.sections.get(name, [])]

    def relationships(self) -> list[dict[str, Any]]:
        return self.section(Relationship.section)

    def counts(self) -> dict[str, int]:
        return {name: len(values) for name, values in sorted(self.sections.items())}


def _document_digest(document: Any) -> str:
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _check_paths(document: Mapping[str, Any], section: str) -> None:
    unsafe = iter_unsafe_paths(document)
    if unsafe:
        raise CanonicalBundleError(
            f"{section} contains an unsafe path {unsafe[0]!r}; path traversal is rejected"
        )


def export_canonical_bundle(
    records: Mapping[str, Iterable[Any]],
    path: str | Path,
    *,
    app_version: str = "",
    created_at: str | None = None,
) -> Path:
    """Write one manifest-verified canonical bundle and return its path.

    ``records`` maps a section name (``Asset.section`` etc.) to records or
    mappings.  Every document is normalized to the current schema; a document
    from a newer schema is refused rather than silently downgraded.
    """
    if not isinstance(records, Mapping):
        raise CanonicalBundleError("records must be a mapping of section -> documents")
    sections: dict[str, list[dict[str, Any]]] = {}
    for name in BUNDLE_SECTIONS:
        documents: list[dict[str, Any]] = []
        for item in records.get(name, []) or []:
            data = item.to_dict() if hasattr(item, "to_dict") else item
            if not isinstance(data, Mapping):
                raise CanonicalBundleError(f"{name} document must be a mapping")
            document = dict(data)
            version = _document_version(document)
            if version > SCHEMA_VERSION:
                raise CanonicalSchemaError(
                    f"{name} document schema_version {version} is newer than this build "
                    f"supports ({SCHEMA_VERSION})"
                )
            document["schema_version"] = version
            _check_paths(document, name)
            documents.append(document)
        sections[name] = documents
    unknown = sorted(set(records) - set(BUNDLE_SECTIONS))
    if unknown:
        raise CanonicalBundleError(f"unknown canonical sections: {', '.join(unknown)}")
    stamp = created_at or utc_now()
    entries = [
        {"section": name, "index": index, "sha256": _document_digest(document)}
        for name in BUNDLE_SECTIONS
        for index, document in enumerate(sections[name])
    ]
    manifest = {
        "format": CANONICAL_BUNDLE_FORMAT,
        "schema_version": SCHEMA_VERSION,
        "app_version": app_version,
        "created_at": stamp,
        "records": entries,
    }
    payload = {
        "format": CANONICAL_BUNDLE_FORMAT,
        "schema_version": SCHEMA_VERSION,
        "app_version": app_version,
        "created_at": stamp,
        "manifest": manifest,
        "sections": sections,
    }
    return write_private_json(Path(path), payload)


def import_canonical_bundle(path: str | Path) -> CanonicalBundle:
    """Read a canonical bundle, verifying hashes, schema and path safety."""
    source = Path(path)
    document = read_json_document(source)
    if not isinstance(document, Mapping):
        raise CanonicalBundleError(f"{source}: bundle must be a JSON object")
    if document.get("format") != CANONICAL_BUNDLE_FORMAT:
        raise CanonicalBundleError(f"{source}: not a KAMKATZ canonical bundle")
    version = _document_version(document)
    if version > SCHEMA_VERSION:
        raise CanonicalSchemaError(
            f"{source}: schema_version {version} is newer than this build supports "
            f"({SCHEMA_VERSION}); upgrade KamKatz to import it"
        )
    if version not in SUPPORTED_SCHEMA_VERSIONS:
        raise CanonicalSchemaError(f"{source}: unsupported schema_version {version}")
    manifest = document.get("manifest")
    if not isinstance(manifest, Mapping):
        raise CanonicalBundleError(f"{source}: bundle manifest is missing")
    if int(manifest.get("schema_version", version)) != version:
        raise CanonicalBundleError(f"{source}: manifest schema_version does not match the bundle")
    raw_sections = document.get("sections", {})
    if not isinstance(raw_sections, Mapping):
        raise CanonicalBundleError(f"{source}: sections must be a mapping")
    sections: dict[str, list[dict[str, Any]]] = {}
    for name, values in raw_sections.items():
        if name not in BUNDLE_SECTIONS:
            raise CanonicalBundleError(f"{source}: unknown canonical section {name!r}")
        if not isinstance(values, list) or any(not isinstance(item, Mapping) for item in values):
            raise CanonicalBundleError(f"{source}: section {name} must be a list of mappings")
        sections[name] = [dict(item) for item in values]
    entries = manifest.get("records")
    if not isinstance(entries, list):
        raise CanonicalBundleError(f"{source}: manifest records must be a list")
    for entry in entries:
        if not isinstance(entry, Mapping):
            raise CanonicalBundleError(f"{source}: manifest entries must be mappings")
        section = entry.get("section")
        index = entry.get("index")
        expected = entry.get("sha256")
        values = sections.get(section)
        if not isinstance(index, int) or values is None or not 0 <= index < len(values):
            raise CanonicalBundleError(f"{source}: manifest references missing {section}[{index}]")
        actual = _document_digest(values[index])
        if not expected or actual != expected:
            raise CanonicalIntegrityError(
                f"{source}: manifest mismatch for {section}[{index}]: "
                "the bundle was modified after export"
            )
    for name, values in sections.items():
        for item in values:
            _check_paths(item, name)
    return CanonicalBundle(
        schema_version=version,
        app_version=str(document.get("app_version") or ""),
        created_at=str(document.get("created_at") or ""),
        sections=sections,
        manifest=dict(manifest),
        source_path=str(source),
    )
