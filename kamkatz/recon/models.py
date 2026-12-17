"""Canonical reconnaissance data models.

Describe the recon subsystem's own canonical view of a device: assets, services,
observations, capabilities, relationships and evidence.

These models live separately from :mod:`kamkatz.core.models`, which describes
the scan/assessment view.  Nothing in this module resolves a hostname, opens a
socket or touches the network; it is import-safe and deterministic.

Every model is a :func:`dataclass` with ``slots=True`` so instances are compact
and accidental attribute creation is rejected at runtime.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields, is_dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any


def _now() -> datetime:
    """Current UTC timestamp, injectable for deterministic tests."""
    return datetime.now(timezone.utc)


def _serialize(value: Any) -> Any:
    """Turn a model instance (or nested structure) into JSON-safe primitives.

    Enums become their string value, datetimes become ISO-8601 strings and
    nested dataclasses/lists/mappings are recursed.  Nothing else is touched.
    """
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, list):
        return [_serialize(item) for item in value]
    if isinstance(value, dict):
        return {key: _serialize(item) for key, item in value.items()}
    if is_dataclass(value) and not isinstance(value, type):
        return {field_.name: _serialize(getattr(value, field_.name)) for field_ in fields(value)}
    return value


# --------------------------------------------------------------------------- asset status


class AssetStatus(str, Enum):
    """Lifecycle status of a discovered asset."""

    NEW = "new"
    KNOWN = "known"
    CHANGED = "changed"
    MOVED = "moved"
    RETIRED = "retired"
    UNKNOWN = "unknown"


# --------------------------------------------------------------------------- service


class ServiceState(str, Enum):
    """Probe state of a single service endpoint."""

    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"
    UNKNOWN_PROTOCOL = "unknown-protocol"
    TIMEOUT = "timeout"
    UNREACHABLE = "unreachable"
    NOT_TESTED = "not-tested"


@dataclass(slots=True)
class Service:
    """A single service endpoint on a host.

    ``service_id`` is scoped to one recon run; ``evidence_refs`` points into the
    :class:`~kamkatz.recon.evidence_store.EvidenceStore`.
    """

    service_id: str
    host: str
    port: int
    protocol: str = "tcp"
    transport: str = "tcp"
    state: ServiceState = ServiceState.NOT_TESTED
    banner: str = ""
    service_name: str = ""
    version: str = ""
    product: str = ""
    confidence: float = 0.0
    evidence_refs: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


# --------------------------------------------------------------------------- observation


@dataclass(slots=True)
class Observation:
    """One bounded observation produced by a pipeline stage.

    ``request_metadata`` carries only request-side context with secrets redacted;
    secret values themselves are never stored here (see
    :class:`~kamkatz.scope.models.CredentialRef`).
    """

    observation_id: str
    run_id: str
    asset_id: str
    protocol: str
    source_module: str
    probe_id: str
    source: str = ""
    destination: str = ""
    timestamp: datetime = field(default_factory=_now)
    duration: float = 0.0
    transport: str = ""
    request_metadata: dict[str, Any] = field(default_factory=dict)
    response_status: int | None = None
    response_fault: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)
    scope_decision_ref: str | None = None
    confidence: float = 0.0
    evidence_quality: str = ""
    data_set_version: str = ""

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


# --------------------------------------------------------------------------- capability


class CapabilityType(str, Enum):
    """Functional capability a device may expose."""

    MEDIA = "media"
    PTZ = "ptz"
    AUDIO = "audio"
    EVENTS = "events"
    ANALYTICS = "analytics"
    RECORDING = "recording"
    STORAGE = "storage"
    IO = "io"
    UPDATE = "update"
    CLOUD = "cloud"
    MANAGEMENT = "management"


class CapabilityState(str, Enum):
    """Confidence-backed state of a capability."""

    OBSERVED = "observed"
    NOT_OBSERVED = "not-observed"
    UNSUPPORTED = "unsupported"
    UNKNOWN = "unknown"
    NOT_TESTED = "not-tested"


@dataclass(slots=True)
class Capability:
    """A functional capability of one asset."""

    capability_id: str
    asset_id: str
    capability_type: CapabilityType
    state: CapabilityState = CapabilityState.NOT_TESTED
    evidence: str = ""
    confidence: float = 0.0
    evidence_refs: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


# --------------------------------------------------------------------------- relationship


class RelationshipType(str, Enum):
    """How two assets relate to each other."""

    CAMERA_TO_NVR = "camera-to-nvr"
    ENCODER_TO_CAMERA = "encoder-to-camera"
    VMS_TO_RECORDER = "vms-to-recorder"
    NVR_TO_CAMERA = "nvr-to-camera"
    PEER = "peer"
    UNKNOWN = "unknown"


@dataclass(slots=True)
class Relationship:
    """A directed link between two assets."""

    relationship_id: str
    source_asset_id: str
    target_asset_id: str
    relationship_type: RelationshipType = RelationshipType.UNKNOWN
    evidence: str = ""
    confidence: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


# --------------------------------------------------------------------------- evidence


@dataclass(slots=True)
class Evidence:
    """One immutable evidence record for a check against a target.

    ``secret_reference`` is a pointer into a credential store, never the secret
    itself.
    """

    evidence_id: str
    run_id: str
    asset_id: str
    check_id: str = ""
    source_module: str = ""
    target_id: str = ""
    sha256: str = ""
    timestamp: datetime = field(default_factory=_now)
    redaction_state: str = "redacted"
    retention_metadata: dict[str, Any] = field(default_factory=dict)
    secret_reference: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


# --------------------------------------------------------------------------- scope decision


@dataclass(slots=True)
class ScopeDecision:
    """One authorization decision; observations link back via scope_decision_ref."""

    decision_id: str
    scope_id: str
    target: str
    action_class: str
    allowed: bool
    reason: str
    port: int | None = None
    protocol: str | None = None
    timestamp: datetime = field(default_factory=_now)

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))


# --------------------------------------------------------------------------- asset


class DeviceRole(str, Enum):
    """Device role assigned by the classifier; unknown is a valid outcome."""

    CAMERA = "camera"
    PTZ = "ptz"
    ENCODER = "encoder"
    DVR = "dvr"
    NVR = "nvr"
    VMS = "vms"
    INTERCOM = "intercom"
    GATEWAY = "gateway"
    UNKNOWN = "unknown"


@dataclass(slots=True)
class Asset:
    """Everything the recon subsystem knows about one device.

    ``vendor_hypotheses``/``oem_hypotheses`` are ordered most-likely first.  The
    ``role``/``confidence`` pair comes from :class:`~.role_classifier.DeviceRoleClassifier`.
    """

    asset_id: str
    host: str
    mac: str = ""
    ip: str = ""
    interfaces: list[str] = field(default_factory=list)
    role: DeviceRole = DeviceRole.UNKNOWN
    confidence: float = 0.0
    first_seen: datetime = field(default_factory=_now)
    last_seen: datetime = field(default_factory=_now)
    status: AssetStatus = AssetStatus.NEW
    vendor_hypotheses: list[str] = field(default_factory=list)
    oem_hypotheses: list[str] = field(default_factory=list)
    model: str = ""
    firmware: str = ""
    soc_family: str = ""
    embedded_stack: str = ""
    services: list[Service] = field(default_factory=list)
    capabilities: list[Capability] = field(default_factory=list)
    relationships: list[Relationship] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)
    scope_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return _serialize(asdict(self))
