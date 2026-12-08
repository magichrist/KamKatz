"""Normalized recorder/VMS inventory models.

These are the value objects that cross the recorder-provider contract.  Nothing
here opens a socket, and no model has a field for a credential or a password:
management endpoints are recorded as redacted URLs, and authentication is
described by posture (required? which method?) rather than by secret material.

Every observation carries an ``observed_at`` timestamp and, where it supports a
claim, an ``evidence`` string.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .products import ProductKind, ProductProfile
from .roles import AssetRole

__all__ = [
    "AuthPosture",
    "CameraFlow",
    "Channel",
    "ExposedService",
    "ExternalDestination",
    "ManagementEndpoint",
    "ProductInfo",
    "RecorderInventory",
    "StateChangeResult",
    "StorageConfig",
    "TlsPosture",
    "UpdateLifecycle",
    "utc_now",
]


def utc_now() -> str:
    """Current UTC time as an ISO-8601 string (``Z`` suffix, second precision)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _text(value: Any, name: str, *, allow_empty: bool = True) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    if not allow_empty and not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


def _confidence(value: Any) -> float:
    number = float(value)
    if not 0.0 <= number <= 1.0:
        raise ValueError(f"confidence must be between 0 and 1, got {value!r}")
    return number


def _port(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535:
        raise ValueError(f"port must be an integer in 1..65535, got {value!r}")
    return value


# ------------------------------------------------------------------ endpoint


@dataclass(frozen=True, slots=True)
class ManagementEndpoint:
    """One management surface of a recorder/VMS (never carries credentials)."""

    scheme: str
    host: str
    port: int
    path: str = "/"
    service: str = ""
    tls: bool = False
    auth_required: bool | None = None
    evidence: str = ""
    observed_at: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        _text(self.scheme, "scheme", allow_empty=False)
        _text(self.host, "host", allow_empty=False)
        if "@" in self.host:
            raise ValueError("host must not carry userinfo; credentials have no field here")
        object.__setattr__(self, "port", _port(self.port))
        if not self.path.startswith("/"):
            object.__setattr__(self, "path", "/" + self.path)

    @property
    def redacted_url(self) -> str:
        """URL safe to log: no userinfo, query or fragment can leak a token."""
        path = self.path.split("?", 1)[0].split("#", 1)[0]
        return f"{self.scheme}://{self.host}:{self.port}{path}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
            "path": self.path,
            "service": self.service,
            "tls": self.tls,
            "auth_required": self.auth_required,
            "evidence": self.evidence,
            "observed_at": self.observed_at,
            "redacted_url": self.redacted_url,
        }


@dataclass(frozen=True, slots=True)
class ExposedService:
    """One network service exposed by the recorder/VMS."""

    port: int
    protocol: str = "tcp"
    service: str = ""
    product: str = ""
    version: str = ""
    evidence: str = ""
    observed_at: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        object.__setattr__(self, "port", _port(self.port))
        _text(self.protocol, "protocol", allow_empty=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "port": self.port,
            "protocol": self.protocol,
            "service": self.service,
            "product": self.product,
            "version": self.version,
            "evidence": self.evidence,
            "observed_at": self.observed_at,
        }


# ------------------------------------------------------------------ posture


@dataclass(frozen=True, slots=True)
class TlsPosture:
    """TLS configuration observed on the management surface."""

    enabled: bool = False
    min_version: str = ""
    certificate_subject: str = ""
    certificate_issuer: str = ""
    not_after: str = ""
    weak_protocols: tuple[str, ...] = ()
    verified: bool = False
    evidence: str = ""
    observed_at: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        object.__setattr__(self, "weak_protocols", tuple(str(p) for p in self.weak_protocols))

    @property
    def weak(self) -> bool:
        weak_versions = {"sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1"}
        return bool(self.weak_protocols) or self.min_version.strip().lower() in weak_versions

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "min_version": self.min_version,
            "certificate_subject": self.certificate_subject,
            "certificate_issuer": self.certificate_issuer,
            "not_after": self.not_after,
            "weak_protocols": list(self.weak_protocols),
            "weak": self.weak,
            "verified": self.verified,
            "evidence": self.evidence,
            "observed_at": self.observed_at,
        }


@dataclass(frozen=True, slots=True)
class AuthPosture:
    """Authentication characteristics - never credential values."""

    auth_required: bool | None = None
    methods: tuple[str, ...] = ()
    mfa: bool | None = None
    lockout: bool | None = None
    anonymous_access: bool | None = None
    evidence: str = ""
    observed_at: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        object.__setattr__(self, "methods", tuple(str(m) for m in self.methods))

    def to_dict(self) -> dict[str, Any]:
        return {
            "auth_required": self.auth_required,
            "methods": list(self.methods),
            "mfa": self.mfa,
            "lockout": self.lockout,
            "anonymous_access": self.anonymous_access,
            "evidence": self.evidence,
            "observed_at": self.observed_at,
        }


@dataclass(frozen=True, slots=True)
class UpdateLifecycle:
    """Where the product sits in its update/support lifecycle."""

    current_version: str = ""
    update_channel: str = ""
    auto_update: bool | None = None
    end_of_support: str = ""
    supported: bool | None = None
    last_checked: str = field(default_factory=utc_now)
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "current_version": self.current_version,
            "update_channel": self.update_channel,
            "auto_update": self.auto_update,
            "end_of_support": self.end_of_support,
            "supported": self.supported,
            "last_checked": self.last_checked,
            "evidence": self.evidence,
        }


# ------------------------------------------------------------------ storage


@dataclass(frozen=True, slots=True)
class StorageConfig:
    """Recording/storage configuration where it was safely readable."""

    total_gb: float | None = None
    used_gb: float | None = None
    retention_days: int | None = None
    recording_mode: str = ""
    disks: int | None = None
    raid_level: str = ""
    health: str = ""
    evidence: str = ""
    observed_at: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        for name in ("total_gb", "used_gb"):
            value = getattr(self, name)
            if value is not None and float(value) < 0:
                raise ValueError(f"{name} must be non-negative")
        if self.total_gb is not None and self.used_gb is not None and self.used_gb > self.total_gb:
            raise ValueError("used_gb cannot exceed total_gb")
        if self.retention_days is not None and self.retention_days < 0:
            raise ValueError("retention_days must be non-negative")

    @property
    def utilization(self) -> float | None:
        if not self.total_gb or self.used_gb is None:
            return None
        return round(self.used_gb / self.total_gb, 4)

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_gb": self.total_gb,
            "used_gb": self.used_gb,
            "utilization": self.utilization,
            "retention_days": self.retention_days,
            "recording_mode": self.recording_mode,
            "disks": self.disks,
            "raid_level": self.raid_level,
            "health": self.health,
            "evidence": self.evidence,
            "observed_at": self.observed_at,
        }


@dataclass(frozen=True, slots=True)
class ExternalDestination:
    """An outbound destination observed for the recorder/VMS.

    ``expected`` is set from the recorder's own configuration or the site's
    documented design.  Anything else is flagged as unexpected rather than
    silently accepted.
    """

    destination: str
    port: int | None = None
    protocol: str = ""
    purpose: str = ""
    expected: bool = True
    evidence: str = ""
    observed_at: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        _text(self.destination, "destination", allow_empty=False)
        if self.port is not None:
            object.__setattr__(self, "port", _port(self.port))

    @property
    def is_unexpected(self) -> bool:
        return not self.expected

    def to_dict(self) -> dict[str, Any]:
        return {
            "destination": self.destination,
            "port": self.port,
            "protocol": self.protocol,
            "purpose": self.purpose,
            "expected": self.expected,
            "unexpected": self.is_unexpected,
            "evidence": self.evidence,
            "observed_at": self.observed_at,
        }


# ------------------------------------------------------------------ channels


@dataclass(frozen=True, slots=True)
class Channel:
    """One recorder channel and, when evidenced, the camera behind it.

    A camera link is only accepted together with a mapping confidence and an
    evidence string; an unmapped channel stays ``camera_asset_id=None``.
    """

    index: int
    channel_id: str
    name: str = ""
    source_redacted: str = ""
    camera_asset_id: str | None = None
    enabled: bool = True
    recording_enabled: bool | None = None
    mapping_confidence: float = 0.0
    mapping_evidence: str = ""
    observed_at: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        if isinstance(self.index, bool) or not isinstance(self.index, int) or self.index < 0:
            raise ValueError("channel index must be a non-negative integer")
        _text(self.channel_id, "channel_id", allow_empty=False)
        object.__setattr__(self, "mapping_confidence", _confidence(self.mapping_confidence))
        if self.camera_asset_id is not None:
            _text(self.camera_asset_id, "camera_asset_id", allow_empty=False)
            if self.mapping_confidence <= 0.0:
                raise ValueError("a mapped camera requires a mapping confidence > 0")
            if not self.mapping_evidence.strip():
                raise ValueError("a mapped camera requires mapping evidence")

    @property
    def mapped(self) -> bool:
        return self.camera_asset_id is not None

    def to_dict(self) -> dict[str, Any]:
        return {
            "index": self.index,
            "channel_id": self.channel_id,
            "name": self.name,
            "source_redacted": self.source_redacted,
            "camera_asset_id": self.camera_asset_id,
            "enabled": self.enabled,
            "recording_enabled": self.recording_enabled,
            "mapping_confidence": self.mapping_confidence,
            "mapping_evidence": self.mapping_evidence,
            "observed_at": self.observed_at,
        }


@dataclass(frozen=True, slots=True)
class CameraFlow:
    """Observed camera-to-recorder media flow for one channel."""

    camera_asset_id: str
    recorder_asset_id: str
    channel_index: int | None = None
    stream_uri_redacted: str = ""
    direction: str = "camera-to-recorder"
    confidence: float = 0.0
    evidence: str = ""
    observed_at: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        _text(self.camera_asset_id, "camera_asset_id", allow_empty=False)
        _text(self.recorder_asset_id, "recorder_asset_id", allow_empty=False)
        object.__setattr__(self, "confidence", _confidence(self.confidence))
        if self.channel_index is not None and self.channel_index < 0:
            raise ValueError("channel_index must be non-negative")

    def to_dict(self) -> dict[str, Any]:
        return {
            "camera_asset_id": self.camera_asset_id,
            "recorder_asset_id": self.recorder_asset_id,
            "channel_index": self.channel_index,
            "stream_uri_redacted": self.stream_uri_redacted,
            "direction": self.direction,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "observed_at": self.observed_at,
        }


# ------------------------------------------------------------------ product


@dataclass(frozen=True, slots=True)
class ProductInfo:
    """What a provider reported about itself (version strings are exact)."""

    vendor: str
    product: str
    version: str
    firmware_version: str = ""
    hardware_version: str = ""
    kind: ProductKind | None = None
    evidence: str = ""
    observed_at: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        for name, value in (
            ("vendor", self.vendor),
            ("product", self.product),
            ("version", self.version),
        ):
            _text(value, name, allow_empty=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "vendor": self.vendor,
            "product": self.product,
            "version": self.version,
            "firmware_version": self.firmware_version,
            "hardware_version": self.hardware_version,
            "kind": self.kind.value if self.kind is not None else None,
            "evidence": self.evidence,
            "observed_at": self.observed_at,
        }


# ------------------------------------------------------------------ results


@dataclass(frozen=True, slots=True)
class StateChangeResult:
    """Outcome of one *approved* recorder state change."""

    action: str
    value: Any = None
    applied: bool = False
    readback: Any = None
    reason: str = ""
    evidence: str = ""
    observed_at: str = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        _text(self.action, "action", allow_empty=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "value": self.value,
            "applied": self.applied,
            "readback": self.readback,
            "reason": self.reason,
            "evidence": self.evidence,
            "observed_at": self.observed_at,
        }


# ------------------------------------------------------------------ inventory


@dataclass(frozen=True, slots=True)
class RecorderInventory:
    """One read-only inventory of a recorder, VMS or storage appliance."""

    asset_id: str
    host: str
    role: AssetRole
    product_profile: ProductProfile
    management_endpoints: tuple[ManagementEndpoint, ...] = ()
    exposed_services: tuple[ExposedService, ...] = ()
    channels: tuple[Channel, ...] = ()
    storage: StorageConfig | None = None
    auth_posture: AuthPosture = field(default_factory=AuthPosture)
    tls_posture: TlsPosture = field(default_factory=TlsPosture)
    update_lifecycle: UpdateLifecycle = field(default_factory=UpdateLifecycle)
    external_destinations: tuple[ExternalDestination, ...] = ()
    camera_flows: tuple[CameraFlow, ...] = ()
    inspected_at: str = field(default_factory=utc_now)
    read_only: bool = True
    evidence_refs: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _text(self.asset_id, "asset_id", allow_empty=False)
        _text(self.host, "host", allow_empty=False)
        if not isinstance(self.role, AssetRole):
            object.__setattr__(self, "role", AssetRole(self.role))
        if not isinstance(self.product_profile, ProductProfile):
            raise ValueError("product_profile must be a ProductProfile")
        for name in (
            "management_endpoints",
            "exposed_services",
            "channels",
            "external_destinations",
            "camera_flows",
            "evidence_refs",
            "warnings",
        ):
            value = getattr(self, name)
            object.__setattr__(self, name, tuple(value))
        if not isinstance(self.read_only, bool):
            raise ValueError("read_only must be a boolean")

    # -- derived views -------------------------------------------------------
    def channel_camera_map(self) -> dict[int, str | None]:
        return {channel.index: channel.camera_asset_id for channel in self.channels}

    def unexpected_destinations(self) -> tuple[ExternalDestination, ...]:
        return tuple(d for d in self.external_destinations if d.is_unexpected)

    def duplicate_destinations(self) -> tuple[str, ...]:
        seen: set[str] = set()
        duplicates: set[str] = set()
        for dest in self.external_destinations:
            key = f"{dest.destination}:{dest.port}" if dest.port is not None else dest.destination
            if key in seen:
                duplicates.add(key)
            seen.add(key)
        return tuple(sorted(duplicates))

    def to_dict(self) -> dict[str, Any]:
        return {
            "asset_id": self.asset_id,
            "host": self.host,
            "role": self.role.value,
            "product_profile": self.product_profile.to_dict(),
            "management_endpoints": [e.to_dict() for e in self.management_endpoints],
            "exposed_services": [s.to_dict() for s in self.exposed_services],
            "channels": [c.to_dict() for c in self.channels],
            "storage": self.storage.to_dict() if self.storage is not None else None,
            "auth_posture": self.auth_posture.to_dict(),
            "tls_posture": self.tls_posture.to_dict(),
            "update_lifecycle": self.update_lifecycle.to_dict(),
            "external_destinations": [d.to_dict() for d in self.external_destinations],
            "unexpected_destinations": [d.destination for d in self.unexpected_destinations()],
            "duplicate_destinations": list(self.duplicate_destinations()),
            "camera_flows": [f.to_dict() for f in self.camera_flows],
            "inspected_at": self.inspected_at,
            "read_only": self.read_only,
            "evidence_refs": list(self.evidence_refs),
            "warnings": list(self.warnings),
        }
