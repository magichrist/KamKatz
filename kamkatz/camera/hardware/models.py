"""Normalized hardware-control models shared by providers, operations and snapshots.

Nothing here talks to a device: these are the value objects that cross the
provider contract.  Capability *metadata* lives in
:mod:`kamkatz.camera.hardware.capabilities`; this module owns the operation
lifecycle vocabulary (risk, confirmation, request, outcome) plus the versioned
state snapshot a restore is driven from.

Secret values have no field in any model here.  Current/desired control values
are device state (an enum mode, a brightness number), never credentials.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

__all__ = [
    "DEFAULT_OPERATION_TIMEOUT",
    "MAX_OPERATION_TIMEOUT",
    "SNAPSHOT_SCHEMA_VERSION",
    "CapabilityError",
    "CapabilityNotFoundError",
    "ConfirmationClass",
    "ControlState",
    "EmergencyStopActive",
    "HardwareError",
    "OperationOutcome",
    "OperationRequest",
    "OperationResult",
    "OperationRisk",
    "ProviderError",
    "SnapshotError",
    "StateSnapshot",
    "UnsupportedOperationError",
    "ValidationResult",
    "utc_now",
]

#: Upper bound for one bounded device operation (seconds).
MAX_OPERATION_TIMEOUT = 60.0
#: Timeout used when the caller does not pick one.
DEFAULT_OPERATION_TIMEOUT = 10.0
#: Version of the snapshot JSON document written by this module.
SNAPSHOT_SCHEMA_VERSION = 1


def utc_now() -> str:
    """Current UTC time as an ISO-8601 string (``Z`` suffix, second precision)."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


# --------------------------------------------------------------------- errors


class HardwareError(Exception):
    """Base error for camera hardware discovery and control."""


class CapabilityError(HardwareError, ValueError):
    """A capability declaration is invalid or inconsistent."""


class CapabilityNotFoundError(CapabilityError, LookupError):
    """No capability is registered under the requested id."""


class UnsupportedOperationError(HardwareError):
    """A provider cannot perform the requested operation on this capability."""


class ProviderError(HardwareError):
    """A provider failed to talk to the device or parse its answer."""


class SnapshotError(HardwareError, ValueError):
    """A state snapshot is invalid, unreadable or cannot be restored."""


class EmergencyStopActive(HardwareError):
    """An operation was refused because the emergency stop is latched."""


# ----------------------------------------------------------------- enums


class ConfirmationClass(str, Enum):
    """How much operator confirmation an operation demands."""

    NONE = "none"
    IMPLICIT = "implicit"
    EXPLICIT = "explicit"
    DANGEROUS = "dangerous"

    @property
    def rank(self) -> int:
        return {"none": 0, "implicit": 1, "explicit": 2, "dangerous": 3}[self.value]


class OperationRisk(str, Enum):
    """Impact one operation can have on the device or its surroundings."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {"low": 0, "medium": 1, "high": 2, "critical": 3}[self.value]


class OperationOutcome(str, Enum):
    """Final classification of one control operation."""

    REJECTED = "rejected"
    ACCEPTED = "accepted"
    VERIFIED = "verified"
    UNVERIFIED = "unverified"
    FAILED = "failed"
    STOPPED = "stopped"

    @property
    def succeeded(self) -> bool:
        """Whether the operation reached the device and was not contradicted."""
        return self in (OperationOutcome.ACCEPTED, OperationOutcome.VERIFIED)


# ----------------------------------------------------------------- state


@dataclass(frozen=True, slots=True)
class ControlState:
    """One capability's observed value at one moment.

    ``readable=False`` means the device did not expose the value; ``value`` is
    then ``None`` and must never be interpreted as a real reading.
    """

    capability_id: str
    value: Any = None
    readable: bool = False
    observed_at: str = ""
    source: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.capability_id, str) or not self.capability_id.strip():
            raise ValueError("capability_id must be a non-empty string")
        if not isinstance(self.readable, bool):
            raise ValueError("readable must be a boolean")

    @classmethod
    def unknown(cls, capability_id: str, source: str = "") -> ControlState:
        """A state that was not readable (never a fabricated value)."""
        return cls(capability_id=capability_id, source=source)

    def to_dict(self) -> dict[str, Any]:
        return {
            "capability_id": self.capability_id,
            "value": self.value,
            "readable": self.readable,
            "observed_at": self.observed_at,
            "source": self.source,
        }


# ----------------------------------------------------------------- snapshot


@dataclass(frozen=True, slots=True)
class StateSnapshot:
    """A versioned point-in-time capture of readable control values.

    ``values`` maps canonical capability id to the observed value.  The
    document is deliberately plain JSON so an operator can inspect it before
    authorizing a restore.
    """

    asset_id: str
    created_at: str = field(default_factory=utc_now)
    provider: str = ""
    values: dict[str, Any] = field(default_factory=dict)
    evidence_refs: tuple[str, ...] = ()
    schema_version: int = SNAPSHOT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not isinstance(self.asset_id, str) or not self.asset_id.strip():
            raise ValueError("asset_id must be a non-empty string")
        if isinstance(self.schema_version, bool) or not isinstance(self.schema_version, int):
            raise ValueError("schema_version must be an integer")
        if self.schema_version < 1:
            raise ValueError("schema_version must be >= 1")
        if not isinstance(self.values, dict):
            raise ValueError("values must be a dict")
        if not isinstance(self.evidence_refs, tuple):
            object.__setattr__(self, "evidence_refs", tuple(self.evidence_refs))

    def to_dict(self) -> dict[str, Any]:
        """JSON-ready document, stable enough to diff between two captures."""
        return {
            "schema_version": self.schema_version,
            "asset_id": self.asset_id,
            "created_at": self.created_at,
            "provider": self.provider,
            "values": dict(self.values),
            "evidence_refs": list(self.evidence_refs),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StateSnapshot:
        """Parse and validate a snapshot document.

        An unknown ``schema_version`` is rejected explicitly instead of being
        interpreted with today's rules.
        """
        if not isinstance(data, Mapping):
            raise SnapshotError("snapshot document must be a mapping")
        version = data.get("schema_version")
        if version != SNAPSHOT_SCHEMA_VERSION:
            raise SnapshotError(
                f"unsupported snapshot schema_version {version!r}; "
                f"this build understands {SNAPSHOT_SCHEMA_VERSION}"
            )
        asset_id = data.get("asset_id")
        if not isinstance(asset_id, str) or not asset_id.strip():
            raise SnapshotError("snapshot asset_id must be a non-empty string")
        values = data.get("values")
        if not isinstance(values, Mapping):
            raise SnapshotError("snapshot values must be a mapping")
        refs = data.get("evidence_refs") or ()
        if not isinstance(refs, (list, tuple)):
            raise SnapshotError("snapshot evidence_refs must be a list")
        created_at = data.get("created_at") or utc_now()
        provider = data.get("provider") or ""
        if not isinstance(created_at, str) or not isinstance(provider, str):
            raise SnapshotError("snapshot created_at/provider must be strings")
        return cls(
            asset_id=asset_id,
            created_at=created_at,
            provider=provider,
            values=dict(values),
            evidence_refs=tuple(str(ref) for ref in refs),
            schema_version=SNAPSHOT_SCHEMA_VERSION,
        )


# ----------------------------------------------------------------- operation


@dataclass(frozen=True, slots=True)
class OperationRequest:
    """One operator request to read or change a capability.

    ``timeout`` is always bounded: there is no "run forever" option, and
    ``confirm`` must be true before a write is executed.
    """

    capability_id: str
    value: Any = None
    confirm: bool = False
    timeout: float = DEFAULT_OPERATION_TIMEOUT
    operator: str = ""
    reason: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.capability_id, str) or not self.capability_id.strip():
            raise ValueError("capability_id must be a non-empty string")
        if not isinstance(self.confirm, bool):
            raise ValueError("confirm must be a boolean")
        if isinstance(self.timeout, bool) or not isinstance(self.timeout, (int, float)):
            raise ValueError("timeout must be a number")
        timeout = float(self.timeout)
        if not math.isfinite(timeout) or timeout <= 0 or timeout > MAX_OPERATION_TIMEOUT:
            raise ValueError(
                f"timeout must be in (0, {MAX_OPERATION_TIMEOUT}] seconds, got {self.timeout!r}"
            )
        object.__setattr__(self, "timeout", timeout)
        if not isinstance(self.operator, str):
            raise ValueError("operator must be a string")

    @property
    def is_write(self) -> bool:
        """A request that carries a value targets writable state."""
        return self.value is not None


@dataclass(frozen=True, slots=True)
class ValidationResult:
    """Provider-level verdict on one request (capability support + range)."""

    allowed: bool
    reason: str = ""
    normalized_value: Any = None

    def __post_init__(self) -> None:
        if not isinstance(self.allowed, bool):
            raise ValueError("allowed must be a boolean")

    @classmethod
    def reject(cls, reason: str) -> ValidationResult:
        return cls(allowed=False, reason=reason)


@dataclass(frozen=True, slots=True)
class OperationResult:
    """Evidence-bearing result of one operation, accepted or not."""

    outcome: OperationOutcome
    capability_id: str
    provider: str = ""
    requested_value: Any = None
    before: ControlState | None = None
    after: ControlState | None = None
    readback: Any = None
    audit_id: str = ""
    operation_id: str = ""
    duration_seconds: float = 0.0
    reason: str = ""
    preview: str = ""
    evidence_refs: tuple[str, ...] = ()
    restore_offer: StateSnapshot | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.outcome, OperationOutcome):
            object.__setattr__(self, "outcome", OperationOutcome(self.outcome))
        if not isinstance(self.capability_id, str) or not self.capability_id.strip():
            raise ValueError("capability_id must be a non-empty string")

    @property
    def ok(self) -> bool:
        """Whether the device accepted the operation (verified or not)."""
        return self.outcome.succeeded

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome.value,
            "capability_id": self.capability_id,
            "provider": self.provider,
            "requested_value": self.requested_value,
            "before": self.before.to_dict() if self.before is not None else None,
            "after": self.after.to_dict() if self.after is not None else None,
            "readback": self.readback,
            "audit_id": self.audit_id,
            "operation_id": self.operation_id,
            "duration_seconds": round(self.duration_seconds, 3),
            "reason": self.reason,
            "preview": self.preview,
            "evidence_refs": list(self.evidence_refs),
            "restore_offer": (
                self.restore_offer.to_dict() if self.restore_offer is not None else None
            ),
        }
