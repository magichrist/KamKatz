"""Normalized hardware capability model and evidence-aware registry.

A camera *advertising* a feature does not prove KAMKATZ can control it.  Each
:class:`Capability` therefore keeps discovery status, readability and
writability as independent facts, and :class:`CapabilityRegistry` merges
declarations from several providers without ever promoting ``ADVERTISED`` to
``VERIFIED`` unless the incoming declaration brings genuinely new evidence.

IR illumination, the IR-cut filter and day/night mode are always three
distinct capabilities with fixed canonical ids: the IR LED being on is never
inferred from the IR-cut filter moving.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import Enum
from typing import Any

from .models import CapabilityError, CapabilityNotFoundError, ConfirmationClass, OperationRisk

__all__ = [
    "CANONICAL_CAPABILITY_IDS",
    "CAPABILITY_DAY_NIGHT",
    "CAPABILITY_IR_CUT",
    "CAPABILITY_IR_ILLUMINATOR",
    "Capability",
    "CapabilityCategory",
    "CapabilityConflict",
    "CapabilityRegistry",
    "DiscoveryStatus",
    "ValueRange",
]

# ------------------------------------------------------------------ taxonomy


class CapabilityCategory(str, Enum):
    """Hardware groups KAMKATZ models, mirroring the blueprint table."""

    DEVICE_INFORMATION = "device-information"
    MEDIA = "media"
    SNAPSHOT = "snapshot"
    PTZ = "ptz"
    PRESET = "preset"
    IR_ILLUMINATOR = "ir-illuminator"
    IR_CUT = "ir-cut"
    DAY_NIGHT = "day-night"
    IMAGING = "imaging"
    FOCUS_ZOOM = "focus-zoom"
    WHITE_LIGHT = "white-light"
    WIPER = "wiper"
    HEATER = "heater"
    FAN = "fan"
    AUDIO = "audio"
    ALARM_IO = "alarm-io"
    EVENTS = "events"
    ANALYTICS = "analytics"
    RECORDING_STORAGE = "recording-storage"
    STORAGE = "storage"
    FIRMWARE = "firmware"
    REBOOT_RESET = "reboot-reset"


class DiscoveryStatus(str, Enum):
    """How strong the evidence for a declared capability is.

    ``DISCOVERED`` is the plan-level synonym for a capability the device
    advertised (``ADVERTISED`` is kept for existing callers), and ``FAILED``
    records a probe that errored.  Readability and writability are independent
    booleans on :class:`Capability`, not statuses, because a device can expose a
    value without advertising the feature and vice versa.
    """

    ADVERTISED = "advertised"
    DISCOVERED = "discovered"
    OBSERVED = "observed"
    VERIFIED = "verified"
    UNSUPPORTED = "unsupported"
    FAILED = "failed"
    UNKNOWN = "unknown"

    @property
    def evidence_rank(self) -> int:
        """Monotone evidence ladder; unknown/unsupported/failed sit at zero."""
        return {
            "unknown": 0,
            "unsupported": 0,
            "failed": 0,
            "advertised": 1,
            "discovered": 1,
            "observed": 2,
            "verified": 3,
        }[self.value]


# Fixed ids for the three capabilities that must never be conflated.
CAPABILITY_IR_ILLUMINATOR = "ir-illuminator"
CAPABILITY_IR_CUT = "ir-cut-filter"
CAPABILITY_DAY_NIGHT = "day-night-mode"

#: Categories whose capability id is fixed by the model.
SINGLETON_CATEGORY_IDS: dict[CapabilityCategory, str] = {
    CapabilityCategory.IR_ILLUMINATOR: CAPABILITY_IR_ILLUMINATOR,
    CapabilityCategory.IR_CUT: CAPABILITY_IR_CUT,
    CapabilityCategory.DAY_NIGHT: CAPABILITY_DAY_NIGHT,
}

#: The canonical ids of the singleton capabilities, mapped to their category.
CANONICAL_CAPABILITY_IDS: dict[str, CapabilityCategory] = {
    capability_id: category for category, capability_id in SINGLETON_CATEGORY_IDS.items()
}


# ------------------------------------------------------------------ value range


@dataclass(frozen=True, slots=True)
class ValueRange:
    """Supported values for one capability: a numeric interval or an enum.

    ``enum_values`` takes precedence when both forms are present.  ``None``
    bounds mean "the device did not state one" - never "unbounded".
    """

    minimum: float | None = None
    maximum: float | None = None
    step: float | None = None
    enum_values: tuple[str, ...] = ()
    units: str = ""

    def __post_init__(self) -> None:
        for label in ("minimum", "maximum", "step"):
            value = getattr(self, label)
            if value is not None and (isinstance(value, bool) or not isinstance(value, (int, float))):
                raise ValueError(f"{label} must be a number or None")
        if self.minimum is not None and self.maximum is not None and self.minimum > self.maximum:
            raise ValueError("minimum must not exceed maximum")
        if self.step is not None and self.step <= 0:
            raise ValueError("step must be positive")
        if not isinstance(self.enum_values, tuple):
            object.__setattr__(self, "enum_values", tuple(self.enum_values))

    @property
    def is_enum(self) -> bool:
        """Whether the supported set is a fixed list of named values."""
        return bool(self.enum_values)

    def contains(self, value: Any) -> bool:
        """Whether ``value`` is inside the supported set.

        A range with neither bounds nor enums cannot prove support, so it
        returns ``False`` - validation stays fail-closed.
        """
        if self.is_enum:
            return str(value) in self.enum_values
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return False
        if self.minimum is None and self.maximum is None:
            return False
        if self.minimum is not None and value < self.minimum:
            return False
        if self.maximum is not None and value > self.maximum:
            return False
        if self.step is not None and self.minimum is not None:
            offset = (float(value) - float(self.minimum)) / self.step
            return abs(offset - round(offset)) < 1e-6
        return True

    def describe(self) -> str:
        """Compact human rendering for previews and error messages."""
        if self.is_enum:
            return "one of: " + ", ".join(self.enum_values)
        minimum = "-inf" if self.minimum is None else f"{self.minimum:g}"
        maximum = "inf" if self.maximum is None else f"{self.maximum:g}"
        text = f"{minimum}..{maximum}"
        if self.step is not None:
            text += f" step {self.step:g}"
        if self.units:
            text += f" {self.units}"
        return text


# ------------------------------------------------------------------ capability


@dataclass(frozen=True, slots=True)
class Capability:
    """One hardware feature as declared by one provider.

    The booleans are deliberately independent of ``discovery_status``: a
    device can advertise a control that is neither readable nor writable by
    KAMKATZ, or expose a readable value for a feature it does not advertise.
    """

    capability_id: str
    name: str
    category: CapabilityCategory
    provider: str = ""
    protocol_version: str = ""
    discovery_status: DiscoveryStatus = DiscoveryStatus.UNKNOWN
    readable: bool = False
    writable: bool = False
    current_value: Any = None
    current_value_at: str = ""
    value_range: ValueRange | None = None
    evidence_refs: tuple[str, ...] = ()
    confidence: float = 0.0
    risk: OperationRisk = OperationRisk.LOW
    confirmation_class: ConfirmationClass = ConfirmationClass.NONE

    def __post_init__(self) -> None:
        if not isinstance(self.capability_id, str) or not self.capability_id.strip():
            raise CapabilityError("capability_id must be a non-empty string")
        if not isinstance(self.name, str) or not self.name.strip():
            raise CapabilityError("capability name must be a non-empty string")
        if not isinstance(self.category, CapabilityCategory):
            object.__setattr__(self, "category", CapabilityCategory(self.category))
        if not isinstance(self.discovery_status, DiscoveryStatus):
            object.__setattr__(self, "discovery_status", DiscoveryStatus(self.discovery_status))
        if not isinstance(self.risk, OperationRisk):
            object.__setattr__(self, "risk", OperationRisk(self.risk))
        if not isinstance(self.confirmation_class, ConfirmationClass):
            object.__setattr__(
                self, "confirmation_class", ConfirmationClass(self.confirmation_class)
            )
        if not isinstance(self.evidence_refs, tuple):
            object.__setattr__(self, "evidence_refs", tuple(self.evidence_refs))
        if not 0.0 <= float(self.confidence) <= 1.0:
            raise CapabilityError("confidence must be between 0 and 1")
        if self.writable and not self.readable and self.discovery_status is DiscoveryStatus.VERIFIED:
            raise CapabilityError("a VERIFIED capability must be readable")
        expected = SINGLETON_CATEGORY_IDS.get(self.category)
        if expected is not None and self.capability_id != expected:
            raise CapabilityError(
                f"{self.category.value} must use canonical id {expected!r}, "
                f"not {self.capability_id!r}"
            )
        canonical_category = CANONICAL_CAPABILITY_IDS.get(self.capability_id)
        if canonical_category is not None and canonical_category is not self.category:
            raise CapabilityError(
                f"id {self.capability_id!r} belongs to {canonical_category.value}, "
                f"not {self.category.value}"
            )

    @property
    def supported(self) -> bool:
        """Whether evidence says the feature exists and is usable.

        A probe that failed (``FAILED``) is not support: operations against it
        fail closed until a later discovery brings readable evidence.
        """
        return self.discovery_status not in (
            DiscoveryStatus.UNSUPPORTED,
            DiscoveryStatus.FAILED,
        )

    @property
    def state(self) -> str:
        """Best single-word summary in the plan's capability-state vocabulary.

        It is a *reporting* view only: ``readable``/``writable`` remain the
        authoritative independent facts.
        """
        if self.discovery_status is DiscoveryStatus.UNSUPPORTED:
            return "unsupported"
        if self.discovery_status is DiscoveryStatus.FAILED:
            return "failed"
        if self.discovery_status is DiscoveryStatus.VERIFIED:
            return "verified"
        if self.writable:
            return "writable"
        if self.readable:
            return "readable"
        if self.discovery_status in (
            DiscoveryStatus.DISCOVERED,
            DiscoveryStatus.ADVERTISED,
            DiscoveryStatus.OBSERVED,
        ):
            return "discovered"
        return "unknown"

    def with_state(self, value: Any, observed_at: str) -> Capability:
        """A copy carrying a freshly observed value (status is not promoted)."""
        return replace(
            self,
            current_value=value,
            current_value_at=observed_at,
            readable=True,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "capability_id": self.capability_id,
            "name": self.name,
            "category": self.category.value,
            "provider": self.provider,
            "protocol_version": self.protocol_version,
            "discovery_status": self.discovery_status.value,
            "readable": self.readable,
            "writable": self.writable,
            "current_value": self.current_value,
            "current_value_at": self.current_value_at,
            "value_range": (
                {
                    "minimum": self.value_range.minimum,
                    "maximum": self.value_range.maximum,
                    "step": self.value_range.step,
                    "enum_values": list(self.value_range.enum_values),
                    "units": self.value_range.units,
                }
                if self.value_range is not None
                else None
            ),
            "evidence_refs": list(self.evidence_refs),
            "confidence": self.confidence,
            "risk": self.risk.value,
            "confirmation_class": self.confirmation_class.value,
        }


@dataclass(frozen=True, slots=True)
class CapabilityConflict:
    """Two providers disagreed about one field of one capability."""

    capability_id: str
    field: str
    existing: str
    incoming: str
    provider: str = ""

    def describe(self) -> str:
        return (
            f"{self.capability_id}.{self.field}: kept {self.existing!r}, "
            f"ignored {self.incoming!r} from {self.provider or 'unknown provider'}"
        )


# ------------------------------------------------------------------ registry


@dataclass(slots=True)
class CapabilityRegistry:
    """Per-asset capability inventory with evidence-aware merging.

    Registration is idempotent: the same capability declared twice merges into
    one record.  Conflicts are kept (never silently dropped) so a report can
    explain why the registry believes one provider over another.
    """

    _capabilities: dict[str, Capability] = field(default_factory=dict)
    _conflicts: list[CapabilityConflict] = field(default_factory=list)

    def register(self, capability: Capability) -> Capability:
        """Merge ``capability`` into the inventory and return the stored record."""
        if not isinstance(capability, Capability):
            raise CapabilityError("only Capability values can be registered")
        existing = self._capabilities.get(capability.capability_id)
        if existing is None:
            self._capabilities[capability.capability_id] = capability
            return capability
        merged = self._merge(existing, capability)
        self._capabilities[capability.capability_id] = merged
        return merged

    def register_all(self, capabilities: list[Capability] | tuple[Capability, ...]) -> list[Capability]:
        """Merge several declarations in order."""
        return [self.register(capability) for capability in capabilities]

    def get(self, capability_id: str) -> Capability | None:
        """Look up one capability by canonical id."""
        return self._capabilities.get(capability_id)

    def require(self, capability_id: str) -> Capability:
        """Like :meth:`get` but raises when the control is unknown."""
        capability = self._capabilities.get(capability_id)
        if capability is None:
            raise CapabilityNotFoundError(f"unknown capability: {capability_id!r}")
        return capability

    def by_category(self, category: CapabilityCategory) -> list[Capability]:
        """Every capability in one hardware group, sorted by id."""
        wanted = category if isinstance(category, CapabilityCategory) else CapabilityCategory(category)
        return sorted(
            (cap for cap in self._capabilities.values() if cap.category is wanted),
            key=lambda cap: cap.capability_id,
        )

    def all(self) -> list[Capability]:
        """Every capability, sorted by id for deterministic output."""
        return sorted(self._capabilities.values(), key=lambda cap: cap.capability_id)

    def readable(self) -> list[Capability]:
        return [cap for cap in self.all() if cap.readable]

    def writable(self) -> list[Capability]:
        return [cap for cap in self.all() if cap.writable]

    @property
    def conflicts(self) -> tuple[CapabilityConflict, ...]:
        return tuple(self._conflicts)

    def __len__(self) -> int:
        return len(self._capabilities)

    def __contains__(self, capability_id: object) -> bool:
        return capability_id in self._capabilities

    # -- merge internals -----------------------------------------------------

    def _conflict(
        self,
        capability_id: str,
        field_name: str,
        existing: Any,
        incoming: Any,
        provider: str,
    ) -> None:
        self._conflicts.append(
            CapabilityConflict(
                capability_id=capability_id,
                field=field_name,
                existing=str(existing),
                incoming=str(incoming),
                provider=provider,
            )
        )

    def _merge(self, existing: Capability, incoming: Capability) -> Capability:
        new_evidence = tuple(
            ref for ref in incoming.evidence_refs if ref not in existing.evidence_refs
        )
        status = self._merge_status(existing, incoming, has_new_evidence=bool(new_evidence))
        supported = status not in (DiscoveryStatus.UNSUPPORTED, DiscoveryStatus.FAILED)
        readable = (existing.readable or incoming.readable) and supported
        writable = (existing.writable or incoming.writable) and supported

        current_value = existing.current_value
        current_value_at = existing.current_value_at
        if incoming.readable and incoming.current_value is not None:
            if not existing.current_value_at or (
                incoming.current_value_at and incoming.current_value_at > existing.current_value_at
            ):
                current_value = incoming.current_value
                current_value_at = incoming.current_value_at
            elif (
                incoming.current_value_at == existing.current_value_at
                and incoming.current_value != existing.current_value
            ):
                self._conflict(
                    existing.capability_id,
                    "current_value",
                    existing.current_value,
                    incoming.current_value,
                    incoming.provider,
                )

        merged = replace(
            existing,
            discovery_status=status,
            readable=readable,
            writable=writable,
            current_value=current_value,
            current_value_at=current_value_at,
            value_range=self._merge_range(existing, incoming),
            evidence_refs=existing.evidence_refs
            + tuple(ref for ref in new_evidence),
            confidence=max(existing.confidence, incoming.confidence),
            risk=(
                incoming.risk
                if incoming.risk.rank > existing.risk.rank
                else existing.risk
            ),
            confirmation_class=(
                incoming.confirmation_class
                if incoming.confirmation_class.rank > existing.confirmation_class.rank
                else existing.confirmation_class
            ),
        )
        return merged

    def _merge_status(
        self, existing: Capability, incoming: Capability, *, has_new_evidence: bool
    ) -> DiscoveryStatus:
        current = existing.discovery_status
        candidate = incoming.discovery_status
        if candidate is DiscoveryStatus.UNSUPPORTED:
            if current in (
                DiscoveryStatus.ADVERTISED,
                DiscoveryStatus.OBSERVED,
                DiscoveryStatus.VERIFIED,
            ):
                # Contradicting evidence is recorded, not averaged away.
                self._conflict(
                    existing.capability_id,
                    "discovery_status",
                    current.value,
                    candidate.value,
                    incoming.provider,
                )
                return current
            return DiscoveryStatus.UNSUPPORTED if has_new_evidence else current
        if current is DiscoveryStatus.UNSUPPORTED:
            return candidate if has_new_evidence else current
        if candidate is DiscoveryStatus.FAILED:
            # A later probe that errored never erases earlier positive evidence,
            # but it is recorded when it is all we have.
            if current in (DiscoveryStatus.UNKNOWN, DiscoveryStatus.FAILED):
                return DiscoveryStatus.FAILED if has_new_evidence else current
            return current
        if candidate.evidence_rank > current.evidence_rank:
            # Promotion requires new evidence: a repeated advertisement is not proof.
            return candidate if has_new_evidence else current
        return current

    def _merge_range(self, existing: Capability, incoming: Capability) -> ValueRange | None:
        current = existing.value_range
        candidate = incoming.value_range
        if current is None:
            return candidate
        if candidate is None:
            return current
        if current.is_enum and candidate.is_enum and current.enum_values != candidate.enum_values:
            self._conflict(
                existing.capability_id,
                "value_range.enum_values",
                ",".join(current.enum_values),
                ",".join(candidate.enum_values),
                incoming.provider,
            )
            return current
        for label in ("minimum", "maximum", "step"):
            mine = getattr(current, label)
            theirs = getattr(candidate, label)
            if mine is not None and theirs is not None and mine != theirs:
                self._conflict(
                    existing.capability_id, f"value_range.{label}", mine, theirs, incoming.provider
                )
        return ValueRange(
            minimum=current.minimum if current.minimum is not None else candidate.minimum,
            maximum=current.maximum if current.maximum is not None else candidate.maximum,
            step=current.step if current.step is not None else candidate.step,
            enum_values=current.enum_values or candidate.enum_values,
            units=current.units or candidate.units,
        )
