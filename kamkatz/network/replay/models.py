"""Typed models for the replay laboratory.

The four replay modes stay strictly separate: OFFLINE analysis never
transmits, MEDIA reconstruction belongs to the media pipeline, SEMANTIC replay
speaks typed transactions to an approved simulator/test target, and
RAW_NETWORK transmit is an isolated-lab feature that is disabled by default.

Everything here is import-safe and I/O-free.  Values are validated at
construction so an invalid lab profile, budget or job record can never reach a
transmit backend or be persisted.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any

__all__ = [
    "LAB_PROFILE_SCHEMA_VERSION",
    "MEDIA_REPLAY_MODULE",
    "REPLAY_SCHEMA_VERSION",
    "REPLAY_TRANSITIONS",
    "InterfaceExpectation",
    "LabProfile",
    "ReplayBackendError",
    "ReplayBudgets",
    "ReplayConfirmationError",
    "ReplayDirection",
    "ReplayError",
    "ReplayEvidenceError",
    "ReplayJob",
    "ReplayJobError",
    "ReplayMetrics",
    "ReplayMode",
    "ReplayProfileError",
    "ReplayState",
    "ReplayTransition",
    "ReplayValidationError",
    "TopologyExpectation",
    "can_transition",
    "utc_now",
]

#: Version of the persisted documents written by this package.
REPLAY_SCHEMA_VERSION = "1.0"
#: Version of the lab-profile document.
LAB_PROFILE_SCHEMA_VERSION = "1.0"
#: Media reconstruction replay is owned by the camera media subsystem; the
#: replay laboratory only records the mode and points at it.
MEDIA_REPLAY_MODULE = "kamkatz.camera.media"

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_SHA256_HEX_LENGTH = 64
_HEX = frozenset("0123456789abcdef")


class ReplayError(Exception):
    """Base error for replay planning, preflight, execution and evidence."""


class ReplayValidationError(ReplayError, ValueError):
    """A replay parameter, budget or document is structurally invalid."""


class ReplayProfileError(ReplayError, ValueError):
    """A lab profile is missing, malformed or internally inconsistent."""


class ReplayConfirmationError(ReplayError):
    """The operator confirmations required before transmission are absent."""


class ReplayBackendError(ReplayError):
    """A transmit backend is unavailable, failed or could not be closed."""


class ReplayEvidenceError(ReplayError):
    """Receiver/application evidence is absent or does not support a claim."""


class ReplayJobError(ReplayError):
    """A replay job record is invalid or the requested transition is illegal."""


class ReplayMode(str, Enum):
    """The four replay capabilities; only RAW_NETWORK ever transmits."""

    OFFLINE = "offline"
    MEDIA = "media"
    SEMANTIC = "semantic"
    RAW_NETWORK = "raw-network"

    @property
    def transmits(self) -> bool:
        """Only raw network replay transmits packets."""
        return self is ReplayMode.RAW_NETWORK


class ReplayState(str, Enum):
    """Result states for a raw-network replay job (blueprint 06 section 6.5)."""

    PREFLIGHT_REJECTED = "preflight_rejected"
    READY_FOR_OPERATOR_CONFIRMATION = "ready_for_operator_confirmation"
    RUNNING = "running"
    STOPPED_BY_OPERATOR = "stopped_by_operator"
    STOPPED_BY_BUDGET = "stopped_by_budget"
    STOPPED_BY_TOPOLOGY_CHANGE = "stopped_by_topology_change"
    TRANSMISSION_COMPLETE_UNVERIFIED = "transmission_complete_unverified"
    RECEIVER_OBSERVED = "receiver_observed"
    APPLICATION_ACCEPTED = "application_accepted"
    FAILED = "failed"

    @property
    def terminal(self) -> bool:
        """Whether the state can never leave itself."""
        return not REPLAY_TRANSITIONS[self]


#: Legal state transitions; terminal states map to an empty set.
REPLAY_TRANSITIONS: dict[ReplayState, frozenset[ReplayState]] = {
    ReplayState.PREFLIGHT_REJECTED: frozenset(),
    ReplayState.READY_FOR_OPERATOR_CONFIRMATION: frozenset(
        {
            ReplayState.RUNNING,
            ReplayState.STOPPED_BY_OPERATOR,
            ReplayState.PREFLIGHT_REJECTED,
            ReplayState.FAILED,
        }
    ),
    ReplayState.RUNNING: frozenset(
        {
            ReplayState.STOPPED_BY_OPERATOR,
            ReplayState.STOPPED_BY_BUDGET,
            ReplayState.STOPPED_BY_TOPOLOGY_CHANGE,
            ReplayState.TRANSMISSION_COMPLETE_UNVERIFIED,
            ReplayState.FAILED,
        }
    ),
    ReplayState.STOPPED_BY_OPERATOR: frozenset(),
    ReplayState.STOPPED_BY_BUDGET: frozenset(),
    ReplayState.STOPPED_BY_TOPOLOGY_CHANGE: frozenset(),
    ReplayState.TRANSMISSION_COMPLETE_UNVERIFIED: frozenset(
        {ReplayState.RECEIVER_OBSERVED, ReplayState.APPLICATION_ACCEPTED}
    ),
    ReplayState.RECEIVER_OBSERVED: frozenset({ReplayState.APPLICATION_ACCEPTED}),
    ReplayState.APPLICATION_ACCEPTED: frozenset(),
    ReplayState.FAILED: frozenset(),
}


def can_transition(current: ReplayState, new: ReplayState) -> bool:
    """Whether ``current -> new`` is a legal replay state change."""
    return new in REPLAY_TRANSITIONS[current]


class ReplayDirection(str, Enum):
    """Directions a lab topology permits."""

    EGRESS = "egress"
    INGRESS = "ingress"
    BIDIRECTIONAL = "bidirectional"


def utc_now() -> str:
    """Current UTC time as an RFC3339 string with a ``Z`` suffix."""
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


# ---------------------------------------------------------------------- validators


def _text(value: Any, label: str, *, required: bool = True, max_len: int = 500) -> str:
    if not isinstance(value, str):
        raise ReplayValidationError(f"{label} must be a string")
    result = value.strip()
    if required and not result:
        raise ReplayValidationError(f"{label} must not be empty")
    if len(result) > max_len or any(char in result for char in "\r\n\x00"):
        raise ReplayValidationError(f"{label} must be a single-line string of at most {max_len} chars")
    return result


def _timestamp(value: Any, label: str, *, required: bool) -> str | None:
    if value is None:
        if required:
            raise ReplayValidationError(f"{label} is required")
        return None
    text = _text(value, label)
    try:
        datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ReplayValidationError(f"{label} must be an ISO-8601 timestamp: {text!r}") from exc
    return text


def _positive_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ReplayValidationError(f"{label} must be a positive integer")
    return value


def _non_negative_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ReplayValidationError(f"{label} must be a non-negative integer")
    return value


def _positive_float(value: Any, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ReplayValidationError(f"{label} must be a number")
    result = float(value)
    if not math.isfinite(result) or result <= 0:
        raise ReplayValidationError(f"{label} must be a finite positive number")
    return result


def _sha256(value: Any, label: str, *, required: bool = True) -> str:
    text = str(value or "").strip().lower()
    if not text and not required:
        return ""
    if len(text) != _SHA256_HEX_LENGTH or any(char not in _HEX for char in text):
        raise ReplayValidationError(f"{label} must be 64 lowercase hexadecimal characters")
    return text


def _string_tuple(value: Any, label: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)):
        raise ReplayValidationError(f"{label} must be a list of strings")
    return tuple(_text(item, label) for item in value)


def _addresses(value: Any, label: str) -> tuple[str, ...]:
    result: list[str] = []
    for item in _string_tuple(value, label):
        try:
            result.append(str(ipaddress.ip_address(item)))
        except ValueError as exc:
            raise ReplayValidationError(f"{label} contains an invalid IP address: {item!r}") from exc
    return tuple(result)


def _networks(value: Any, label: str) -> tuple[str, ...]:
    result: list[str] = []
    for item in _string_tuple(value, label):
        try:
            result.append(str(ipaddress.ip_network(item, strict=False)))
        except ValueError as exc:
            raise ReplayValidationError(
                f"{label} contains an invalid address or network: {item!r}"
            ) from exc
    return tuple(result)


def _mac(value: Any, label: str) -> str:
    text = _text(value, label, required=False).lower().replace("-", ":")
    if not text:
        return ""
    parts = text.split(":")
    if len(parts) != 6 or any(len(part) != 2 for part in parts):
        raise ReplayValidationError(f"{label} must be a colon-separated MAC address")
    if any(char not in _HEX for part in parts for char in part):
        raise ReplayValidationError(f"{label} must be hexadecimal")
    return text


def _canonical_json(document: Any) -> str:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _require_mapping(value: Any, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ReplayValidationError(f"{label} must be a mapping")
    return value


def _strict_keys(data: Mapping[str, Any], allowed: frozenset[str], label: str) -> None:
    unknown = sorted(set(data) - allowed)
    if unknown:
        raise ReplayValidationError(f"{label} has unknown field(s): {', '.join(unknown)}")


def _require_keys(data: Mapping[str, Any], required: tuple[str, ...], label: str) -> None:
    missing = [key for key in required if key not in data]
    if missing:
        raise ReplayValidationError(f"{label} is missing field(s): {', '.join(missing)}")


# ---------------------------------------------------------------------- budgets / metrics


@dataclass(frozen=True, slots=True)
class ReplayBudgets:
    """Bounded packet, duration and rate budget for one replay job."""

    max_duration_seconds: float = 60.0
    max_packets: int = 10_000
    max_rate_pps: float = 100.0

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "max_duration_seconds",
            _positive_float(self.max_duration_seconds, "max_duration_seconds"),
        )
        object.__setattr__(self, "max_packets", _positive_int(self.max_packets, "max_packets"))
        object.__setattr__(self, "max_rate_pps", _positive_float(self.max_rate_pps, "max_rate_pps"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_duration_seconds": self.max_duration_seconds,
            "max_packets": self.max_packets,
            "max_rate_pps": self.max_rate_pps,
        }

    @classmethod
    def from_dict(cls, data: Any) -> ReplayBudgets:
        mapping = _require_mapping(data, "replay budgets")
        _strict_keys(
            mapping,
            frozenset({"max_duration_seconds", "max_packets", "max_rate_pps"}),
            "replay budgets",
        )
        return cls(
            max_duration_seconds=mapping.get("max_duration_seconds", 60.0),
            max_packets=mapping.get("max_packets", 10_000),
            max_rate_pps=mapping.get("max_rate_pps", 100.0),
        )


@dataclass(frozen=True, slots=True)
class ReplayMetrics:
    """Separate measurements; a sender count never implies the later ones.

    ``attempted`` is what the service dequeued, ``transmitted`` is what the
    backend reported written, ``receiver_observed`` requires receiver-side
    capture evidence and ``application_accepted`` requires simulator or test
    receiver evidence.
    """

    attempted: int = 0
    transmitted: int = 0
    receiver_observed: int = 0
    application_accepted: int = 0

    def __post_init__(self) -> None:
        for label in ("attempted", "transmitted", "receiver_observed", "application_accepted"):
            object.__setattr__(self, label, _non_negative_int(getattr(self, label), label))

    def to_dict(self) -> dict[str, int]:
        return {
            "attempted": self.attempted,
            "transmitted": self.transmitted,
            "receiver_observed": self.receiver_observed,
            "application_accepted": self.application_accepted,
        }

    @classmethod
    def from_dict(cls, data: Any) -> ReplayMetrics:
        if data is None:
            return cls()
        mapping = _require_mapping(data, "replay metrics")
        _strict_keys(
            mapping,
            frozenset({"attempted", "transmitted", "receiver_observed", "application_accepted"}),
            "replay metrics",
        )
        return cls(
            attempted=mapping.get("attempted", 0),
            transmitted=mapping.get("transmitted", 0),
            receiver_observed=mapping.get("receiver_observed", 0),
            application_accepted=mapping.get("application_accepted", 0),
        )


# ---------------------------------------------------------------------- lab profile


@dataclass(frozen=True, slots=True)
class InterfaceExpectation:
    """Expected properties of the approved lab interface."""

    name: str = ""
    mac: str = ""
    addresses: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _text(self.name, "interface name", required=False, max_len=64))
        object.__setattr__(self, "mac", _mac(self.mac, "interface mac"))
        object.__setattr__(self, "addresses", _addresses(self.addresses, "interface addresses"))

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "mac": self.mac, "addresses": list(self.addresses)}

    @classmethod
    def from_dict(cls, data: Any) -> InterfaceExpectation:
        mapping = _require_mapping(data, "expected interface")
        _strict_keys(mapping, frozenset({"name", "mac", "addresses"}), "expected interface")
        return cls(
            name=mapping.get("name", ""),
            mac=mapping.get("mac", ""),
            addresses=tuple(mapping.get("addresses", ())),
        )


@dataclass(frozen=True, slots=True)
class TopologyExpectation:
    """The declared lab topology and the directions it permits."""

    description: str
    permitted_directions: tuple[ReplayDirection, ...]
    expected_receiver_addresses: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "description", _text(self.description, "topology description"))
        directions: list[ReplayDirection] = []
        for item in self.permitted_directions:
            try:
                directions.append(ReplayDirection(item))
            except ValueError as exc:
                raise ReplayValidationError(f"unknown permitted direction: {item!r}") from exc
        if not directions:
            raise ReplayValidationError("topology must permit at least one direction")
        object.__setattr__(self, "permitted_directions", tuple(dict.fromkeys(directions)))
        object.__setattr__(
            self,
            "expected_receiver_addresses",
            _addresses(self.expected_receiver_addresses, "expected receiver addresses"),
        )

    def permits_egress(self) -> bool:
        """Whether packets may leave the replay host towards the receiver."""
        return (
            ReplayDirection.EGRESS in self.permitted_directions
            or ReplayDirection.BIDIRECTIONAL in self.permitted_directions
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "description": self.description,
            "permitted_directions": [item.value for item in self.permitted_directions],
            "expected_receiver_addresses": list(self.expected_receiver_addresses),
        }

    @classmethod
    def from_dict(cls, data: Any) -> TopologyExpectation:
        mapping = _require_mapping(data, "topology")
        _strict_keys(
            mapping,
            frozenset({"description", "permitted_directions", "expected_receiver_addresses"}),
            "topology",
        )
        _require_keys(mapping, ("description", "permitted_directions"), "topology")
        return cls(
            description=mapping["description"],
            permitted_directions=tuple(mapping["permitted_directions"]),
            expected_receiver_addresses=tuple(mapping.get("expected_receiver_addresses", ())),
        )


_PROFILE_KEYS = frozenset(
    {
        "schema_version",
        "lab_id",
        "owner",
        "profile_version",
        "interface_stable_id",
        "expected_interface",
        "bridge_identity",
        "approved_targets",
        "topology",
        "egress_deny_required",
        "egress_deny_evidence",
        "budgets",
        "allowed_interfaces",
        "receiver_identity",
        "receiver_observation_point",
        "created_at",
        "approved_at",
        "profile_hash",
    }
)


@dataclass(frozen=True, slots=True)
class LabProfile:
    """A named, approved isolated-lab record (blueprint 06 section 6.2).

    There is deliberately no ``isolated`` boolean: isolation is only ever
    accepted from the egress-deny requirement plus its validation evidence,
    never inferred from addresses such as RFC1918 ranges.
    """

    lab_id: str
    owner: str
    interface_stable_id: str
    expected_interface: InterfaceExpectation
    bridge_identity: str
    approved_targets: tuple[str, ...]
    topology: TopologyExpectation
    egress_deny_required: bool
    egress_deny_evidence: tuple[str, ...]
    budgets: ReplayBudgets
    allowed_interfaces: tuple[str, ...] = ()
    receiver_identity: str = ""
    receiver_observation_point: str = ""
    created_at: str = field(default_factory=utc_now)
    approved_at: str | None = None
    profile_version: int = 1
    profile_hash: str = ""
    schema_version: str = LAB_PROFILE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "lab_id", _text(self.lab_id, "lab_id", max_len=128))
        if not _ID_RE.fullmatch(self.lab_id):
            raise ReplayValidationError(f"invalid lab_id: {self.lab_id!r}")
        object.__setattr__(self, "owner", _text(self.owner, "owner"))
        object.__setattr__(
            self,
            "interface_stable_id",
            _text(self.interface_stable_id, "interface_stable_id", max_len=128),
        )
        if not isinstance(self.expected_interface, InterfaceExpectation):
            raise ReplayValidationError("expected_interface must be an InterfaceExpectation")
        object.__setattr__(self, "bridge_identity", _text(self.bridge_identity, "bridge_identity"))
        targets = _networks(self.approved_targets, "approved_targets")
        if not targets:
            raise ReplayValidationError("approved_targets must not be empty")
        object.__setattr__(self, "approved_targets", targets)
        if not isinstance(self.topology, TopologyExpectation):
            raise ReplayValidationError("topology must be a TopologyExpectation")
        if not isinstance(self.egress_deny_required, bool):
            raise ReplayValidationError("egress_deny_required must be a boolean")
        evidence = _string_tuple(self.egress_deny_evidence, "egress_deny_evidence")
        if self.egress_deny_required and not evidence:
            raise ReplayValidationError(
                "egress_deny_required is true but no validation evidence was recorded"
            )
        object.__setattr__(self, "egress_deny_evidence", evidence)
        if not isinstance(self.budgets, ReplayBudgets):
            raise ReplayValidationError("budgets must be ReplayBudgets")
        object.__setattr__(
            self,
            "allowed_interfaces",
            tuple(
                dict.fromkeys(_string_tuple(self.allowed_interfaces, "allowed_interfaces"))
            ),
        )
        object.__setattr__(
            self, "receiver_identity", _text(self.receiver_identity, "receiver_identity", required=False)
        )
        object.__setattr__(
            self,
            "receiver_observation_point",
            _text(self.receiver_observation_point, "receiver_observation_point", required=False),
        )
        if bool(self.receiver_identity) != bool(self.receiver_observation_point):
            raise ReplayValidationError(
                "receiver_identity and receiver_observation_point must be provided together"
            )
        object.__setattr__(self, "created_at", _timestamp(self.created_at, "created_at", required=True))
        object.__setattr__(self, "approved_at", _timestamp(self.approved_at, "approved_at", required=False))
        object.__setattr__(self, "profile_version", _positive_int(self.profile_version, "profile_version"))
        if self.schema_version != LAB_PROFILE_SCHEMA_VERSION:
            raise ReplayValidationError(
                f"unsupported lab profile schema_version {self.schema_version!r} "
                f"(this build reads {LAB_PROFILE_SCHEMA_VERSION!r})"
            )
        computed = self.compute_hash()
        if self.profile_hash:
            declared = _sha256(self.profile_hash, "profile_hash")
            if declared != computed:
                raise ReplayValidationError(
                    "profile_hash does not match the canonical profile content"
                )
        object.__setattr__(self, "profile_hash", computed)

    @property
    def interface_allowlist(self) -> tuple[str, ...]:
        """Every approved interface selector: the stable id plus explicit extras.

        The primary ``interface_stable_id`` is always approved; extra entries
        let one lab profile cover several known lab NICs without ever falling
        back to "any interface".
        """
        return tuple(dict.fromkeys((self.interface_stable_id, *self.allowed_interfaces)))

    def content_dict(self) -> dict[str, Any]:
        """Canonical content, excluding the hash that covers it."""
        return {
            "schema_version": self.schema_version,
            "lab_id": self.lab_id,
            "owner": self.owner,
            "profile_version": self.profile_version,
            "interface_stable_id": self.interface_stable_id,
            "expected_interface": self.expected_interface.to_dict(),
            "bridge_identity": self.bridge_identity,
            "approved_targets": list(self.approved_targets),
            "topology": self.topology.to_dict(),
            "egress_deny_required": self.egress_deny_required,
            "egress_deny_evidence": list(self.egress_deny_evidence),
            "budgets": self.budgets.to_dict(),
            "allowed_interfaces": list(self.allowed_interfaces),
            "receiver_identity": self.receiver_identity,
            "receiver_observation_point": self.receiver_observation_point,
            "created_at": self.created_at,
            "approved_at": self.approved_at,
        }

    def compute_hash(self) -> str:
        """SHA-256 over the canonical profile document."""
        return hashlib.sha256(_canonical_json(self.content_dict()).encode("utf-8")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {**self.content_dict(), "profile_hash": self.profile_hash}

    @classmethod
    def from_dict(cls, data: Any) -> LabProfile:
        mapping = _require_mapping(data, "lab profile")
        _strict_keys(mapping, _PROFILE_KEYS, "lab profile")
        _require_keys(
            mapping,
            (
                "lab_id",
                "owner",
                "interface_stable_id",
                "expected_interface",
                "bridge_identity",
                "approved_targets",
                "topology",
                "egress_deny_required",
                "egress_deny_evidence",
                "budgets",
                "created_at",
            ),
            "lab profile",
        )
        return cls(
            lab_id=mapping["lab_id"],
            owner=mapping["owner"],
            interface_stable_id=mapping["interface_stable_id"],
            expected_interface=InterfaceExpectation.from_dict(mapping["expected_interface"]),
            bridge_identity=mapping["bridge_identity"],
            approved_targets=tuple(mapping["approved_targets"]),
            topology=TopologyExpectation.from_dict(mapping["topology"]),
            egress_deny_required=mapping["egress_deny_required"],
            egress_deny_evidence=tuple(mapping["egress_deny_evidence"]),
            budgets=ReplayBudgets.from_dict(mapping["budgets"]),
            allowed_interfaces=tuple(mapping.get("allowed_interfaces", ())),
            receiver_identity=mapping.get("receiver_identity", ""),
            receiver_observation_point=mapping.get("receiver_observation_point", ""),
            created_at=mapping["created_at"],
            approved_at=mapping.get("approved_at"),
            profile_version=mapping.get("profile_version", 1),
            profile_hash=mapping.get("profile_hash", ""),
            schema_version=mapping.get("schema_version", LAB_PROFILE_SCHEMA_VERSION),
        )


# ---------------------------------------------------------------------- replay job


@dataclass(frozen=True, slots=True)
class ReplayTransition:
    """One recorded replay state change."""

    state: ReplayState
    at: str
    note: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "state", ReplayState(self.state))
        object.__setattr__(self, "at", _timestamp(self.at, "transition timestamp", required=True))

    def to_dict(self) -> dict[str, Any]:
        return {"state": self.state.value, "at": self.at, "note": self.note}

    @classmethod
    def from_dict(cls, data: Any) -> ReplayTransition:
        mapping = _require_mapping(data, "replay transition")
        _strict_keys(mapping, frozenset({"state", "at", "note"}), "replay transition")
        _require_keys(mapping, ("state", "at"), "replay transition")
        return cls(state=mapping["state"], at=mapping["at"], note=mapping.get("note", ""))


@dataclass(frozen=True, slots=True)
class ReplayJob:
    """One persisted replay job record.

    ``params`` is an immutable JSON-ready mapping: the exact capture path,
    selection, speed, target and confirmation values the operator supplied.
    Counters stay separate so a report can never turn "sent" into "accepted".
    """

    job_id: str
    mode: ReplayMode
    source_capture_hash: str
    state: ReplayState = ReplayState.READY_FOR_OPERATOR_CONFIRMATION
    profile_id: str = ""
    params: Mapping[str, Any] = field(default_factory=dict)
    operator: str = ""
    created_at: str = field(default_factory=utc_now)
    updated_at: str = field(default_factory=utc_now)
    started_at: str | None = None
    ended_at: str | None = None
    metrics: ReplayMetrics = field(default_factory=ReplayMetrics)
    report_path: str = ""
    errors: tuple[str, ...] = ()
    history: tuple[ReplayTransition, ...] = ()

    def __post_init__(self) -> None:
        if not _ID_RE.fullmatch(self.job_id or ""):
            raise ReplayJobError(f"invalid replay job id: {self.job_id!r}")
        object.__setattr__(self, "mode", ReplayMode(self.mode))
        object.__setattr__(self, "state", ReplayState(self.state))
        object.__setattr__(
            self, "source_capture_hash", _sha256(self.source_capture_hash, "capture hash", required=False)
        )
        object.__setattr__(self, "profile_id", _text(self.profile_id, "profile_id", required=False))
        params = dict(self.params or {})
        try:
            json.dumps(params)
        except (TypeError, ValueError) as exc:
            raise ReplayJobError("replay job params must be JSON-serializable") from exc
        object.__setattr__(self, "params", MappingProxyType(params))
        object.__setattr__(self, "operator", _text(self.operator, "operator", required=False))
        object.__setattr__(self, "created_at", _timestamp(self.created_at, "created_at", required=True))
        object.__setattr__(self, "updated_at", _timestamp(self.updated_at, "updated_at", required=True))
        object.__setattr__(self, "started_at", _timestamp(self.started_at, "started_at", required=False))
        object.__setattr__(self, "ended_at", _timestamp(self.ended_at, "ended_at", required=False))
        if not isinstance(self.metrics, ReplayMetrics):
            raise ReplayJobError("metrics must be ReplayMetrics")
        object.__setattr__(self, "report_path", _text(self.report_path, "report_path", required=False))
        object.__setattr__(self, "errors", _string_tuple(self.errors, "errors"))
        object.__setattr__(self, "history", tuple(self.history or ()))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": REPLAY_SCHEMA_VERSION,
            "job_id": self.job_id,
            "mode": self.mode.value,
            "source_capture_hash": self.source_capture_hash,
            "state": self.state.value,
            "profile_id": self.profile_id,
            "params": dict(self.params),
            "operator": self.operator,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "metrics": self.metrics.to_dict(),
            "report_path": self.report_path,
            "errors": list(self.errors),
            "history": [entry.to_dict() for entry in self.history],
        }

    @classmethod
    def from_dict(cls, data: Any) -> ReplayJob:
        mapping = _require_mapping(data, "replay job")
        _require_keys(
            mapping,
            ("job_id", "mode", "source_capture_hash"),
            "replay job",
        )
        history = mapping.get("history", ())
        if not isinstance(history, (list, tuple)):
            raise ReplayJobError("replay job history must be a list")
        return cls(
            job_id=mapping["job_id"],
            mode=mapping["mode"],
            source_capture_hash=mapping["source_capture_hash"],
            state=mapping.get("state", ReplayState.READY_FOR_OPERATOR_CONFIRMATION.value),
            profile_id=mapping.get("profile_id", ""),
            params=mapping.get("params", {}),
            operator=mapping.get("operator", ""),
            created_at=mapping.get("created_at", utc_now()),
            updated_at=mapping.get("updated_at", utc_now()),
            started_at=mapping.get("started_at"),
            ended_at=mapping.get("ended_at"),
            metrics=ReplayMetrics.from_dict(mapping.get("metrics")),
            report_path=mapping.get("report_path", ""),
            errors=tuple(mapping.get("errors", ())),
            history=tuple(ReplayTransition.from_dict(item) for item in history),
        )
