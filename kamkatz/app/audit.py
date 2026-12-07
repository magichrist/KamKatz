"""Append-only audit records with deterministic JSONL export and a hash chain.

Every record is immutable.  Metadata is redacted at construction and again at
serialization with the log's :class:`~kamkatz.evidence.redaction.Redactor`,
so a secret registered after an event was recorded still cannot survive into
an exported report or log line.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from types import MappingProxyType
from typing import Any

from kamkatz.evidence.redaction import Redactor
from kamkatz.scope.models import ActionClass

__all__ = [
    "GENESIS_HASH",
    "AuditChainError",
    "AuditDecision",
    "AuditEvent",
    "AuditLog",
    "AuditValidationError",
]

GENESIS_HASH = "0" * 64
_VALID_DECISIONS = frozenset({"allow", "deny", "skip"})
_VALID_ACTIONS = frozenset(action.value for action in ActionClass)


class AuditError(ValueError):
    """Base error for invalid audit data."""


class AuditValidationError(AuditError):
    """An audit event cannot be constructed from the supplied values."""


class AuditChainError(AuditError):
    """The audit hash chain is broken or an append would break it."""


class AuditDecision(str, Enum):
    """Normalized decisions recorded for a policy check."""

    ALLOW = "allow"
    DENY = "deny"
    SKIP = "skip"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _canonical(data: Mapping[str, Any]) -> str:
    """Stable JSON: sorted keys, no incidental whitespace, ASCII-safe."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _chain_hash(previous: str, payload: str) -> str:
    return hashlib.sha256(f"{previous}\n{payload}".encode()).hexdigest()


def _copy(event: AuditEvent) -> AuditEvent:
    """Return a detached immutable copy of an audit event."""
    return AuditEvent(
        run_id=event.run_id,
        sequence=event.sequence,
        timestamp=event.timestamp,
        operator=event.operator,
        scope_id=event.scope_id,
        profile=event.profile,
        action_class=event.action_class,
        target=event.target,
        decision=event.decision,
        reason=event.reason,
        metadata=dict(event.metadata),
    )


def _require_text(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise AuditValidationError(f"{label} must be a string")
    return value


@dataclass(frozen=True, slots=True, kw_only=True)
class AuditEvent:
    """One immutable decision record."""

    run_id: str
    sequence: int
    timestamp: str = field(default_factory=_utc_now)
    operator: str = ""
    scope_id: str = ""
    profile: str = ""
    action_class: str = ""
    target: str = ""
    decision: str = AuditDecision.ALLOW.value
    reason: str = ""
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for label in ("run_id", "timestamp", "operator", "scope_id", "profile", "target", "reason"):
            _require_text(getattr(self, label), label)
        if not self.run_id or not self.timestamp:
            raise AuditValidationError("run_id and timestamp must not be empty")
        if isinstance(self.sequence, bool) or not isinstance(self.sequence, int):
            raise AuditValidationError("sequence must be an integer")
        if self.sequence < 1:
            raise AuditValidationError("sequence must be >= 1")

        action = self.action_class
        if isinstance(action, ActionClass):
            action = action.value
        elif not isinstance(action, str):
            raise AuditValidationError("action_class must be an ActionClass or a string")
        if action and action not in _VALID_ACTIONS:
            raise AuditValidationError(f"unknown action_class: {action!r}")

        decision = self.decision
        if isinstance(decision, AuditDecision):
            decision = decision.value
        elif not isinstance(decision, str):
            raise AuditValidationError("decision must be an AuditDecision or a string")
        if decision not in _VALID_DECISIONS:
            raise AuditValidationError(f"unknown decision: {decision!r}")

        if not isinstance(self.metadata, Mapping):
            raise AuditValidationError("metadata must be a mapping")
        safe_metadata = Redactor().redact_mapping(dict(self.metadata))
        object.__setattr__(self, "action_class", action)
        object.__setattr__(self, "decision", decision)
        object.__setattr__(self, "metadata", MappingProxyType(safe_metadata))

    def __repr__(self) -> str:
        """Render without ever emitting secret values from metadata or fields."""
        return (
            f"{type(self).__name__}(run_id={self.run_id!r}, sequence={self.sequence!r}, "
            f"timestamp={self.timestamp!r}, operator={self.operator!r}, "
            f"scope_id={self.scope_id!r}, profile={self.profile!r}, "
            f"action_class={self.action_class!r}, target={self.target!r}, "
            f"decision={self.decision!r}, reason={self.reason!r}, metadata=<redacted>)"
        )

    def to_dict(self, redactor: Redactor | None = None) -> dict[str, Any]:
        """Return a JSON-ready, fully redacted copy of this event."""
        red = redactor if redactor is not None else Redactor()
        return {
            "run_id": red.redact_text(self.run_id),
            "sequence": self.sequence,
            "timestamp": self.timestamp,
            "operator": red.redact_text(self.operator),
            "scope_id": red.redact_text(self.scope_id),
            "profile": red.redact_text(self.profile),
            "action_class": self.action_class,
            "target": red.redact_text(self.target),
            "decision": self.decision,
            "reason": red.redact_text(self.reason),
            "metadata": red.redact_mapping(dict(self.metadata)),
        }


class AuditLog:
    """An append-only sequence of :class:`AuditEvent` objects."""

    def __init__(self, redactor: Redactor | None = None) -> None:
        self._redactor = redactor if redactor is not None else Redactor()
        self._events: tuple[AuditEvent, ...] = ()

    @property
    def redactor(self) -> Redactor:
        """The redactor whose canaries are applied on export."""
        return self._redactor

    @property
    def events(self) -> tuple[AuditEvent, ...]:
        """The recorded events, oldest first."""
        return self._events

    @property
    def next_sequence(self) -> int:
        """Sequence number assigned to the next appended event."""
        return len(self._events) + 1

    def __len__(self) -> int:
        return len(self._events)

    def __iter__(self) -> Iterator[AuditEvent]:
        return iter(self._events)

    def add_secret(self, value: str) -> None:
        """Register a canary/secret that must never appear in exported records."""
        self._redactor.add_secret(value)

    def append(self, event: AuditEvent) -> AuditEvent:
        """Append an event whose sequence matches the next slot.

        A redacted copy is stored so callers cannot retain a mutable metadata
        object that later changes the record.
        """
        if not isinstance(event, AuditEvent):
            raise AuditValidationError("only AuditEvent values can be appended")
        if event.sequence != self.next_sequence:
            raise AuditChainError(
                f"expected sequence {self.next_sequence}, got {event.sequence}"
            )
        stored = AuditEvent(
            run_id=event.run_id,
            sequence=event.sequence,
            timestamp=event.timestamp,
            operator=event.operator,
            scope_id=event.scope_id,
            profile=event.profile,
            action_class=event.action_class,
            target=event.target,
            decision=event.decision,
            reason=event.reason,
            metadata=self._redactor.redact_mapping(dict(event.metadata)),
        )
        self._events = (*self._events, stored)
        return _copy(stored)

    def record(
        self,
        *,
        run_id: str,
        operator: str = "",
        scope_id: str = "",
        profile: str = "",
        action_class: ActionClass | str = "",
        target: str = "",
        decision: AuditDecision | str = AuditDecision.ALLOW,
        reason: str = "",
        metadata: Mapping[str, Any] | None = None,
        timestamp: str | None = None,
    ) -> AuditEvent:
        """Build and append the next event, returning the stored copy."""
        values: dict[str, Any] = {
            "run_id": run_id,
            "sequence": self.next_sequence,
            "operator": operator,
            "scope_id": scope_id,
            "profile": profile,
            "action_class": action_class,
            "target": target,
            "decision": decision,
            "reason": reason,
            "metadata": self._redactor.redact_mapping(dict(metadata or {})),
        }
        if timestamp is not None:
            values["timestamp"] = timestamp
        return self.append(AuditEvent(**values))  # type: ignore[arg-type]

    def export_jsonl(self) -> str:
        """Serialize the log deterministically with a sha256 hash chain."""
        previous = GENESIS_HASH
        lines: list[str] = []
        for event in self._events:
            data = event.to_dict(self._redactor)
            digest = _chain_hash(previous, _canonical(data))
            line = _canonical({**data, "prev_hash": previous, "hash": digest})
            lines.append(line)
            previous = digest
        return "".join(f"{line}\n" for line in lines)

    def verify(self) -> bool:
        """Return whether this log's own export has an intact hash chain."""
        return self.verify_jsonl(self.export_jsonl())

    @classmethod
    def verify_jsonl(cls, text: str) -> bool:
        """Return whether exported ``text`` is a valid, ordered hash chain."""
        try:
            cls.load_jsonl(text)
        except (AuditError, ValueError, TypeError):
            return False
        return True

    @classmethod
    def load_jsonl(cls, text: str, *, redactor: Redactor | None = None) -> AuditLog:
        """Parse and verify an exported log; raise on any chain mismatch."""
        if not isinstance(text, str):
            raise AuditValidationError("audit JSONL must be a string")
        log = cls(redactor)
        previous = GENESIS_HASH
        for line_number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise AuditChainError(f"line {line_number}: invalid JSON") from exc
            if not isinstance(record, dict):
                raise AuditChainError(f"line {line_number}: record must be an object")
            claimed_hash = record.get("hash")
            claimed_previous = record.get("prev_hash")
            if not isinstance(claimed_hash, str) or not isinstance(claimed_previous, str):
                raise AuditChainError(f"line {line_number}: missing hash chain fields")
            if claimed_previous != previous:
                raise AuditChainError(f"line {line_number}: prev_hash mismatch")
            event_data = {key: value for key, value in record.items() if key not in {"hash", "prev_hash"}}
            if _chain_hash(previous, _canonical(event_data)) != claimed_hash:
                raise AuditChainError(f"line {line_number}: hash mismatch")
            if event_data.get("sequence") != log.next_sequence:
                raise AuditChainError(f"line {line_number}: sequence mismatch")
            try:
                log.append(AuditEvent(**event_data))  # type: ignore[arg-type]
            except AuditValidationError as exc:
                raise AuditChainError(f"line {line_number}: invalid event: {exc}") from exc
            previous = claimed_hash
        return log
