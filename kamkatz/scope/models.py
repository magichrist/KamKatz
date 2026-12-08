"""Typed scope, credential-reference and decision data structures.

Import-safe and network-free: nothing here resolves a hostname, opens a socket
or starts a subprocess.  In particular, :class:`CredentialRef` has no field
that can carry a secret value.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum


class ScopeError(ValueError):
    """Base error for an invalid, contradictory or unusable scope."""


class ScopeValidationError(ScopeError):
    """The scope document is structurally invalid."""


class ScopeExpiredError(ScopeError):
    """The scope time window does not cover the requested moment."""


class ActionClass(str, Enum):
    """Safety classes an operation may claim, from least to most impactful.

    The first five members are the original vocabulary and remain valid for
    existing scope documents.  The remaining members are the v3 taxonomy from
    the safety/scope plan; they are additive so no existing scope or caller has
    to change.
    """

    PASSIVE = "passive"
    SAFE_READ_ONLY = "safe-read-only"
    AUTHENTICATED_READ_ONLY = "authenticated-read-only"
    INTRUSIVE_STATE_CHANGE = "intrusive-state-change"
    EXTERNAL_NETWORK = "external-network"

    # -- v3 taxonomy (additive) ------------------------------------------------
    PASSIVE_LOCAL = "passive-local"
    DISCOVERY = "discovery"
    READ_ONLY_NETWORK = "read-only-network"
    AUTHENTICATION_TEST = "authentication-test"
    STATE_CHANGING = "state-changing"
    CAPTURE = "capture"
    OFFLINE_ANALYSIS = "offline-analysis"
    MEDIA_RECONSTRUCTION = "media-reconstruction"
    LAB_REPLAY = "lab-replay"
    FIRMWARE_LOCAL = "firmware-local"
    EMULATION = "emulation"


#: Classes that must never run on the strength of a generic scope approval alone.
APPROVAL_REQUIRED_CLASSES = frozenset(
    {
        ActionClass.INTRUSIVE_STATE_CHANGE,
        ActionClass.EXTERNAL_NETWORK,
        ActionClass.STATE_CHANGING,
        ActionClass.LAB_REPLAY,
    }
)

#: Classes that additionally need a per-operation operator confirmation.
CONFIRMATION_REQUIRED_CLASSES = frozenset(
    {ActionClass.STATE_CHANGING, ActionClass.LAB_REPLAY}
)


class PolicyOutcome(str, Enum):
    """The four structured outcomes a policy decision may return."""

    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_CONFIRMATION = "require-confirmation"
    REQUIRE_ADDITIONAL_APPROVAL = "require-additional-approval"


@dataclass(frozen=True, slots=True)
class CredentialRef:
    """A pointer to a credential, never the credential itself.

    Only a reference ``name``, its ``source`` and an optional non-secret
    ``username`` can be represented.  There is deliberately no password,
    token, cookie, key or value field, and ``slots=True`` prevents callers
    from attaching one at runtime.
    """

    name: str
    source: str = "env"
    username: str | None = None


@dataclass(frozen=True, slots=True)
class Approval:
    """Operator approval metadata attached to a scope."""

    approver: str
    decision: str = "approved"
    approved_at: datetime | None = None
    reference: str = ""
    notes: str = ""
    #: Empty means "every class the scope itself allows".
    approved_action_classes: tuple[ActionClass, ...] = ()


@dataclass(frozen=True, slots=True)
class TimeWindow:
    """Inclusive UTC bounds for when a scope is usable."""

    not_before: datetime | None = None
    not_after: datetime | None = None

    def contains(self, now: datetime) -> bool:
        """Return whether ``now`` falls inside the window."""
        if self.not_before is not None and now < self.not_before:
            return False
        return not (self.not_after is not None and now > self.not_after)


@dataclass(frozen=True, slots=True)
class TargetRef:
    """A normalized, already-validated target endpoint (never resolved)."""

    host: str
    protocol: str | None = None
    port: int | None = None


@dataclass(frozen=True, slots=True)
class Scope:
    """The complete authorization document for one engagement."""

    schema_version: int
    scope_id: str
    operator: str
    engagement: str
    authorized: tuple[str, ...]
    exclusions: tuple[str, ...]
    allowed_interfaces: tuple[str, ...]
    discovery_methods: tuple[str, ...]
    allowed_action_classes: frozenset[ActionClass]
    allowed_ports: frozenset[int]
    allowed_protocols: frozenset[str]
    credentials: tuple[CredentialRef, ...]
    external_services: tuple[str, ...]
    time_window: TimeWindow | None
    max_hosts: int
    max_requests: int
    rate_limit: float
    concurrency: int
    max_response_bytes: int
    max_duration_seconds: float
    approvals: tuple[Approval, ...]
    allow_special_use: bool = False
    notes: str = ""
    #: Version of the policy logic/data that produced decisions for this scope.
    policy_version: str = "1"

    def expired(self, now: datetime | None = None) -> bool:
        """Return whether the scope time window no longer covers ``now``.

        A scope with no time window never expires.  ``now`` is injectable for
        deterministic tests and defaults to the current UTC time.
        """
        if self.time_window is None:
            return False
        moment = datetime.now(timezone.utc) if now is None else now
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        moment = moment.astimezone(timezone.utc)
        window = self.time_window
        return bool(
            (window.not_after is not None and moment > window.not_after)
            or (window.not_before is not None and moment < window.not_before)
        )

    def is_in_scope(self, host: str, port: int | None = None) -> bool:
        """Return whether ``host`` (and optional ``port``) is authorized.

        Purely syntactic: no DNS resolution or socket is performed.  Returns
        ``False`` for an unparseable host or any look-up error rather than
        raising.
        """
        from .enforcement import canonical_host, expand_targets

        try:
            canonical = canonical_host(host)
        except ScopeError:
            return False
        try:
            authorized = set(expand_targets(self))
        except ScopeError:
            return False
        if canonical not in authorized:
            return False
        return port is None or port in self.allowed_ports
