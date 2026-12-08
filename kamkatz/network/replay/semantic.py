"""Typed semantic protocol replay against an approved simulator/test target.

Semantic replay is not PCAP playback: a reviewed, typed transaction is sent
over a fresh connection, dynamic identifiers are regenerated, and stale
secrets, tokens, cookies or nonces from the capture are never copied into the
new session.  Credentials are resolved from a secret vault in memory only and
are represented in every record by their reference id.

Arbitrary payload execution is impossible by construction: a transaction only
carries named fields with a disposition, never an opaque request body.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol

from kamkatz.app.audit import AuditDecision, AuditLog
from kamkatz.credentials.references import SecretVault
from kamkatz.scope import ActionClass, ScopePolicy

from .jobs import audit_replay_operation
from .models import ReplayError, ReplayMode, ReplayValidationError

__all__ = [
    "DEFAULT_SIMULATOR_PROFILE",
    "FieldDisposition",
    "SemanticConnector",
    "SemanticField",
    "SemanticOutcome",
    "SemanticReplayError",
    "SemanticReplayService",
    "SemanticRequest",
    "SemanticSession",
    "SemanticTransaction",
    "SimulatorConnector",
    "SimulatorProfile",
    "SimulatorSession",
]

#: Bumped whenever the deterministic simulator's observable behavior changes.
SIMULATOR_VERSION = "1.0"

_SENSITIVE_TOKENS = frozenset(
    {
        "auth",
        "authorization",
        "cookie",
        "credential",
        "digest",
        "key",
        "nonce",
        "otp",
        "pass",
        "password",
        "passwd",
        "secret",
        "session",
        "signature",
        "token",
    }
)


class SemanticReplayError(ReplayError):
    """A semantic replay was refused or the simulator exchange failed."""


class FieldDisposition(str, Enum):
    """What happened to one field between evidence and new session."""

    RETAINED = "retained"
    NORMALIZED = "normalized"
    REGENERATED = "regenerated"


def _is_sensitive(name: str) -> bool:
    expanded = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "-", name)
    tokens = [token for token in re.split(r"[^a-z0-9]+", expanded.lower()) if token]
    return any(token in _SENSITIVE_TOKENS for token in tokens)


@dataclass(frozen=True, slots=True)
class SimulatorProfile:
    """Identity and declared capabilities of a semantic simulator.

    A profile is recorded with every outcome so a regression test can pin the
    exact simulator (name, version, capability set) that produced a result.
    """

    name: str
    version: str
    capabilities: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for label in ("name", "version"):
            value = getattr(self, label)
            if not isinstance(value, str) or not value.strip():
                raise ReplayValidationError(f"simulator {label} must be a non-empty string")
            object.__setattr__(self, label, value.strip())
        capabilities = tuple(str(item).strip() for item in self.capabilities)
        if any(not item for item in capabilities):
            raise ReplayValidationError("simulator capabilities must be non-empty strings")
        object.__setattr__(self, "capabilities", tuple(dict.fromkeys(capabilities)))

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "capabilities": list(self.capabilities),
        }


#: The pinned in-process simulator used by simulator-first tests and the CLI.
DEFAULT_SIMULATOR_PROFILE = SimulatorProfile(
    name="kamkatz-semantic-simulator",
    version=SIMULATOR_VERSION,
    capabilities=(
        "typed-transactions",
        "fresh-sessions",
        "deterministic-responses",
        "no-network",
    ),
)


@dataclass(frozen=True, slots=True)
class SemanticField:
    """One named transaction field and its disposition.

    ``value`` is only meaningful for RETAINED/NORMALIZED fields and must be a
    non-secret semantic value; REGENERATED fields get a fresh value from the
    service and any supplied value is ignored.
    """

    name: str
    disposition: FieldDisposition
    value: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ReplayValidationError("semantic field name must be a non-empty string")
        object.__setattr__(self, "name", self.name.strip())
        object.__setattr__(self, "disposition", FieldDisposition(self.disposition))
        if not isinstance(self.value, str):
            raise ReplayValidationError(f"semantic field {self.name!r} value must be a string")
        if self.disposition is not FieldDisposition.REGENERATED and _is_sensitive(self.name):
            raise ReplayValidationError(
                f"field {self.name!r} is dynamic or secret and must be REGENERATED, "
                "not copied from the capture"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "disposition": self.disposition.value,
            "value": self.value if self.disposition is not FieldDisposition.REGENERATED else "",
        }


@dataclass(frozen=True, slots=True)
class SemanticTransaction:
    """A reviewed, typed, read-oriented request with an approved field list."""

    protocol: str
    operation: str
    request_type: str
    response_type: str
    supported_versions: tuple[str, ...]
    approved_fields: tuple[str, ...]
    fields: tuple[SemanticField, ...]

    def __post_init__(self) -> None:
        for label in ("protocol", "operation", "request_type", "response_type"):
            value = getattr(self, label)
            if not isinstance(value, str) or not value.strip():
                raise ReplayValidationError(f"{label} must be a non-empty string")
        versions = tuple(str(item).strip() for item in self.supported_versions)
        if not versions or any(not item for item in versions):
            raise ReplayValidationError("supported_versions must list at least one version")
        object.__setattr__(self, "supported_versions", versions)
        approved = tuple(str(item).strip() for item in self.approved_fields)
        if not approved or any(not item for item in approved):
            raise ReplayValidationError("approved_fields must list at least one field")
        object.__setattr__(self, "approved_fields", approved)
        fields = tuple(self.fields)
        if not fields:
            raise ReplayValidationError("a semantic transaction needs at least one field")
        names = [item.name for item in fields]
        if len(set(names)) != len(names):
            raise ReplayValidationError("semantic transaction has duplicate field names")
        for item in fields:
            if item.disposition is not FieldDisposition.REGENERATED and item.name not in approved:
                raise ReplayValidationError(
                    f"field {item.name!r} is not in the approved field allowlist"
                )
        object.__setattr__(self, "fields", fields)

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "operation": self.operation,
            "request_type": self.request_type,
            "response_type": self.response_type,
            "supported_versions": list(self.supported_versions),
            "approved_fields": list(self.approved_fields),
            "fields": [item.to_dict() for item in self.fields],
        }


@dataclass(frozen=True, slots=True)
class SemanticRequest:
    """The typed request actually sent; no opaque payload can be expressed."""

    protocol: str
    operation: str
    version: str
    fields: tuple[tuple[str, str], ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol": self.protocol,
            "operation": self.operation,
            "version": self.version,
            "fields": {name: value for name, value in self.fields},
        }


class SemanticSession(Protocol):
    """One fresh simulator/test connection."""

    @property
    def session_id(self) -> str:
        """Identifier generated when the connection was established."""
        ...

    def exchange(self, request: SemanticRequest) -> Mapping[str, Any]:
        """Send one typed request and return the response fields."""
        ...

    def close(self) -> None:
        """Close the connection; always called by the service."""
        ...


class SemanticConnector(Protocol):
    """Creates fresh sessions against an approved simulator/test target."""

    def connect(
        self, target: str, port: int, *, credential: str | None = None
    ) -> SemanticSession:
        """Open a new session; ``credential`` is held in memory only."""
        ...


@dataclass(frozen=True, slots=True)
class SemanticOutcome:
    """What one semantic replay did, with regenerated fields recorded."""

    transaction_id: str
    target: str
    port: int
    session_id: str
    credential_reference: str = ""
    fields: tuple[SemanticField, ...] = ()
    response: Mapping[str, Any] = field(default_factory=dict)
    accepted: bool = False
    error: str = ""
    simulator_profile: str = ""
    simulator_version: str = ""
    simulator_capabilities: tuple[str, ...] = ()

    def simulator(self) -> dict[str, Any]:
        """The recorded simulator identity, as a JSON-ready mapping."""
        return {
            "profile": self.simulator_profile,
            "version": self.simulator_version,
            "capabilities": list(self.simulator_capabilities),
        }

    def regenerated_fields(self) -> tuple[str, ...]:
        """Names of fields that were freshly generated for this session."""
        return tuple(
            item.name for item in self.fields if item.disposition is FieldDisposition.REGENERATED
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "transaction_id": self.transaction_id,
            "target": self.target,
            "port": self.port,
            "session_id": self.session_id,
            "credential_reference": self.credential_reference,
            # Outcome fields are always prepared, so a regenerated value here
            # is the fresh value sent in this session, never capture material.
            "fields": [
                {
                    "name": item.name,
                    "disposition": item.disposition.value,
                    "value": item.value,
                }
                for item in self.fields
            ],
            "response": dict(self.response),
            "accepted": self.accepted,
            "error": self.error,
            "simulator": self.simulator(),
        }


def _default_id_factory() -> str:
    return secrets.token_hex(8)


class SemanticReplayService:
    """Runs reviewed transactions against an approved target.

    The service refuses to run without an explicit target, an active scope and
    a connector; it opens one fresh session per run and never reuses a session
    id it has already seen.
    """

    def __init__(
        self,
        *,
        scope: ScopePolicy | None = None,
        vault: SecretVault | None = None,
        connector: SemanticConnector | None = None,
        id_factory: Callable[[], str] | None = None,
        audit: AuditLog | None = None,
        operator: str = "",
    ) -> None:
        self._scope = scope
        self._vault = vault
        self._connector = connector
        self._id_factory = id_factory or _default_id_factory
        self._audit = audit
        self._operator = operator
        self._seen_sessions: set[str] = set()

    def run(
        self,
        transaction: SemanticTransaction,
        *,
        target: str,
        port: int = 0,
        credential_reference: str = "",
    ) -> SemanticOutcome:
        """Execute one typed transaction over a brand-new session.

        Every dynamic field is regenerated, credentials are resolved in memory
        only and the outcome records dispositions rather than capture values.
        """
        if not isinstance(transaction, SemanticTransaction):
            raise SemanticReplayError("transaction must be a SemanticTransaction")
        if not isinstance(target, str) or not target.strip():
            raise SemanticReplayError("an explicit target is required for semantic replay")
        target = target.strip()
        if self._scope is None:
            raise SemanticReplayError(
                "an explicit scope check is required before any semantic replay"
            )
        decision = self._scope.authorize(
            target,
            ActionClass.SAFE_READ_ONLY,
            protocol=transaction.protocol,
            port=port or None,
        )
        if not decision.allowed:
            audit_replay_operation(
                self._audit,
                mode=ReplayMode.SEMANTIC,
                action="semantic-replay",
                outcome=f"scope refused: {decision.reason}",
                profile_id=transaction.protocol,
                operator=self._operator,
                target=target,
                decision=AuditDecision.DENY,
                parameters={
                    "protocol": transaction.protocol,
                    "operation": transaction.operation,
                    "port": port,
                },
            )
            raise SemanticReplayError(f"scope refused the semantic replay: {decision.reason}")
        if self._connector is None:
            raise SemanticReplayError("no semantic connector is configured for this target")

        credential: str | None = None
        if credential_reference:
            if self._vault is None:
                raise SemanticReplayError(
                    "a credential reference was supplied but no secret vault is available"
                )
            credential = self._vault.get(credential_reference)
            if credential is None:
                raise SemanticReplayError(
                    f"credential reference {credential_reference!r} could not be resolved"
                )

        session = self._connector.connect(target, port, credential=credential)
        try:
            session_id = str(session.session_id)
            if not session_id or session_id in self._seen_sessions:
                raise SemanticReplayError(
                    "connector returned a stale or reused session id; a fresh session is required"
                )
            self._seen_sessions.add(session_id)
            fields = tuple(self._prepare_field(item) for item in transaction.fields)
            request = SemanticRequest(
                protocol=transaction.protocol,
                operation=transaction.operation,
                version=transaction.supported_versions[-1],
                fields=tuple((item.name, item.value) for item in fields),
            )
            response = session.exchange(request)
            if not isinstance(response, Mapping):
                raise SemanticReplayError("semantic session returned a non-mapping response")
            accepted = bool(response.get("accepted", True))
            profile = getattr(self._connector, "profile", None)
            outcome = SemanticOutcome(
                transaction_id=f"sem-{transaction.protocol}-{transaction.operation}-{session_id}",
                target=target,
                port=port,
                session_id=session_id,
                credential_reference=credential_reference,
                fields=fields,
                response=dict(response),
                accepted=accepted,
                simulator_profile=str(getattr(profile, "name", "") or ""),
                simulator_version=str(getattr(profile, "version", "") or ""),
                simulator_capabilities=tuple(getattr(profile, "capabilities", ()) or ()),
            )
            audit_replay_operation(
                self._audit,
                mode=ReplayMode.SEMANTIC,
                action="semantic-replay",
                outcome=(
                    f"{transaction.protocol} {transaction.operation} "
                    f"{'accepted' if accepted else 'rejected'} by simulator"
                ),
                profile_id=transaction.protocol,
                operator=self._operator,
                target=target,
                parameters={
                    "transaction_id": outcome.transaction_id,
                    "session_id": session_id,
                    "port": port,
                    "accepted": accepted,
                    "approved_fields": list(transaction.approved_fields),
                    "regenerated_fields": list(outcome.regenerated_fields()),
                    "simulator": outcome.simulator(),
                    "credential_reference": credential_reference,
                },
            )
            return outcome
        except SemanticReplayError:
            raise
        except Exception as exc:
            raise SemanticReplayError(f"semantic exchange failed: {exc}") from exc
        finally:
            session.close()

    def _prepare_field(self, item: SemanticField) -> SemanticField:
        if item.disposition is FieldDisposition.REGENERATED:
            return SemanticField(
                name=item.name,
                disposition=FieldDisposition.REGENERATED,
                value=f"{re.sub(r'[^a-z0-9]+', '-', item.name.lower()).strip('-')}-{self._id_factory()}",
            )
        return item


@dataclass(slots=True)
class SimulatorSession:
    """One in-process simulated connection; records what was exchanged."""

    session_id: str
    response: Mapping[str, Any] = field(default_factory=dict)
    requests: list[SemanticRequest] = field(default_factory=list)
    closed: bool = False

    def exchange(self, request: SemanticRequest) -> Mapping[str, Any]:
        """Record the request and answer from the canned simulator response."""
        self.requests.append(request)
        return {**dict(self.response), "operation": request.operation}

    def close(self) -> None:
        """Mark the simulated session closed."""
        self.closed = True


class SimulatorConnector:
    """Deterministic in-process simulator connector; opens no socket.

    This is the approved simulator target used by simulator-first tests and
    the CLI demo path.  Every connection is fresh and every session id is new.
    """

    def __init__(
        self,
        *,
        response: Mapping[str, Any] | None = None,
        id_factory: Callable[[], str] | None = None,
        profile: SimulatorProfile | None = None,
    ) -> None:
        self._response = dict(response or {"accepted": True})
        self._id_factory = id_factory or _default_id_factory
        self.profile = profile or DEFAULT_SIMULATOR_PROFILE
        self.sessions: list[SimulatorSession] = []

    def connect(
        self, target: str, port: int, *, credential: str | None = None
    ) -> SimulatorSession:
        """Open a fresh simulated session; the credential is never stored."""
        del target, port, credential
        session = SimulatorSession(
            session_id=f"sim-{self._id_factory()}", response=self._response
        )
        self.sessions.append(session)
        return session
