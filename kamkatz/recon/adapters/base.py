"""Vendor adapter contract framework.

A vendor adapter is two things at once:

* a **declarative contract** - a stable ``protocol_id`` and ``schema_version``,
  the device roles it applies to, its transport requirements, the operations it
  performs (discovery, fingerprint, capability extraction, safe read-only,
  authenticated, and intrusive), its rate/timeout expectations, the shape of
  the evidence it produces, and names for its test fixtures; and
* a **safe-by-default runtime** - :meth:`VendorAdapter.inspect` only performs
  declared, read-only operations unless an intrusive operation is explicitly
  enabled, and :class:`AdapterRegistry` refuses to register an adapter whose
  contract violates the safety invariants below.

Contract invariants enforced by :class:`AdapterRegistry`:

* ``protocol_id`` is a lowercase identifier and unique within a registry;
* ``schema_version`` is an integer supported by this framework
  (version-gated - unknown versions are rejected, never guessed at);
* ``device_roles`` and ``transport_requirements`` are non-empty and use known
  role names;
* at least one safe read-only operation is declared;
* no operation is both safe read-only and intrusive;
* safe read-only operation names never contain a state-changing verb
  (``set``/``write``/``delete``/``reboot``/``move``/... ) - intrusive work must
  be declared as intrusive;
* intrusive operations are always declared with ``intrusive_enabled=False``
  in the contract: they are metadata for planning, never silently enabled.

Model awareness lives in ``model_families``: :meth:`VendorAdapter.supports_model`
answers whether an adapter applies to a model string, and an adapter with no
declared families is treated as family-agnostic (it may still inspect, but the
caller should treat its identity claims as weaker evidence).
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, ClassVar, Protocol

#: Version of the adapter contract format implemented by this module.
CONTRACT_SCHEMA_VERSION = 1

#: Adapter ``schema_version`` values this framework understands.  An adapter
#: declaring anything else is rejected at registration time (version gate).
SUPPORTED_ADAPTER_SCHEMA_VERSIONS: tuple[int, ...] = (1,)

#: Device role vocabulary an adapter may declare.
KNOWN_DEVICE_ROLES: frozenset[str] = frozenset(
    {
        "camera",
        "ptz",
        "encoder",
        "dvr",
        "nvr",
        "vms",
        "intercom",
        "gateway",
        "unknown",
        "any",
    }
)

#: Authentication modes an adapter may declare it understands.
AUTH_MODE_VOCAB: frozenset[str] = frozenset(
    {
        "none",
        "basic",
        "digest",
        "bearer",
        "token",
        "ntlm",
        "negotiate",
        "vendor-handshake",
        "mtls",
    }
)

_PROTOCOL_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]*$")
_OPERATION_RE = re.compile(r"^[a-z0-9][a-z0-9_.:/-]*$")

#: verbs that mean "this changes device state"; they may never appear in a
#: safe read-only operation name.
_STATE_CHANGING_TOKENS: tuple[str, ...] = (
    "set", "write", "delete", "remove", "reboot", "shutdown", "move", "start",
    "stop", "reset", "upgrade", "update", "claim", "create", "change", "configure",
    "enable", "disable", "put", "post",
)
_TOKEN_RE = re.compile(r"(?:^|[_.:/-])(" + "|".join(_STATE_CHANGING_TOKENS) + r")(?:$|[_.:/-])")


class AdapterContractError(ValueError):
    """Raised when an adapter's declared contract is malformed or unsafe."""


class AdapterUnsupportedOperation(AdapterContractError):
    """Raised when an adapter is asked for an operation it does not support."""


class AdapterTransportError(RuntimeError):
    """Raised when an adapter has no transport to talk through."""


#: key fragments whose values are treated as secrets in evidence output.
DEFAULT_SECRET_KEY_TOKENS: tuple[str, ...] = (
    "password", "passwd", "secret", "token", "privatekey", "psk", "credential", "apikey",
)


def redact_mapping(
    values: dict[str, Any], *, secret_tokens: tuple[str, ...] = DEFAULT_SECRET_KEY_TOKENS
) -> dict[str, str]:
    """Stringify a mapping and mask values whose key looks secret-bearing."""
    redacted: dict[str, str] = {}
    for key, value in values.items():
        text = str(value)
        if any(token in str(key).casefold() for token in secret_tokens):
            redacted[str(key)] = "***"
        else:
            redacted[str(key)] = text[:400]
    return redacted


# --------------------------------------------------------------------------- auth / transport

class AuthScheme(str, Enum):
    """Authentication scheme an HTTP adapter may use."""

    NONE = "none"
    BASIC = "basic"
    DIGEST = "digest"


@dataclass(frozen=True, slots=True)
class AdapterCredentials:
    """Operator-supplied credentials.  Never logged in clear text."""

    username: str
    password: str

    def __post_init__(self) -> None:
        if not isinstance(self.username, str) or not self.username:
            raise ValueError("adapter credentials require a non-empty username")

    def redacted(self) -> str:
        return f"{self.username}:***"


@dataclass(slots=True)
class AdapterHttpResponse:
    """Minimal HTTP response exchanged between the engine and an adapter."""

    status_code: int
    headers: dict[str, str] = field(default_factory=dict)
    body: str = ""
    url: str = ""

    @property
    def ok(self) -> bool:
        return 200 <= self.status_code < 300

    @property
    def www_authenticate(self) -> str:
        return self.header("www-authenticate")

    def header(self, name: str) -> str:
        needle = name.lower()
        for key, value in self.headers.items():
            if key.lower() == needle:
                return value
        return ""


class HttpFetcher(Protocol):
    """Callable transport an HTTP adapter talks through.

    The engine adapts :class:`kamkatz.core.net.HttpProbe` to this protocol
    with :func:`probe_fetcher`; tests inject a fake.  Adapters only ever issue
    GET requests through it - there is deliberately no method argument.
    """

    async def __call__(
        self,
        url: str,
        *,
        credentials: AdapterCredentials | None = None,
        auth: AuthScheme = AuthScheme.NONE,
        headers: dict[str, str] | None = None,
    ) -> AdapterHttpResponse | None: ...


_AUTH_SCHEME_RE = re.compile(r"\b(Basic|Digest|Bearer|Negotiate|NTLM)\b", re.IGNORECASE)
_REALM_RE = re.compile(r'realm\s*=\s*"?([^",]+)"?', re.IGNORECASE)


def parse_auth_schemes(www_authenticate: str) -> list[AuthScheme]:
    """Every HTTP auth scheme offered in a ``WWW-Authenticate`` header."""
    found: list[AuthScheme] = []
    for name in _AUTH_SCHEME_RE.findall(www_authenticate or ""):
        scheme = {"basic": AuthScheme.BASIC, "digest": AuthScheme.DIGEST}.get(name.lower())
        if scheme is not None and scheme not in found:
            found.append(scheme)
    return found


def preferred_auth_scheme(www_authenticate: str) -> AuthScheme:
    """Pick the strongest offered scheme (digest over basic), else ``NONE``."""
    offered = parse_auth_schemes(www_authenticate)
    for candidate in (AuthScheme.DIGEST, AuthScheme.BASIC):
        if candidate in offered:
            return candidate
    return AuthScheme.NONE


def describe_auth_challenge(www_authenticate: str) -> dict[str, Any]:
    """Non-secret summary of a challenge: schemes and realm only."""
    return {
        "schemes": [scheme.value for scheme in parse_auth_schemes(www_authenticate)],
        "realm": (_REALM_RE.search(www_authenticate or "").group(1).strip()
                  if _REALM_RE.search(www_authenticate or "") else ""),
    }


def probe_fetcher(probe: Any) -> HttpFetcher:
    """Adapt an ``HttpProbe``-like object (async ``get``) into an :class:`HttpFetcher`.

    Credentials are only attached when both a scheme and credentials are given,
    so an anonymous probe stays anonymous.
    """

    async def fetch(
        url: str,
        *,
        credentials: AdapterCredentials | None = None,
        auth: AuthScheme = AuthScheme.NONE,
        headers: dict[str, str] | None = None,
    ) -> AdapterHttpResponse | None:
        if probe is None:
            return None
        kwargs: dict[str, Any] = {}
        if headers:
            kwargs["headers"] = dict(headers)
        if credentials is not None and auth is not AuthScheme.NONE:
            import httpx

            auth_cls = httpx.DigestAuth if auth is AuthScheme.DIGEST else httpx.BasicAuth
            kwargs["auth"] = auth_cls(credentials.username, credentials.password)
        response = await probe.get(url, **kwargs)
        if response is None:
            return None
        return AdapterHttpResponse(
            status_code=int(getattr(response, "status_code", 0) or 0),
            headers={
                str(key).lower(): str(value)
                for key, value in dict(getattr(response, "headers", {}) or {}).items()
            },
            body=str(getattr(response, "text", "") or ""),
            url=url,
        )

    return fetch


# --------------------------------------------------------------------------- runtime result

@dataclass(slots=True)
class AdapterTarget:
    """One endpoint an adapter is asked to inspect."""

    host: str
    port: int
    transport: str = "http"          # http | https | tcp

    @property
    def base_url(self) -> str:
        return f"{self.transport}://{self.host}:{self.port}"


@dataclass(slots=True)
class AdapterObservation:
    """An evidence-backed observation an adapter wants reported.

    Severity/confidence are plain strings here so the contract framework stays
    independent of the scan model; the engine maps them onto
    :class:`kamkatz.core.models.Severity` / ``Confidence``.
    """

    title: str
    severity: str = "info"            # info | low | medium | high | critical
    confidence: str = "likely"        # possible | likely | confirmed
    evidence: str = ""
    tags: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)
    matched_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "tags": list(self.tags),
            "extra": dict(self.extra),
            "matched_at": self.matched_at,
        }


@dataclass(slots=True)
class AdapterResult:
    """Uniform outcome of one adapter inspection."""

    protocol_id: str
    host: str
    port: int
    reachable: bool = False
    authenticated: bool = False
    auth_state: str = "not-tested"
    """none | basic | digest | vendor-handshake | required-not-supplied | failed | not-applicable"""
    model: str = ""
    firmware: str = ""
    serial: str = ""
    device_type: str = ""
    capabilities: dict[str, Any] = field(default_factory=dict)
    evidence: dict[str, Any] = field(default_factory=dict)
    observations: list[AdapterObservation] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    skipped: str = ""

    def observe(
        self,
        title: str,
        *,
        severity: str = "info",
        confidence: str = "likely",
        evidence: str = "",
        tags: list[str] | None = None,
        extra: dict[str, Any] | None = None,
        matched_at: str = "",
    ) -> AdapterObservation:
        observation = AdapterObservation(
            title=title,
            severity=severity,
            confidence=confidence,
            evidence=evidence,
            tags=list(tags or []),
            extra=dict(extra or {}),
            matched_at=matched_at,
        )
        self.observations.append(observation)
        return observation

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol_id": self.protocol_id,
            "host": self.host,
            "port": self.port,
            "reachable": self.reachable,
            "authenticated": self.authenticated,
            "auth_state": self.auth_state,
            "model": self.model,
            "firmware": self.firmware,
            "serial": self.serial,
            "device_type": self.device_type,
            "capabilities": dict(self.capabilities),
            "evidence": dict(self.evidence),
            "observations": [obs.to_dict() for obs in self.observations],
            "errors": list(self.errors),
            "skipped": self.skipped,
        }


# --------------------------------------------------------------------------- the contract

class VendorAdapter(ABC):
    """Base class for every vendor protocol adapter.

    The four identity attributes are class-level metadata; the operation and
    evidence declarations are classmethods so a contract can be inspected
    without constructing an adapter (and therefore without any transport).
    """

    protocol_id: ClassVar[str] = ""
    schema_version: ClassVar[int] = 1
    device_roles: ClassVar[tuple[str, ...]] = ()
    transport_requirements: ClassVar[tuple[str, ...]] = ()

    #: Vendor names this adapter applies to.  Aliases are lookup conveniences
    #: only; they never prove an OEM relationship by themselves.
    vendors: ClassVar[tuple[str, ...]] = ()

    #: OEM/ODM product family the adapter is maintained for (empty when the
    #: adapter does not model a family).
    oem_family: ClassVar[str] = ""

    #: Model-family prefixes/substrings this adapter understands.  Empty means
    #: family-agnostic (see :meth:`supports_model`).
    model_families: ClassVar[tuple[str, ...]] = ()

    #: Firmware families/versions this adapter has been validated against.
    #: Empty means no firmware-specific claim is made (the honest default).
    firmware_families: ClassVar[tuple[str, ...]] = ()

    #: Physical devices this adapter has actually been run against, recorded as
    #: ``"vendor model firmware"`` strings.  Empty means none - never imply
    #: field testing that did not happen.
    physical_devices_tested: ClassVar[tuple[str, ...]] = ()

    #: Honest caveats that travel with the contract (port hints, out-of-scope
    #: protocols, brand relationships, ...).
    notes: ClassVar[tuple[str, ...]] = ()

    # ------------------------------------------------------------------ declarations
    @classmethod
    def discovery_operations(cls) -> list[str]:
        return []

    @classmethod
    def fingerprint_operations(cls) -> list[str]:
        return []

    @classmethod
    def capability_extraction(cls) -> list[str]:
        return []

    @classmethod
    def safe_read_only_operations(cls) -> list[str]:
        return []

    @classmethod
    def authenticated_operations(cls) -> list[str]:
        return []

    @classmethod
    def intrusive_operations(cls) -> list[str]:
        """State-changing operations this adapter *knows how* to perform.

        Declared for planning only: the framework never enables them, and the
        contract always reports ``intrusive_enabled: False``.
        """
        return []

    # ------------------------------------------------------------------ capability declaration
    @classmethod
    def auth_modes(cls) -> list[str]:
        """Authentication modes the adapter understands (from ``AUTH_MODE_VOCAB``)."""
        return ["none"]

    @classmethod
    def capability_map(cls) -> dict[str, Any]:
        """What the adapter can discover, mapped to how it is obtained.

        Keys are capability names (``device_info``, ``stream_uri`` ...), values
        describe the source (endpoint path, protocol operation) or ``"unknown"``.
        """
        return {}

    @classmethod
    def evidence_emitted(cls) -> list[str]:
        """Structured evidence keys the adapter writes into its result."""
        return ["paths", "fingerprint", "auth_challenge"]

    @classmethod
    def unsupported_operations(cls) -> list[str]:
        """Operations the adapter explicitly refuses to perform.

        Declared refusals are surfaced to the caller and rejected at runtime by
        :meth:`require_supported_operation`; they can never overlap supported
        operations.
        """
        return []

    @classmethod
    def read_only_operations(cls) -> list[str]:
        """Every operation that does not change device state."""
        operations = list(cls.safe_read_only_operations())
        for operation in cls.authenticated_operations():
            if operation not in operations:
                operations.append(operation)
        return operations

    @classmethod
    def state_changing_operations(cls) -> list[str]:
        """Operations that would change device state (never enabled by default)."""
        return list(cls.intrusive_operations())

    @classmethod
    def capability_declaration(cls) -> dict[str, Any]:
        """The full read-only/state-changing capability declaration."""
        requirements = cls.rate_timeout_requirements()
        return {
            "protocol_id": cls.protocol_id,
            "read_only_operations": _normalise_ops(cls.read_only_operations()),
            "state_changing_operations": _normalise_ops(cls.state_changing_operations()),
            "auth_modes": _normalise_ops(cls.auth_modes()),
            "timeouts": {
                "request_timeout_seconds": requirements.get("request_timeout_seconds"),
                "connect_timeout_seconds": requirements.get("connect_timeout_seconds"),
            },
            "rate_limits": {
                "max_requests_per_host": requirements.get("max_requests_per_host"),
                "min_delay_between_requests": requirements.get("min_delay_between_requests"),
                "credential_lockout_aware": requirements.get("credential_lockout_aware"),
            },
            "capability_map": dict(cls.capability_map()),
            "evidence_emitted": _normalise_ops(cls.evidence_emitted()),
            "unsupported_operations": _normalise_ops(cls.unsupported_operations()),
            "notes": list(cls.notes),
        }

    @classmethod
    def require_supported_operation(
        cls,
        operation: str,
        *,
        authenticated: bool = False,
        allow_intrusive: bool = False,
    ) -> None:
        """Raise unless ``operation`` is declared and enabled under the posture.

        Explicit refusal is the point: an adapter never silently no-ops an
        unsupported request.
        """
        if operation in cls.unsupported_operations():
            raise AdapterUnsupportedOperation(
                f"{cls.protocol_id}: operation {operation!r} is explicitly unsupported"
            )
        enabled = cls.enabled_operations(
            authenticated=authenticated, allow_intrusive=allow_intrusive
        )
        if operation not in enabled:
            raise AdapterUnsupportedOperation(
                f"{cls.protocol_id}: operation {operation!r} is not enabled "
                f"(authenticated={authenticated}, allow_intrusive={allow_intrusive})"
            )

    @classmethod
    def rejects_operation(cls, operation: str) -> bool:
        """True when the adapter explicitly refuses ``operation``."""
        return operation in cls.unsupported_operations()

    @classmethod
    def rate_timeout_requirements(cls) -> dict[str, Any]:
        return {
            "request_timeout_seconds": 4.0,
            "connect_timeout_seconds": 2.0,
            "max_requests_per_host": 16,
            "min_delay_between_requests": 0.0,
            "max_frames_per_query": 16,
            "credential_lockout_aware": True,
            "retry_policy": "bounded-backoff-only-on-transport-errors",
        }

    @classmethod
    def result_evidence_schema(cls) -> dict[str, Any]:
        return {
            "type": "object",
            "required": ["protocol_id", "host", "port", "reachable", "auth_state"],
            "properties": {
                "protocol_id": {"type": "string"},
                "host": {"type": "string"},
                "port": {"type": "integer"},
                "reachable": {"type": "boolean"},
                "authenticated": {"type": "boolean"},
                "auth_state": {"type": "string"},
                "model": {"type": "string"},
                "firmware": {"type": "string"},
                "serial": {"type": "string"},
                "device_type": {"type": "string"},
                "capabilities": {"type": "object"},
                "evidence": {"type": "object"},
                "observations": {"type": "array"},
                "errors": {"type": "array"},
                "skipped": {"type": "string"},
            },
        }

    @classmethod
    def fixtures(cls) -> list[str]:
        """Names of the mocked-device fixtures this adapter is tested with."""
        return []

    @classmethod
    def unknowns(cls) -> list[str]:
        """Behaviour this adapter deliberately does not claim to know."""
        return []

    # ------------------------------------------------------------------ runtime
    @abstractmethod
    async def inspect(
        self, target: AdapterTarget, credentials: AdapterCredentials | None = None
    ) -> AdapterResult:
        """Inspect one target using safe read-only operations only."""

    @classmethod
    def for_engine(cls, probe: Any | None = None) -> VendorAdapter:
        """Build an adapter instance for the scan engine.

        HTTP adapters override this to receive a probe-backed fetcher; adapters
        with their own transport (or an injectable one) use the default.
        """
        return cls()

    # ------------------------------------------------------------------ contract helpers
    @classmethod
    def supports_schema_version(cls, version: int) -> bool:
        """Version gate: is ``version`` a contract version this framework understands?"""
        if isinstance(version, bool) or not isinstance(version, int):
            return False
        return version in SUPPORTED_ADAPTER_SCHEMA_VERSIONS

    @classmethod
    def supports_model(cls, model: str) -> bool:
        """Model-aware gate.

        Returns ``True`` when the adapter declares no model families, when no
        model is known yet, or when ``model`` matches a declared family.
        """
        families = [family.casefold() for family in cls.model_families if family]
        if not families:
            return True
        needle = (model or "").strip().casefold()
        if not needle:
            return True
        return any(family in needle or needle in family for family in families)

    @classmethod
    def supports_firmware(cls, firmware: str) -> bool:
        """Firmware-aware gate, mirroring :meth:`supports_model`.

        Returns ``True`` when the adapter declares no firmware families (no
        firmware-specific claim) or when ``firmware`` matches a declared one.
        """
        families = [family.casefold() for family in cls.firmware_families if family]
        if not families:
            return True
        needle = (firmware or "").strip().casefold()
        if not needle:
            return True
        return any(family in needle or needle in family for family in families)

    @classmethod
    def enabled_operations(
        cls, *, authenticated: bool = False, allow_intrusive: bool = False
    ) -> list[str]:
        """Operations available under the given posture (safe by default)."""
        operations = list(cls.safe_read_only_operations())
        if authenticated:
            for op in cls.authenticated_operations():
                if op not in operations:
                    operations.append(op)
        if allow_intrusive:
            for op in cls.intrusive_operations():
                if op not in operations:
                    operations.append(op)
        return operations

    @classmethod
    def require_safe_operation(cls, operation: str) -> None:
        """Raise unless ``operation`` is declared and not intrusive."""
        if operation in cls.intrusive_operations():
            raise AdapterContractError(
                f"{cls.protocol_id}: {operation!r} is intrusive and disabled by default"
            )
        declared = set(cls.safe_read_only_operations()) | set(cls.authenticated_operations())
        if operation not in declared:
            raise AdapterContractError(
                f"{cls.protocol_id}: operation {operation!r} is not declared by the adapter"
            )

    @classmethod
    def contract_errors(cls) -> list[str]:
        """Every way this adapter's declaration violates the contract."""
        errors: list[str] = []
        protocol_id = cls.protocol_id or ""
        if not protocol_id:
            errors.append("protocol_id is required")
        elif not _PROTOCOL_ID_RE.match(protocol_id):
            errors.append(
                f"protocol_id {protocol_id!r} must be lowercase [a-z0-9_.-], starting alphanumeric"
            )
        if not isinstance(cls.schema_version, int) or cls.schema_version < 1:
            errors.append("schema_version must be a positive integer")
        elif not cls.supports_schema_version(cls.schema_version):
            errors.append(
                f"unsupported adapter schema_version {cls.schema_version}; "
                f"supported: {list(SUPPORTED_ADAPTER_SCHEMA_VERSIONS)}"
            )

        roles = _normalise_ops(cls.device_roles)
        if not roles:
            errors.append("device_roles must not be empty")
        unknown_roles = sorted(set(roles) - KNOWN_DEVICE_ROLES)
        if unknown_roles:
            errors.append(f"unknown device roles: {unknown_roles}")

        transports = _normalise_ops(cls.transport_requirements)
        if not transports:
            errors.append("transport_requirements must not be empty")

        safe = _normalise_ops(cls.safe_read_only_operations())
        authenticated = _normalise_ops(cls.authenticated_operations())
        intrusive = _normalise_ops(cls.intrusive_operations())
        if not safe:
            errors.append("at least one safe read-only operation is required")

        overlap = sorted(set(safe) & set(intrusive))
        if overlap:
            errors.append(f"operations declared both safe and intrusive: {overlap}")

        for category, operations in (
            ("discovery", _normalise_ops(cls.discovery_operations())),
            ("fingerprint", _normalise_ops(cls.fingerprint_operations())),
            ("capability", _normalise_ops(cls.capability_extraction())),
            ("safe", safe),
            ("authenticated", authenticated),
            ("intrusive", intrusive),
        ):
            for operation in operations:
                if not _OPERATION_RE.match(operation):
                    errors.append(f"{category} operation {operation!r} is not a valid name")
        for operation in safe:
            if _TOKEN_RE.search(operation):
                errors.append(
                    f"safe read-only operation {operation!r} looks state-changing; "
                    "declare it as intrusive instead"
                )

        auth_modes = _normalise_ops(cls.auth_modes())
        if not auth_modes:
            errors.append("auth_modes must not be empty")
        unknown_auth = sorted(set(auth_modes) - AUTH_MODE_VOCAB)
        if unknown_auth:
            errors.append(f"unknown auth modes: {unknown_auth}")

        unsupported = _normalise_ops(cls.unsupported_operations())
        for operation in unsupported:
            if not _OPERATION_RE.match(operation):
                errors.append(f"unsupported operation {operation!r} is not a valid name")
        supported = set(safe) | set(authenticated) | set(intrusive)
        supported |= set(_normalise_ops(cls.discovery_operations()))
        supported |= set(_normalise_ops(cls.fingerprint_operations()))
        supported |= set(_normalise_ops(cls.capability_extraction()))
        overlap_unsupported = sorted(set(unsupported) & supported)
        if overlap_unsupported:
            errors.append(
                f"operations declared both supported and unsupported: {overlap_unsupported}"
            )

        capability_map = cls.capability_map()
        if not isinstance(capability_map, dict):
            errors.append("capability_map must be a mapping")
        else:
            for key, value in capability_map.items():
                if not isinstance(key, str) or not key:
                    errors.append("capability_map keys must be non-empty strings")
                if not isinstance(value, (str, int, float, bool, list, dict, type(None))):
                    errors.append(f"capability_map[{key!r}] has an unsupported value type")

        for name in _normalise_ops(cls.evidence_emitted()):
            if not _OPERATION_RE.match(name):
                errors.append(f"evidence key {name!r} is not a valid identifier")
        return errors

    @classmethod
    def contract(cls) -> dict[str, Any]:
        """The full declared contract, validated against the safety invariants."""
        errors = cls.contract_errors()
        if errors:
            raise AdapterContractError(f"{cls.__name__}: " + "; ".join(errors))
        return {
            "protocol_id": cls.protocol_id,
            "schema_version": cls.schema_version,
            "contract_schema_version": CONTRACT_SCHEMA_VERSION,
            "vendors": _normalise_ops(cls.vendors),
            "oem_family": cls.oem_family,
            "device_roles": _normalise_ops(cls.device_roles),
            "transport_requirements": _normalise_ops(cls.transport_requirements),
            "model_families": _normalise_ops(cls.model_families),
            "firmware_families": _normalise_ops(cls.firmware_families),
            "physical_devices_tested": _normalise_ops(cls.physical_devices_tested),
            "discovery_operations": _normalise_ops(cls.discovery_operations()),
            "fingerprint_operations": _normalise_ops(cls.fingerprint_operations()),
            "capability_extraction": _normalise_ops(cls.capability_extraction()),
            "safe_read_only_operations": _normalise_ops(cls.safe_read_only_operations()),
            "authenticated_operations": _normalise_ops(cls.authenticated_operations()),
            "intrusive_operations": _normalise_ops(cls.intrusive_operations()),
            "intrusive_enabled": False,
            "safe_by_default": True,
            "read_only_default": True,
            "read_only_operations": _normalise_ops(cls.read_only_operations()),
            "state_changing_operations": _normalise_ops(cls.state_changing_operations()),
            "auth_modes": _normalise_ops(cls.auth_modes()),
            "capability_map": dict(cls.capability_map()),
            "evidence_emitted": _normalise_ops(cls.evidence_emitted()),
            "unsupported_operations": _normalise_ops(cls.unsupported_operations()),
            "rate_timeout_requirements": dict(cls.rate_timeout_requirements()),
            "result_evidence_schema": dict(cls.result_evidence_schema()),
            "fixtures": _normalise_ops(cls.fixtures()),
            "unknowns": list(cls.unknowns()),
            "notes": list(cls.notes),
        }


def _normalise_ops(value: Any) -> list[str]:
    """Normalise a declaration into a list of strings (order preserved)."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    return [str(item) for item in value]


# --------------------------------------------------------------------------- registry

class AdapterRegistry:
    """Registry of vendor adapters, keyed by ``protocol_id``.

    Registration is the enforcement point: the adapter's contract is
    validated (including the schema-version gate) before it is stored, and a
    duplicate ``protocol_id`` is rejected rather than silently overwritten.
    """

    def __init__(self) -> None:
        self._adapters: dict[str, type[VendorAdapter]] = {}

    def register(self, adapter: type[VendorAdapter]) -> type[VendorAdapter]:
        contract = adapter.contract()          # validates + version gate
        protocol_id = contract["protocol_id"]
        if protocol_id in self._adapters:
            raise AdapterContractError(
                f"adapter {protocol_id!r} is already registered "
                f"({self._adapters[protocol_id].__name__})"
            )
        self._adapters[protocol_id] = adapter
        return adapter

    def get(self, protocol_id: str) -> type[VendorAdapter] | None:
        return self._adapters.get(protocol_id)

    def all_adapters(self) -> list[type[VendorAdapter]]:
        return list(self._adapters.values())

    def for_vendor(self, vendor: str) -> list[type[VendorAdapter]]:
        """Adapters whose declared vendors match ``vendor``.

        Matching is exact, or a containment match when both names are at
        least four characters - so ``"Hikvision"`` matches
        ``"Hikvision Digital Technology"`` but a two-letter token cannot
        match half the registry.
        """
        needle = (vendor or "").strip().casefold()
        if not needle:
            return []
        matched: list[type[VendorAdapter]] = []
        for adapter in self._adapters.values():
            names = [name.casefold() for name in adapter.vendors if name]
            if any(_vendor_names_match(needle, name) for name in names):
                matched.append(adapter)
        return matched

    def for_schema_version(self, version: int) -> list[type[VendorAdapter]]:
        """Version-gated view: adapters declaring exactly ``version``."""
        return [a for a in self._adapters.values() if a.schema_version == version]

    def protocol_ids(self) -> list[str]:
        return list(self._adapters)

    def __len__(self) -> int:
        return len(self._adapters)

    def __contains__(self, protocol_id: object) -> bool:
        return protocol_id in self._adapters


def _vendor_names_match(needle: str, name: str) -> bool:
    if needle == name:
        return True
    if len(needle) < 4 or len(name) < 4:
        return False
    return needle in name or name in needle
