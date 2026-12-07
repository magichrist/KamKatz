"""Normalized camera-control provider contract plus shared scaffolding.

Every provider - ONVIF, vendor HTTP, or read-only - exposes the same async
surface: discover controls, read state, resolve ranges, validate a request,
execute it and stop it.  Capability metadata is normalized into canonical
:mod:`~kamkatz.camera.hardware.capabilities` types; raw vendor exchanges are
kept separately in :class:`RestrictedDiagnostics`, always redacted, so an
operator can audit what was sent without leaking credentials into reports.

Providers never hold credentials in evidence.  A vendor transport receives an
:class:`~kamkatz.recon.adapters.base.AdapterCredentials` only for the duration
of a request, exactly like the recon adapters it reuses.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from typing import Any, ClassVar, Protocol, runtime_checkable

from kamkatz.evidence.redaction import Redactor
from kamkatz.recon.adapters.base import AdapterCredentials, AdapterHttpResponse, AuthScheme

from ..capabilities import (
    Capability,
    CapabilityCategory,
    DiscoveryStatus,
    ValueRange,
)
from ..models import (
    ConfirmationClass,
    ControlState,
    OperationOutcome,
    OperationRequest,
    OperationResult,
    OperationRisk,
    ProviderError,
    UnsupportedOperationError,
    ValidationResult,
    utc_now,
)

__all__ = [
    "BaseControlProvider",
    "CameraControlProvider",
    "ControlSpec",
    "HttpVendorProvider",
    "ProviderMetadata",
    "RawExchange",
    "RestrictedDiagnostics",
    "VendorHttpTransport",
    "default_value_writer",
    "parse_spec_value",
    "recording_send",
]

#: Longest request/response text kept in diagnostics.
MAX_EVIDENCE_CHARS = 4_000
_NUMBER_RE = re.compile(r"-?\d+(?:\.\d+)?")
_TRUE_WORDS = frozenset({"true", "on", "1", "yes", "open", "active"})
_FALSE_WORDS = frozenset({"false", "off", "0", "no", "close", "inactive"})


# ------------------------------------------------------------------ metadata


@dataclass(frozen=True, slots=True)
class ProviderMetadata:
    """Identity and declared reach of one control provider."""

    provider_id: str
    vendor: str
    protocol: str
    protocol_version: str = ""
    categories: tuple[CapabilityCategory, ...] = ()
    writable: bool = False
    notes: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.provider_id, str) or not self.provider_id.strip():
            raise ValueError("provider_id must be a non-empty string")
        if not isinstance(self.vendor, str) or not self.vendor.strip():
            raise ValueError("vendor must be a non-empty string")
        if not isinstance(self.protocol, str) or not self.protocol.strip():
            raise ValueError("protocol must be a non-empty string")

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_id": self.provider_id,
            "vendor": self.vendor,
            "protocol": self.protocol,
            "protocol_version": self.protocol_version,
            "categories": [category.value for category in self.categories],
            "writable": self.writable,
            "notes": self.notes,
        }


# ------------------------------------------------------------------ diagnostics


@dataclass(frozen=True, slots=True)
class RawExchange:
    """One raw vendor request/response pair, kept for restricted diagnostics.

    The fields are redacted when the exchange is recorded; the object never
    holds an authorization header or a credential.
    """

    exchange_id: str
    provider_id: str
    operation: str
    request: str
    response_status: int | None = None
    response: str = ""
    recorded_at: str = field(default_factory=utc_now)

    def to_dict(self) -> dict[str, Any]:
        return {
            "exchange_id": self.exchange_id,
            "provider_id": self.provider_id,
            "operation": self.operation,
            "request": self.request,
            "response_status": self.response_status,
            "response": self.response,
            "recorded_at": self.recorded_at,
        }


class RestrictedDiagnostics:
    """Bounded store of redacted raw exchanges from every provider.

    Redaction happens at record time with the shared
    :class:`~kamkatz.evidence.redaction.Redactor`, so a secret registered
    later cannot resurrect an earlier leak; the oldest exchange is dropped once
    the cap is reached.
    """

    def __init__(
        self,
        redactor: Redactor | None = None,
        *,
        max_exchanges: int = 200,
    ) -> None:
        if isinstance(max_exchanges, bool) or not isinstance(max_exchanges, int) or max_exchanges < 1:
            raise ValueError("max_exchanges must be a positive integer")
        self._redactor = redactor if redactor is not None else Redactor()
        self._max_exchanges = max_exchanges
        self._exchanges: list[RawExchange] = []

    @property
    def redactor(self) -> Redactor:
        return self._redactor

    def add_secret(self, value: str) -> None:
        """Register a value that must never survive into stored evidence."""
        self._redactor.add_secret(value)

    def record(self, exchange: RawExchange) -> RawExchange:
        """Redact, truncate and store one exchange; returns the stored copy."""
        if not isinstance(exchange, RawExchange):
            raise TypeError("only RawExchange values can be recorded")
        stored = RawExchange(
            exchange_id=exchange.exchange_id,
            provider_id=exchange.provider_id,
            operation=exchange.operation,
            request=self._clean(exchange.request),
            response_status=exchange.response_status,
            response=self._clean(exchange.response),
            recorded_at=exchange.recorded_at,
        )
        self._exchanges.append(stored)
        if len(self._exchanges) > self._max_exchanges:
            del self._exchanges[: len(self._exchanges) - self._max_exchanges]
        return stored

    def _clean(self, text: str) -> str:
        value = text if isinstance(text, str) else str(text)
        return self._redactor.redact_text(value)[:MAX_EVIDENCE_CHARS]

    @property
    def exchanges(self) -> tuple[RawExchange, ...]:
        return tuple(self._exchanges)

    def export(self) -> list[dict[str, Any]]:
        """JSON-ready redacted exchanges."""
        return [exchange.to_dict() for exchange in self._exchanges]

    def clear(self) -> None:
        self._exchanges.clear()

    def __len__(self) -> int:
        return len(self._exchanges)


# ------------------------------------------------------------------ transport


class VendorHttpTransport(Protocol):
    """Injected HTTP transport used by vendor providers.

    It mirrors the recon adapter fetcher but allows a method and a body, so a
    provider can issue a bounded ``PUT``/``POST`` control write.  Tests inject a
    fake; production adapts a guarded client.
    """

    async def __call__(
        self,
        method: str,
        url: str,
        *,
        credentials: AdapterCredentials | None = None,
        auth: AuthScheme = AuthScheme.NONE,
        headers: Mapping[str, str] | None = None,
        body: str | None = None,
    ) -> AdapterHttpResponse | None: ...


# ------------------------------------------------------------------ contract


@runtime_checkable
class CameraControlProvider(Protocol):
    """One normalized camera-control provider.

    Implementations must reject unsupported operations explicitly (raise or
    return a ``REJECTED`` result) instead of pretending success.
    """

    @property
    def metadata(self) -> ProviderMetadata: ...

    async def discover_controls(self) -> list[Capability]: ...

    async def read_state(self, capability_id: str) -> ControlState: ...

    async def get_supported_ranges(self, capability_id: str) -> ValueRange | None: ...

    async def validate_operation(self, request: OperationRequest) -> ValidationResult: ...

    async def execute_operation(self, request: OperationRequest) -> OperationResult: ...

    async def stop_operation(self, capability_id: str | None = None) -> None: ...


# ------------------------------------------------------------------ base provider


class BaseControlProvider:
    """Shared, safe-by-default provider behavior.

    Subclasses populate ``self._capabilities`` during discovery; everything
    else defaults to "read what is known, reject what is not".
    """

    METADATA: ClassVar[ProviderMetadata]

    def __init__(self, *, diagnostics: RestrictedDiagnostics | None = None) -> None:
        self._diagnostics = (
            diagnostics if diagnostics is not None else RestrictedDiagnostics()
        )
        self._capabilities: dict[str, Capability] = {}

    @property
    def metadata(self) -> ProviderMetadata:
        return self.METADATA

    @property
    def diagnostics(self) -> RestrictedDiagnostics:
        return self._diagnostics

    @property
    def provider_id(self) -> str:
        return self.metadata.provider_id

    # -- capability bookkeeping ---------------------------------------------
    def _store(self, capability: Capability) -> Capability:
        self._capabilities[capability.capability_id] = capability
        return capability

    def _mark_verified(self, capability_id: str, evidence: str) -> Capability | None:
        """Promote to VERIFIED only after a successful write + readback."""
        capability = self._capabilities.get(capability_id)
        if capability is None:
            return None
        refs = capability.evidence_refs
        promoted = Capability(
            capability_id=capability.capability_id,
            name=capability.name,
            category=capability.category,
            provider=capability.provider,
            protocol_version=capability.protocol_version,
            discovery_status=DiscoveryStatus.VERIFIED,
            readable=capability.readable,
            writable=capability.writable,
            current_value=capability.current_value,
            current_value_at=capability.current_value_at,
            value_range=capability.value_range,
            evidence_refs=(*refs, evidence) if evidence not in refs else refs,
            confidence=max(capability.confidence, 0.99),
            risk=capability.risk,
            confirmation_class=capability.confirmation_class,
        )
        self._capabilities[capability_id] = promoted
        return promoted

    def capabilities(self) -> list[Capability]:
        return sorted(self._capabilities.values(), key=lambda cap: cap.capability_id)

    # -- normalized contract -------------------------------------------------
    async def discover_controls(self) -> list[Capability]:
        """Return capabilities discovered so far (no automatic movement)."""
        return self.capabilities()

    async def read_state(self, capability_id: str) -> ControlState:
        self._require(capability_id)
        return ControlState.unknown(capability_id, source=self.provider_id)

    async def get_supported_ranges(self, capability_id: str) -> ValueRange | None:
        capability = self._require(capability_id)
        return capability.value_range

    async def validate_operation(self, request: OperationRequest) -> ValidationResult:
        capability = self._capabilities.get(request.capability_id)
        if capability is None:
            return ValidationResult.reject(f"unsupported control: {request.capability_id!r}")
        if not capability.writable:
            return ValidationResult.reject(
                f"control {request.capability_id!r} is not writable on this device"
            )
        if request.value is None:
            return ValidationResult.reject("a value is required for a control write")
        value_range = capability.value_range
        if value_range is not None:
            normalized = _normalize_value(value_range, request.value)
            if normalized is None:
                return ValidationResult.reject(
                    f"value {request.value!r} is outside the supported range "
                    f"({value_range.describe()})"
                )
            return ValidationResult(allowed=True, reason="validated", normalized_value=normalized)
        return ValidationResult(allowed=True, reason="validated", normalized_value=request.value)

    async def execute_operation(self, request: OperationRequest) -> OperationResult:
        return OperationResult(
            outcome=OperationOutcome.REJECTED,
            capability_id=request.capability_id,
            provider=self.provider_id,
            requested_value=request.value,
            reason=f"{self.provider_id}: control execution is not implemented for this provider",
        )

    async def stop_operation(self, capability_id: str | None = None) -> None:
        """Default: nothing to stop; providers with motion override this."""
        return None

    def _require(self, capability_id: str) -> Capability:
        capability = self._capabilities.get(capability_id)
        if capability is None:
            raise UnsupportedOperationError(
                f"{self.provider_id}: unsupported control {capability_id!r}"
            )
        return capability


def _normalize_value(value_range: ValueRange, value: Any) -> Any | None:
    """Coerce ``value`` into the range's domain, or return ``None``."""
    if value_range.is_enum:
        text = str(value)
        for candidate in value_range.enum_values:
            if candidate.casefold() == text.casefold():
                return candidate
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number: float = float(value)
    else:
        try:
            number = float(str(value))
        except (TypeError, ValueError):
            return None
    return number if value_range.contains(number) else None


# ------------------------------------------------------------------ control spec


@dataclass(frozen=True, slots=True)
class ControlSpec:
    """Declarative description of one vendor control endpoint.

    ``read_path``/``write_path`` are relative to the provider base URL.  An
    empty ``read_path`` means the provider explicitly does not support the
    control; an empty ``write_path`` makes it read-only.  Parsers and writers
    keep vendor wire formats out of the normalized models.
    """

    capability_id: str
    name: str
    category: CapabilityCategory
    read_path: str = ""
    write_path: str = ""
    write_method: str = "PUT"
    value_kind: str = "enum"
    enum_values: tuple[str, ...] = ()
    minimum: float | None = None
    maximum: float | None = None
    step: float | None = None
    units: str = ""
    risk: OperationRisk = OperationRisk.LOW
    confirmation: ConfirmationClass = ConfirmationClass.NONE
    protocol_version: str = ""
    parser: Callable[[str], Any] | None = None
    writer: Callable[[Any], str] | None = None
    write_path_builder: Callable[[Any], str] | None = None
    evidence: str = ""

    def __post_init__(self) -> None:
        if self.value_kind not in ("enum", "number", "boolean", "object", "text"):
            raise ValueError(f"unknown value_kind: {self.value_kind!r}")
        if self.value_kind == "enum" and self.read_path and not self.enum_values:
            raise ValueError("an enum control must declare its values")
        if self.write_path and not self.read_path:
            raise ValueError("a writable control needs a read path for before/after state")

    @property
    def writable(self) -> bool:
        return bool(self.write_path)

    def value_range(self) -> ValueRange | None:
        """The declared range, or ``None`` when the device range is unknown."""
        if self.enum_values:
            return ValueRange(enum_values=self.enum_values, units=self.units)
        if self.minimum is not None or self.maximum is not None:
            return ValueRange(
                minimum=self.minimum,
                maximum=self.maximum,
                step=self.step,
                units=self.units,
            )
        return None


def parse_spec_value(spec: ControlSpec, text: str) -> Any:
    """Extract a normalized value from a vendor response body."""
    if spec.parser is not None:
        return spec.parser(text)
    if not text:
        return None
    lowered = text.casefold()
    if spec.value_kind == "enum":
        for candidate in spec.enum_values:
            if candidate.casefold() in lowered:
                return candidate
        return None
    if spec.value_kind == "boolean":
        for word in _TRUE_WORDS:
            if word in lowered:
                return True
        for word in _FALSE_WORDS:
            if word in lowered:
                return False
        return None
    if spec.value_kind == "number":
        match = _NUMBER_RE.search(text)
        if match is None:
            return None
        number = float(match.group(0))
        return int(number) if number.is_integer() else number
    if spec.value_kind == "object":
        return None
    return text.strip()[:200] or None


def default_value_writer(spec: ControlSpec, value: Any) -> str:
    """Render a value for a vendor that accepts a plain scalar body."""
    if spec.value_kind == "boolean":
        return "true" if value else "false"
    return str(value)


# ------------------------------------------------------------------ HTTP vendor provider


class HttpVendorProvider(BaseControlProvider):
    """Base for providers that speak an HTTP control API through a transport.

    Discovery and state reads are ``GET`` requests against declared paths.  A
    write is only sent after the caller validated and confirmed it; the raw
    exchange is always recorded in restricted diagnostics.
    """

    METADATA: ClassVar[ProviderMetadata]

    def __init__(
        self,
        base_url: str,
        transport: VendorHttpTransport | None = None,
        *,
        credentials: AdapterCredentials | None = None,
        auth: AuthScheme = AuthScheme.NONE,
        diagnostics: RestrictedDiagnostics | None = None,
    ) -> None:
        super().__init__(diagnostics=diagnostics)
        self._base_url = base_url.rstrip("/")
        self._transport = transport
        self._credentials = credentials
        self._auth = auth

    # -- specs ---------------------------------------------------------------
    def control_specs(self) -> tuple[ControlSpec, ...]:
        """Vendor endpoints this provider understands; overridden per vendor."""
        return ()

    def _spec(self, capability_id: str) -> ControlSpec | None:
        for spec in self.control_specs():
            if spec.capability_id == capability_id:
                return spec
        return None

    # -- transport -----------------------------------------------------------
    async def _request(
        self,
        method: str,
        path: str,
        *,
        body: str | None = None,
        operation: str = "",
    ) -> AdapterHttpResponse | None:
        if self._transport is None:
            raise ProviderError(f"{self.provider_id}: no HTTP transport configured")
        url = path if path.startswith(("http://", "https://")) else self._base_url + path
        response = await self._transport(
            method.upper(),
            url,
            credentials=self._credentials,
            auth=self._auth,
            headers={"Accept": "application/xml, text/xml, application/json, */*"},
            body=body,
        )
        self._record(operation or f"{method.upper()} {path}", method, url, body, response)
        return response

    def _record(
        self,
        operation: str,
        method: str,
        url: str,
        body: str | None,
        response: AdapterHttpResponse | None,
    ) -> None:
        request = f"{method.upper()} {url}"
        if body:
            request += f"\n{body}"
        self._diagnostics.record(
            RawExchange(
                exchange_id=f"{self.provider_id}-{len(self._diagnostics) + 1}",
                provider_id=self.provider_id,
                operation=operation,
                request=request,
                response_status=None if response is None else response.status_code,
                response="" if response is None else response.body,
            )
        )

    # -- discovery -----------------------------------------------------------
    async def discover_controls(self) -> list[Capability]:
        """Probe every declared spec once; never moves or toggles anything."""
        for spec in self.control_specs():
            capability = await self._probe_spec(spec)
            self._store(capability)
        return self.capabilities()

    async def _probe_spec(self, spec: ControlSpec) -> Capability:
        if not spec.read_path:
            return Capability(
                capability_id=spec.capability_id,
                name=spec.name,
                category=spec.category,
                provider=self.provider_id,
                protocol_version=spec.protocol_version or self.metadata.protocol_version,
                discovery_status=DiscoveryStatus.UNSUPPORTED,
                readable=False,
                writable=False,
                risk=spec.risk,
                confirmation_class=spec.confirmation,
                evidence_refs=(spec.evidence or f"{self.provider_id}:no documented endpoint",),
            )
        try:
            response = await self._request(
                "GET", spec.read_path, operation=f"discover:{spec.capability_id}"
            )
        except ProviderError as exc:
            return self._spec_capability(
                spec,
                DiscoveryStatus.UNKNOWN,
                readable=False,
                writable=False,
                evidence=f"{self.provider_id}:transport-error:{exc}",
            )
        if response is None:
            return self._spec_capability(
                spec,
                DiscoveryStatus.UNKNOWN,
                readable=False,
                writable=False,
                evidence=f"{self.provider_id}:no-response",
            )
        if response.status_code in (401, 403):
            return self._spec_capability(
                spec,
                DiscoveryStatus.ADVERTISED,
                readable=False,
                writable=spec.writable,
                evidence=f"{self.provider_id}:auth-required:{spec.read_path}",
            )
        if response.status_code in (404, 405):
            return self._spec_capability(
                spec,
                DiscoveryStatus.UNSUPPORTED,
                readable=False,
                writable=False,
                evidence=f"{self.provider_id}:http-{response.status_code}:{spec.read_path}",
            )
        if not response.ok:
            return self._spec_capability(
                spec,
                DiscoveryStatus.UNKNOWN,
                readable=False,
                writable=False,
                evidence=f"{self.provider_id}:http-{response.status_code}:{spec.read_path}",
            )
        value = parse_spec_value(spec, response.body)
        return self._spec_capability(
            spec,
            DiscoveryStatus.OBSERVED,
            readable=value is not None,
            writable=spec.writable,
            value=value,
            evidence=spec.evidence or f"{self.provider_id}:GET:{spec.read_path}",
        )

    def _spec_capability(
        self,
        spec: ControlSpec,
        status: DiscoveryStatus,
        *,
        readable: bool,
        writable: bool,
        value: Any = None,
        evidence: str = "",
    ) -> Capability:
        return Capability(
            capability_id=spec.capability_id,
            name=spec.name,
            category=spec.category,
            provider=self.provider_id,
            protocol_version=spec.protocol_version or self.metadata.protocol_version,
            discovery_status=status,
            readable=readable,
            writable=writable,
            current_value=value,
            current_value_at=utc_now() if readable else "",
            value_range=spec.value_range(),
            evidence_refs=(evidence,) if evidence else (),
            confidence=0.9 if readable else (0.6 if status is DiscoveryStatus.ADVERTISED else 0.3),
            risk=spec.risk,
            confirmation_class=spec.confirmation,
        )

    # -- reads ---------------------------------------------------------------
    async def read_state(self, capability_id: str) -> ControlState:
        spec = self._spec(capability_id)
        if spec is None or not spec.read_path:
            raise UnsupportedOperationError(
                f"{self.provider_id}: {capability_id!r} is not readable"
            )
        response = await self._request(
            "GET", spec.read_path, operation=f"read:{capability_id}"
        )
        if response is None or not response.ok:
            return ControlState.unknown(capability_id, source=self.provider_id)
        value = parse_spec_value(spec, response.body)
        state = ControlState(
            capability_id=capability_id,
            value=value,
            readable=value is not None,
            observed_at=utc_now(),
            source=self.provider_id,
        )
        capability = self._capabilities.get(capability_id)
        if capability is not None and state.readable:
            self._capabilities[capability_id] = capability.with_state(
                state.value, state.observed_at
            )
        return state

    # -- writes --------------------------------------------------------------
    async def execute_operation(self, request: OperationRequest) -> OperationResult:
        spec = self._spec(request.capability_id)
        if spec is None or not spec.write_path:
            return OperationResult(
                outcome=OperationOutcome.REJECTED,
                capability_id=request.capability_id,
                provider=self.provider_id,
                requested_value=request.value,
                reason=f"{self.provider_id}: write is not supported for this control",
            )
        validation = await self.validate_operation(request)
        if not validation.allowed:
            return OperationResult(
                outcome=OperationOutcome.REJECTED,
                capability_id=request.capability_id,
                provider=self.provider_id,
                requested_value=request.value,
                reason=validation.reason,
            )
        try:
            body = (
                spec.writer(validation.normalized_value)
                if spec.writer is not None
                else default_value_writer(spec, validation.normalized_value)
            )
        except (TypeError, ValueError) as exc:
            return OperationResult(
                outcome=OperationOutcome.REJECTED,
                capability_id=request.capability_id,
                provider=self.provider_id,
                requested_value=request.value,
                reason=f"{self.provider_id}: cannot encode value: {exc}",
            )
        before = await self.read_state(request.capability_id)
        write_path = (
            spec.write_path_builder(validation.normalized_value)
            if spec.write_path_builder is not None
            else spec.write_path
        )
        response = await self._request(
            spec.write_method,
            write_path,
            body=body,
            operation=f"write:{request.capability_id}",
        )
        if response is None:
            return OperationResult(
                outcome=OperationOutcome.FAILED,
                capability_id=request.capability_id,
                provider=self.provider_id,
                requested_value=request.value,
                before=before,
                reason=f"{self.provider_id}: no response to the control write",
            )
        if not response.ok:
            return OperationResult(
                outcome=OperationOutcome.FAILED,
                capability_id=request.capability_id,
                provider=self.provider_id,
                requested_value=request.value,
                before=before,
                reason=f"{self.provider_id}: write rejected with HTTP {response.status_code}",
            )
        after = await self.read_state(request.capability_id)
        if after.readable and after.value == validation.normalized_value:
            self._mark_verified(
                request.capability_id,
                f"{self.provider_id}:write-readback:{spec.write_path}",
            )
        return OperationResult(
            outcome=OperationOutcome.ACCEPTED,
            capability_id=request.capability_id,
            provider=self.provider_id,
            requested_value=request.value,
            before=before,
            after=after,
            readback=after.value if after.readable else None,
            reason=f"{self.provider_id}: control write accepted",
        )

    async def stop_operation(self, capability_id: str | None = None) -> None:
        """No default motion to stop; PTZ-capable providers override this."""
        return None


def recording_send(
    send: Callable[[str, dict[str, str]], Awaitable[Any]],
    diagnostics: RestrictedDiagnostics,
    provider_id: str,
) -> Callable[[str, dict[str, str]], Awaitable[Any]]:
    """Wrap a SOAP ``send`` callable so every exchange lands in diagnostics.

    The reused recon ONVIF clients call ``send`` directly; wrapping it keeps
    their raw request/response pairs in the same redacted evidence store as the
    provider's own control requests.
    """

    async def recorded(xml: str, headers: dict[str, str]) -> Any:
        result = await send(xml, headers)
        status, text = result if isinstance(result, tuple) and len(result) == 2 else (0, "")
        diagnostics.record(
            RawExchange(
                exchange_id=f"{provider_id}-{len(diagnostics) + 1}",
                provider_id=provider_id,
                operation="recon-client",
                request=xml,
                response_status=int(status),
                response=str(text),
            )
        )
        return result

    return recorded
