"""Phase 6b adapter support built on the shared Phase 6a contract framework.

``base.py`` (owned by Phase 6a) defines the :class:`VendorAdapter` contract,
the :class:`AdapterRegistry` and the HTTP fetcher protocol.  This module adds
only the machinery the Phase 6b HTTP adapters share - declared endpoints,
weighted fingerprint markers, a bounded anonymous-first GET loop - plus the
``adapters_for_vendor`` registry over the Phase 6b adapter modules.

Everything here is safe by default.  Adapters only issue ``GET`` requests to
declared, documented endpoints, never send credentials to a surface that does
not document authentication, never write parameters and never move a camera.
"""

from __future__ import annotations

import asyncio
import json
import re
import xml.etree.ElementTree as ET
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, ClassVar

from .base import (
    AdapterCredentials,
    AdapterHttpResponse,
    AdapterRegistry,
    AdapterResult,
    AdapterTarget,
    AuthScheme,
    HttpFetcher,
    VendorAdapter,
    describe_auth_challenge,
    preferred_auth_scheme,
    probe_fetcher,
)

#: Response bodies parsed by an adapter are capped independently of the transport cap.
MAX_PARSE_BYTES = 512 * 1024

#: Recognized endpoint auth declarations.
AUTH_MODES: tuple[str, ...] = ("none", "basic", "digest", "basic-or-digest", "token", "unknown")

#: Keys that must never be copied into adapter results, whatever a device returns.
_SECRET_KEY_PATTERN = re.compile(
    r"(pass(word|wd)?|pwd|secret|token|api[-_]?key|private[-_]?key|credential|session)",
    re.IGNORECASE,
)


# --------------------------------------------------------------------------- declarations
@dataclass(frozen=True, slots=True)
class Endpoint:
    """One declared adapter surface.

    ``documented`` distinguishes interfaces the adapter is allowed to touch
    from research hints: undocumented paths are only requested when the caller
    explicitly opts in (``include_undocumented``).
    """

    path: str
    purpose: str
    documented: bool = True
    auth: str = "unknown"
    note: str = ""


@dataclass(frozen=True, slots=True)
class FingerprintMarker:
    """One weighted fingerprint observation.

    ``kind`` is ``header`` (header name or value), ``realm`` (WWW-Authenticate
    value), ``body`` (response text) or ``path`` (requested path or text hint).
    Weights rank evidence; they are not probabilities.
    """

    kind: str
    pattern: str
    weight: float
    source: str = ""

    def __post_init__(self) -> None:
        if self.kind not in ("header", "realm", "body", "path"):
            raise ValueError(f"unknown fingerprint marker kind: {self.kind!r}")
        if not 0.0 < self.weight <= 1.0:
            raise ValueError(f"fingerprint weight out of range: {self.weight!r}")


@dataclass(slots=True)
class FingerprintEvidence:
    """Explainable vendor fingerprint result."""

    score: float = 0.0
    confidence: str = "none"  # none | low | medium | high
    matched: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"score": self.score, "confidence": self.confidence, "matched": list(self.matched)}


# --------------------------------------------------------------------------- response helpers
def response_status(response: Any) -> int | None:
    status = getattr(response, "status_code", None)
    return status if isinstance(status, int) else None


def response_headers(response: Any) -> dict[str, str]:
    headers = getattr(response, "headers", None) or {}
    try:
        return {str(key).lower(): str(value) for key, value in dict(headers).items()}
    except (TypeError, ValueError):
        return {}


def response_text(response: Any) -> str:
    """Bounded response text: ``.body``/``.text`` when available, else content."""
    for attr in ("body", "text"):
        text = getattr(response, attr, None)
        if isinstance(text, str):
            return text[:MAX_PARSE_BYTES]
    content = getattr(response, "content", b"") or b""
    if isinstance(content, (bytes, bytearray)):
        return bytes(content)[:MAX_PARSE_BYTES].decode("utf-8", "replace")
    return str(content)[:MAX_PARSE_BYTES]


def parse_json(response: Any) -> Any:
    """Parse the bounded body as JSON; ``None`` when it is not JSON."""
    try:
        return json.loads(response_text(response))
    except (ValueError, TypeError):
        return None


def parse_xml(response: Any) -> ET.Element | None:
    """Parse the bounded body as XML; ``None`` when it is not XML."""
    text = response_text(response)
    if not text.strip():
        return None
    try:
        # Bounded body; stdlib ElementTree does not resolve external entities.
        return ET.fromstring(text)
    except ET.ParseError:
        return None


def parse_key_values(text: str) -> dict[str, str]:
    """Parse ``key=value`` / ``key: value`` style device replies.

    Values are stripped of surrounding whitespace and single/double quotes.
    Keys are kept verbatim so callers can decide what they mean.
    """
    pairs: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        for separator in ("=", ":"):
            if separator in line:
                key, value = line.split(separator, 1)
                key = key.strip()
                if key:
                    pairs[key] = value.strip().strip("'\"")
                break
    return pairs


def flatten_value(value: Any, prefix: str = "") -> dict[str, Any]:
    """Flatten nested JSON-ish structures into dotted ``path -> scalar`` pairs."""
    flat: dict[str, Any] = {}
    if isinstance(value, Mapping):
        for key, item in value.items():
            child = f"{prefix}.{key}" if prefix else str(key)
            flat.update(flatten_value(item, child))
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            child = f"{prefix}.{index}" if prefix else str(index)
            flat.update(flatten_value(item, child))
    elif prefix:
        flat[prefix] = value
    return flat


def flatten_xml(root: ET.Element) -> dict[str, str]:
    """Flatten an XML tree into ``path -> text`` pairs (attributes use ``@``)."""
    flat: dict[str, str] = {}
    seen: dict[str, int] = {}

    def store(key: str, text: str) -> None:
        count = seen.get(key, 0)
        seen[key] = count + 1
        flat[key if count == 0 else f"{key}#{count}"] = text

    def walk(element: ET.Element, prefix: str) -> None:
        tag = element.tag.split("}")[-1]
        key = f"{prefix}.{tag}" if prefix else tag
        text = (element.text or "").strip()
        if text and not list(element):
            store(key, text)
        for attr, attr_value in element.attrib.items():
            store(f"{key}@{attr.split('}')[-1]}", str(attr_value))
        for child in element:
            walk(child, key)

    walk(root, "")
    return flat


def flatten_response(response: Any) -> dict[str, Any]:
    """Flatten a JSON, XML or ``key=value`` device reply into dotted scalar pairs."""
    payload = parse_json(response)
    if payload is not None:
        return flatten_value(payload)
    root = parse_xml(response)
    if root is not None:
        return flatten_xml(root)
    return dict(parse_key_values(response_text(response)))


#: Field hints shared by the vendor parsers.  Exact last-segment matches win.
COMMON_FIELD_HINTS: dict[str, tuple[str, ...]] = {
    "vendor": ("manufacturer", "vendor", "brand", "make"),
    "model": ("model", "modelname", "productname", "prodnbr", "productmodel", "devicemodel"),
    "firmware": ("firmwareversion", "firmware", "firmver", "softwareversion", "swversion", "version"),
    "serial": ("serialnumber", "serialno", "serial", "deviceserial"),
    "device_name": ("devicename", "deviceid", "hostname", "name"),
    "device_type": ("devicetype", "producttype", "prodtype"),
    "hardware_id": ("hardwareid", "hardwareversion", "hardver"),
    "mac": ("macaddress", "mac"),
}


def _last_segment(key: str) -> str:
    segment = key.rsplit(".", 1)[-1]
    segment = re.sub(r"#\d+$", "", segment)
    return segment.strip().lower()


def _scalar_text(value: Any) -> str:
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, (str, int, float)):
        text = str(value).strip()
        return text if text and text.lower() not in ("none", "null") else ""
    return ""


def is_secret_key(key: str) -> bool:
    """True when a returned field is credential material and must not be kept."""
    return bool(_SECRET_KEY_PATTERN.search(key))


def extract_fields(
    flat: Mapping[str, Any], hints: Mapping[str, tuple[str, ...]] | None = None
) -> dict[str, str]:
    """Pull known identity fields out of a flattened device reply.

    Never copies anything whose key looks like a secret.  Exact last-segment
    matches are preferred over suffix matches.
    """
    hints = hints or COMMON_FIELD_HINTS
    items = [(key, value) for key, value in flat.items() if not is_secret_key(key)]
    out: dict[str, str] = {}
    for target, suffixes in hints.items():
        for exact in (True, False):
            for key, value in items:
                last = _last_segment(key)
                if exact and last not in suffixes:
                    continue
                if not exact and not any(last.endswith(suffix) for suffix in suffixes):
                    continue
                text = _scalar_text(value)
                if text:
                    out[target] = text[:128]
                    break
            if target in out:
                break
    return out


#: Device-info attributes that :func:`merge_device_fields` fills on a result.
_DEVICE_INFO_FIELDS: tuple[str, ...] = ("model", "firmware", "serial", "device_type")
_IDENTITY_FIELDS: tuple[str, ...] = ("vendor", "device_name", "hardware_id", "mac")


def merge_device_fields(result: AdapterResult, fields: Mapping[str, str]) -> None:
    """Fill empty device-info attributes on ``result``; first observation wins.

    ``model``/``firmware``/``serial``/``device_type`` map onto the shared result
    model; the remaining identity fields go into ``evidence["identity"]``.
    """
    for name in _DEVICE_INFO_FIELDS:
        value = fields.get(name, "")
        if value and not getattr(result, name):
            setattr(result, name, value)
    identity = result.evidence.setdefault("identity", {})
    if isinstance(identity, dict):
        for name in _IDENTITY_FIELDS:
            value = fields.get(name, "")
            if value:
                identity.setdefault(name, value)


# --------------------------------------------------------------------------- base adapter
class HttpVendorAdapter(VendorAdapter):
    """Read-only HTTP vendor adapter on the shared Phase 6a contract.

    Subclasses declare endpoints and fingerprint markers, then optionally
    override :meth:`parse_endpoint` and :meth:`capability_defaults`.
    """

    protocol_id = ""
    schema_version = 1
    device_roles: ClassVar[tuple[str, ...]] = ("camera",)
    transport_requirements: ClassVar[tuple[str, ...]] = ("http", "https")
    vendors: ClassVar[tuple[str, ...]] = ()

    #: Ordered, declared request surfaces.
    endpoints: ClassVar[tuple[Endpoint, ...]] = ()
    #: Weighted vendor markers scored against observed responses.
    fingerprint_markers: ClassVar[tuple[FingerprintMarker, ...]] = ()
    #: Honest statement of the auth scheme the vendor documents.
    documented_auth: ClassVar[str] = "unknown"
    #: Things this adapter deliberately does not know or claim.
    known_unknowns: ClassVar[tuple[str, ...]] = ()
    #: State-changing operations that are declared for planning only.
    DECLARED_INTRUSIVE_OPERATIONS: ClassVar[tuple[str, ...]] = ()
    #: Operations this adapter explicitly refuses; rejected at runtime by
    #: ``require_supported_operation`` rather than silently ignored.
    UNSUPPORTED_OPERATIONS: ClassVar[tuple[str, ...]] = ()
    #: Hard cap on requests per inspected host.
    request_budget: ClassVar[int] = 8
    #: Fixture ids the adapter is tested with.
    fixture_ids: ClassVar[tuple[str, ...]] = ()
    #: Undocumented endpoints are never requested unless a caller opts in.
    include_undocumented: ClassVar[bool] = False
    #: Whether a 401 challenge may be retried with supplied credentials.  Adapters
    #: whose vendor auth is a state-changing handshake set this False.
    credential_retry: ClassVar[bool] = True

    def __init__(self, fetch: HttpFetcher | None = None) -> None:
        self.fetch = fetch
        self._requests = 0

    @classmethod
    def for_engine(cls, probe: Any | None = None) -> HttpVendorAdapter:
        return cls(fetch=probe_fetcher(probe) if probe is not None else None)

    # ------------------------------------------------------------------ declarations
    @classmethod
    def fingerprint_operations(cls) -> list[str]:
        return [
            _operation_slug(f"fingerprint-{marker.kind}-{marker.pattern}")
            for marker in cls.fingerprint_markers
        ]

    @classmethod
    def capability_extraction(cls) -> list[str]:
        operations: list[str] = []
        for endpoint in cls.endpoints:
            if not endpoint.documented or endpoint.purpose == "fingerprint":
                continue
            operation = _operation_slug(f"extract-{endpoint.purpose}")
            if operation not in operations:
                operations.append(operation)
        return operations

    @classmethod
    def safe_read_only_operations(cls) -> list[str]:
        operations: list[str] = []
        for endpoint in cls.endpoints:
            if not endpoint.documented:
                continue
            operation = _operation_slug(
                "fingerprint-http" if endpoint.purpose == "fingerprint" else f"get-{endpoint.purpose}"
            )
            if operation not in operations:
                operations.append(operation)
        return operations

    @classmethod
    def authenticated_operations(cls) -> list[str]:
        operations: list[str] = []
        for endpoint in cls.endpoints:
            if not endpoint.documented or endpoint.auth in ("none", "unknown"):
                continue
            operation = _operation_slug(f"get-{endpoint.purpose}-authenticated")
            if operation not in operations:
                operations.append(operation)
        return operations

    @classmethod
    def intrusive_operations(cls) -> list[str]:
        return list(cls.DECLARED_INTRUSIVE_OPERATIONS)

    @classmethod
    def unsupported_operations(cls) -> list[str]:
        return list(cls.UNSUPPORTED_OPERATIONS)

    @classmethod
    def auth_modes(cls) -> list[str]:
        # Anonymous first; a 401 may be retried with basic or digest credentials.
        return ["none", "basic", "digest"]

    @classmethod
    def capability_map(cls) -> dict[str, Any]:
        return {
            "device_identity": "declared endpoints",
            "auth_challenge": "WWW-Authenticate header",
            "fingerprint": "weighted vendor markers",
            "endpoints": {
                endpoint.purpose: endpoint.path
                for endpoint in cls.endpoints
                if endpoint.documented
            },
            "stream_uri": "unknown",
            "snapshot_uri": "unknown",
            "ptz_control": "unknown",
        }

    @classmethod
    def evidence_emitted(cls) -> list[str]:
        return [
            "paths",
            "fingerprint",
            "auth_challenge",
            "auth_failures",
            "identity",
            "unknowns",
            "skipped_endpoints",
        ]

    @classmethod
    def rate_timeout_requirements(cls) -> dict[str, Any]:
        return {
            "request_timeout_seconds": 4.0,
            "connect_timeout_seconds": 2.0,
            "max_requests_per_host": cls.request_budget,
            "min_delay_between_requests": 0.0,
            "credential_lockout_aware": True,
            "retry_policy": "anonymous-first; one credentialed retry per endpoint; no blind retries",
        }

    @classmethod
    def fixtures(cls) -> list[str]:
        return list(cls.fixture_ids)

    @classmethod
    def unknowns(cls) -> list[str]:
        return list(cls.known_unknowns)

    # ------------------------------------------------------------------ fingerprint
    def evaluate_fingerprint(
        self, responses: Iterable[tuple[Endpoint, Any]], requested_paths: Iterable[str] = ()
    ) -> FingerprintEvidence:
        """Score declared markers against observed responses."""
        headers: dict[str, str] = {}
        bodies: list[str] = []
        for _endpoint, response in responses:
            headers.update(response_headers(response))
            bodies.append(response_text(response).lower())
        header_blob = " ".join(f"{key}:{value}" for key, value in headers.items()).lower()
        body_blob = "\n".join(bodies)
        path_blob = " ".join(path.lower() for path in requested_paths)

        evidence = FingerprintEvidence()
        score = 0.0
        for marker in self.fingerprint_markers:
            needle = marker.pattern.lower()
            if marker.kind == "header":
                matched = needle in header_blob
            elif marker.kind == "realm":
                matched = needle in headers.get("www-authenticate", "").lower()
            elif marker.kind == "body":
                matched = needle in body_blob
            else:  # path
                matched = needle in path_blob or needle in body_blob
            if matched:
                score += marker.weight
                evidence.matched.append(f"{marker.kind}:{marker.pattern}")
        evidence.score = round(min(score, 1.0), 3)
        if evidence.score >= 0.85:
            evidence.confidence = "high"
        elif evidence.score >= 0.5:
            evidence.confidence = "medium"
        elif evidence.score > 0:
            evidence.confidence = "low"
        return evidence

    # ------------------------------------------------------------------ request plumbing
    async def _get(self, url: str, **kwargs: Any) -> AdapterHttpResponse | None:
        """One bounded guarded GET.  Never raises for transport trouble."""
        if self.fetch is None or self._requests >= self.request_budget:
            return None
        self._requests += 1
        try:
            return await self.fetch(url, **kwargs)
        except asyncio.CancelledError:
            raise
        except Exception:
            return None

    def _observe_anonymous(self, response: AdapterHttpResponse, result: AdapterResult) -> None:
        if response.status_code == 401:
            challenge = describe_auth_challenge(response.www_authenticate)
            result.evidence.setdefault("auth_challenge", challenge)
            if result.auth_state == "not-tested":
                result.auth_state = "required-not-supplied"
        elif response.ok and result.auth_state == "not-tested":
            result.auth_state = "none"

    # ------------------------------------------------------------------ hooks
    def parse_endpoint(
        self, endpoint: Endpoint, response: AdapterHttpResponse, result: AdapterResult
    ) -> None:
        """Hook: extract device info/capabilities from one response.  Default: nothing."""

    def capability_defaults(self) -> dict[str, str]:
        """Capabilities assessed as ``unknown`` because no safe surface proves them."""
        return {}

    def finalize(self, result: AdapterResult) -> None:
        """Fill capability defaults and record the unknowns this adapter carries."""
        for name, state in self.capability_defaults().items():
            result.capabilities.setdefault(name, state)
        if self.known_unknowns:
            result.evidence["unknowns"] = list(self.known_unknowns)

    # ------------------------------------------------------------------ inspection
    async def inspect(
        self, target: AdapterTarget, credentials: AdapterCredentials | None = None
    ) -> AdapterResult:
        """Read-only inspection of the declared surfaces on one device."""
        result = AdapterResult(protocol_id=self.protocol_id, host=target.host, port=target.port)
        if self.fetch is None:
            result.errors.append("no HTTP fetcher configured")
            result.skipped = "no-transport"
            return result

        base = target.base_url.rstrip("/")
        observed: list[tuple[Endpoint, AdapterHttpResponse]] = []
        requested: list[dict[str, Any]] = []
        for endpoint in self.endpoints:
            if not endpoint.documented and not self.include_undocumented:
                result.evidence.setdefault("skipped_endpoints", []).append(endpoint.path)
                continue
            url = base + endpoint.path
            response = await self._get(url)
            requested.append({"path": endpoint.path, "purpose": endpoint.purpose})
            if response is None:
                result.errors.append(f"no-response:{endpoint.path}")
                continue
            result.reachable = True
            self._observe_anonymous(response, result)
            if (
                response.status_code == 401
                and credentials is not None
                and endpoint.auth != "none"
                and self.credential_retry
            ):
                scheme = preferred_auth_scheme(response.www_authenticate)
                if scheme is not AuthScheme.NONE:
                    retry = await self._get(url, credentials=credentials, auth=scheme)
                    if retry is not None:
                        response = retry
                        if retry.ok:
                            result.authenticated = True
                            result.auth_state = scheme.value
                        elif retry.status_code == 401:
                            result.evidence.setdefault("auth_failures", []).append(endpoint.path)
                            if result.auth_state not in (
                                AuthScheme.BASIC.value,
                                AuthScheme.DIGEST.value,
                            ):
                                result.auth_state = "failed"
            observed.append((endpoint, response))

        result.evidence["paths"] = requested
        result.evidence["fingerprint"] = self.evaluate_fingerprint(
            observed, [item["path"] for item in requested]
        ).to_dict()
        for endpoint, response in observed:
            try:
                self.parse_endpoint(endpoint, response, result)
            except Exception:
                result.errors.append(f"parse-error:{endpoint.path}")
        self.finalize(result)
        return result


def _operation_slug(value: str) -> str:
    """Normalize an operation name to the contract's lowercase vocabulary."""
    slug = re.sub(r"[^a-z0-9_.:/-]+", "-", value.lower()).strip("-")
    return slug or "operation"


# --------------------------------------------------------------------------- registry
_registry = AdapterRegistry()

#: Phase 6b adapter modules, loaded lazily by name so a partial checkout never
#: breaks the registry import.
_BUILTIN_ADAPTERS: tuple[tuple[str, str], ...] = (
    ("uniview", "UniviewAdapter"),
    ("tvt", "TVTAdapter"),
    ("tiandy", "TiandyAdapter"),
    ("hanwha_sunapi", "HanwhaSUNAPIAdapter"),
    ("axis", "AxisVAPIXAdapter"),
    ("reolink", "ReolinkAdapter"),
    ("vivotek", "VivotekAdapter"),
    ("ipro", "IPROAdapter"),
)

#: Phase 6a adapters (owned by the concurrent agent).  Registered opportunistically
#: so the unified listing shows them too; a half-finished module never breaks us.
_PHASE6A_ADAPTERS: tuple[tuple[str, str], ...] = (
    ("hikvision_isapi", "HikvisionISAPIAdapter"),
    ("dahua", "DahuaAdapter"),
    ("xiongmai_dvrip", "XiongmaiDVRIPAdapter"),
)

_loaded = False


def register_adapter(adapter_cls: type[VendorAdapter]) -> type[VendorAdapter]:
    """Register an adapter under its stable ``protocol_id`` (idempotent)."""
    if adapter_cls.protocol_id not in _registry:
        _registry.register(adapter_cls)
    return adapter_cls


def _load_adapters(modules: Iterable[tuple[str, str]]) -> None:
    from importlib import import_module

    for module_name, class_name in modules:
        try:
            module = import_module(f"{__package__}.{module_name}")
            adapter_cls = getattr(module, class_name, None)
            if isinstance(adapter_cls, type) and issubclass(adapter_cls, VendorAdapter):
                register_adapter(adapter_cls)
        except Exception:
            # Optional integration: a concurrent or partial module is skipped.
            continue


def _load_builtin_adapters() -> None:
    global _loaded
    if _loaded:
        return
    _loaded = True
    _load_adapters(_BUILTIN_ADAPTERS)
    _load_adapters(_PHASE6A_ADAPTERS)


def all_adapters() -> dict[str, type[VendorAdapter]]:
    """Every registered adapter, keyed by protocol id."""
    _load_builtin_adapters()
    return {adapter.protocol_id: adapter for adapter in _registry.all_adapters()}


def adapter_for_protocol(protocol_id: str) -> type[VendorAdapter] | None:
    """Look up one adapter by its stable protocol id."""
    _load_builtin_adapters()
    return _registry.get(protocol_id)


def adapters_for_vendor(vendor: str) -> tuple[type[VendorAdapter], ...]:
    """Adapters that declare ``vendor`` (canonical name, alias or profile id).

    Uses the shared registry's exact/containment matching, so
    ``"Hanwha Vision / Wisenet"`` resolves while short tokens cannot match
    half the registry.
    """
    _load_builtin_adapters()
    return tuple(_registry.for_vendor(vendor))
