"""Evidence-based mapping between assessed assets and Metasploit modules.

A module is only relevant when there is a *defensible link* between the asset
and the module: an exact product/family match, an affected service/protocol/
port, a firmware range that contains the asset's version, compatible target
constraints, satisfied credential requirements and, when claimed, check
support.

A keyword match alone is never proof of applicability.  A module whose only
link to a Hikvision camera is the word "camera" in its description is reported
as ``not-applicable`` with that exact rationale.

This module is deliberately decoupled from the Phase 8a indexer/catalogue: it
accepts any iterable of module records (dataclasses, mappings or catalogue
objects exposing an ``all()``/``modules()`` accessor) and extracts the fields
it understands through a small alias table.  When the 8a catalogue lands, its
objects flow through unchanged.
"""

from __future__ import annotations

import contextlib
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

__all__ = [
    "AssetFacts",
    "MappingState",
    "ModuleCandidate",
    "ModuleFacts",
    "ServiceFacts",
    "asset_facts",
    "load_catalogue",
    "map_modules_to_asset",
    "module_facts",
]


class MappingState(str, Enum):
    """How strong the evidence linking an asset to a module is."""

    CANDIDATE = "candidate"
    LIKELY_APPLICABLE = "likely-applicable"
    CHECK_SUPPORTED = "check-supported"
    VERIFIED_VULNERABLE = "verified-vulnerable"
    NOT_APPLICABLE = "not-applicable"

    @property
    def rank(self) -> int:
        return _STATE_RANK[self.value]


_STATE_RANK = {
    MappingState.NOT_APPLICABLE.value: 0,
    MappingState.CANDIDATE.value: 1,
    MappingState.LIKELY_APPLICABLE.value: 2,
    MappingState.CHECK_SUPPORTED.value: 3,
    MappingState.VERIFIED_VULNERABLE.value: 4,
}

#: Module types KAMKATZ is willing to reason about at all.  Payload, post,
#: evasion, encoder and NOP modules are never part of a camera assessment.
SUPPORTED_MODULE_TYPES = frozenset({"auxiliary", "exploit"})

#: Generic camera vocabulary.  Matching one of these is *not* evidence.
_GENERIC_KEYWORDS = (
    "ip camera",
    "camera",
    "cameras",
    "cctv",
    "dvr",
    "nvr",
    "webcam",
    "surveillance",
    "video",
)

#: Protocol family aliases used to compare a module's text/targets with the
#: services actually observed on an asset.
_PROTOCOL_ALIASES: dict[str, frozenset[str]] = {
    "http": frozenset({"http", "https", "www", "web"}),
    "https": frozenset({"https", "http", "tls", "ssl"}),
    "rtsp": frozenset({"rtsp", "rtsps"}),
    "onvif": frozenset({"onvif", "ws discovery", "wsdiscovery", "ws-discovery"}),
    "dvrip": frozenset({"dvrip", "dhip", "netsdk", "dahua"}),
    "telnet": frozenset({"telnet"}),
    "ssh": frozenset({"ssh"}),
    "ftp": frozenset({"ftp", "ftps"}),
    "smb": frozenset({"smb", "samba", "cifs", "microsoft ds"}),
    "snmp": frozenset({"snmp"}),
    "upnp": frozenset({"upnp", "ssdp"}),
    "mdns": frozenset({"mdns", "bonjour", "zeroconf"}),
    "rtp": frozenset({"rtp", "rtcp"}),
}

_CREDENTIAL_OPTION_RE = re.compile(
    r"(?i)(user(name)?|pass(word|wd)?|credential|token|api[_-]?key|secret|auth)"
)

_VERSION_RE = re.compile(r"\d+(?:\.\d+)*")
_PORT_RE = re.compile(r"\b(\d{1,5})\s*/\s*(?:tcp|udp)\b", re.IGNORECASE)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


# --------------------------------------------------------------------- helpers
def _norm(value: Any) -> str:
    """Lowercase and collapse every run of non-alphanumerics into one space."""
    return re.sub(r"[^a-z0-9]+", " ", str(value).lower()).strip()


def _contains_term(text: str, term: str) -> bool:
    """Whole-token containment after normalization (no substring false hits)."""
    needle = _norm(term)
    if not needle:
        return False
    return f" {needle} " in f" {_norm(text)} "


def _get(source: Any, *names: str, default: Any = None) -> Any:
    """Read the first present, non-empty field from a mapping or an object."""
    if isinstance(source, Mapping):
        for name in names:
            value = source.get(name)
            if value not in (None, "", [], {}):
                return value
        return default
    for name in names:
        value = getattr(source, name, None)
        if value not in (None, "", [], {}):
            return value
    return default


def _as_tuple(value: Any) -> tuple[str, ...]:
    """Flatten a scalar/list/set/mapping-key collection into non-empty strings."""
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,) if value.strip() else ()
    if isinstance(value, Mapping):
        value = list(value.keys())
    out: list[str] = []
    for item in value:
        if isinstance(item, Mapping):
            text = _get(item, "name", "id", "path", "target", "cve", "reference", default="")
        else:
            text = str(item)
        if text and text.strip():
            out.append(text.strip())
    return tuple(dict.fromkeys(out))


def _as_bool(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "yes", "1", "supported"}:
            return True
        if lowered in {"false", "no", "0", "unsupported", "none"}:
            return False
    return bool(value)


# ------------------------------------------------------------------ asset side
@dataclass(frozen=True, slots=True)
class ServiceFacts:
    """One observed service on an asset."""

    port: int | None = None
    protocol: str = ""
    name: str = ""
    product: str = ""
    version: str = ""

    def tokens(self) -> tuple[str, ...]:
        """Every text field that can act as protocol evidence."""
        return tuple(
            part.strip().lower()
            for part in (self.protocol, self.name, self.product)
            if part and part.strip()
        )


@dataclass(frozen=True, slots=True)
class AssetFacts:
    """The subset of an asset record the mapping can defensibly reason about."""

    host: str = ""
    vendor: str = ""
    model: str = ""
    firmware: str = ""
    device_type: str = ""
    platform: str = ""
    services: tuple[ServiceFacts, ...] = ()
    credential_refs: tuple[str, ...] = ()
    verified_cves: tuple[str, ...] = ()
    verified_modules: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()

    @property
    def ports(self) -> frozenset[int]:
        return frozenset(s.port for s in self.services if s.port is not None)

    def protocols(self) -> frozenset[str]:
        out: set[str] = set()
        for service in self.services:
            for token in service.tokens():
                out.add(token)
                for family, aliases in _PROTOCOL_ALIASES.items():
                    if token in aliases:
                        out.add(family)
        return frozenset(out)


def _service_facts(item: Any) -> ServiceFacts | None:
    if isinstance(item, int) and not isinstance(item, bool):
        return ServiceFacts(port=item)
    if isinstance(item, str):
        text = item.strip()
        if not text:
            return None
        port: int | None = None
        name = text
        match = re.match(r"^(\d{1,5})[/:\-](.+)$", text)
        if match:
            port = int(match.group(1))
            name = match.group(2)
        elif text.isdigit():
            port = int(text)
            name = ""
        return ServiceFacts(port=port, name=name.lower())
    port = _get(item, "port", "number", "portid", default=None)
    try:
        port = int(port) if port not in (None, "") else None
    except (TypeError, ValueError):
        port = None
    return ServiceFacts(
        port=port,
        protocol=str(_get(item, "protocol", "proto", default="") or ""),
        name=str(_get(item, "name", "service", "service_name", default="") or ""),
        product=str(_get(item, "product", "http_server", "server", default="") or ""),
        version=str(_get(item, "version", "banner", "http_title", default="") or ""),
    )


def _asset_services(asset: Any) -> tuple[ServiceFacts, ...]:
    services: list[ServiceFacts] = []
    raw = _get(asset, "services", "open_services", default=())
    if isinstance(raw, Mapping):
        raw = [
            {"port": port, **(dict(value) if isinstance(value, Mapping) else {"name": str(value)})}
            for port, value in raw.items()
        ]
    for item in raw or ():
        facts = _service_facts(item)
        if facts is not None:
            services.append(facts)
    for item in _get(asset, "ports", "open_ports", default=()) or ():
        facts = _service_facts(item)
        if facts is not None and all(s.port != facts.port for s in services):
            services.append(facts)
    return tuple(services)


def _asset_verified(asset: Any) -> tuple[tuple[str, ...], tuple[str, ...]]:
    cves: list[str] = []
    modules: list[str] = []
    raw = _get(
        asset,
        "verified_vulnerabilities",
        "verified_findings",
        "findings",
        "verified",
        default=(),
    )
    for item in raw or ():
        if isinstance(item, str):
            text = item
            if _CVE_RE.fullmatch(text.strip()):
                cves.append(text.strip().upper())
            else:
                modules.append(text.strip().lower())
            continue
        for cve in _as_tuple(_get(item, "cves", "cve", default=())):
            if _CVE_RE.fullmatch(cve):
                cves.append(cve.upper())
        for name in ("module", "module_path", "metasploit_module", "check"):
            value = _get(item, name, default=None)
            if value:
                modules.append(str(value).strip().lower())
    for cve in _as_tuple(_get(asset, "verified_cves", "cves", default=())):
        if _CVE_RE.fullmatch(cve):
            cves.append(cve.upper())
    for module in _as_tuple(_get(asset, "verified_modules", default=())):
        modules.append(module.lower())
    return tuple(dict.fromkeys(cves)), tuple(dict.fromkeys(modules))


def asset_facts(asset: Any) -> AssetFacts:
    """Normalize an asset mapping/object into the facts the mapping uses."""
    cves, modules = _asset_verified(asset)
    return AssetFacts(
        host=str(_get(asset, "host", "ip", "address", "target", default="") or ""),
        vendor=str(_get(asset, "vendor", "manufacturer", "make", "brand", default="") or ""),
        model=str(_get(asset, "model", "device_model", "product", default="") or ""),
        firmware=str(
            _get(asset, "firmware", "firmware_version", "version", default="") or ""
        ),
        device_type=str(
            _get(asset, "device_type", "type", "role", "category", default="") or ""
        ).lower(),
        platform=str(_get(asset, "platform", "os", "operating_system", default="") or "").lower(),
        services=_asset_services(asset),
        credential_refs=_as_tuple(
            _get(asset, "credential_refs", "credentials", "credential_references", default=())
        ),
        verified_cves=cves,
        verified_modules=modules,
        evidence_refs=_as_tuple(_get(asset, "evidence_refs", default=())),
    )


# ----------------------------------------------------------------- module side
@dataclass(frozen=True, slots=True)
class ModuleFacts:
    """The subset of a Metasploit module record the mapping reasons about."""

    path: str
    module_type: str = ""
    description: str = ""
    references: tuple[str, ...] = ()
    cves: tuple[str, ...] = ()
    targets: tuple[str, ...] = ()
    platforms: tuple[str, ...] = ()
    rank: str = ""
    options: Mapping[str, Any] = field(default_factory=dict)
    required_options: tuple[str, ...] = ()
    check_supported: bool | None = None
    vendors: tuple[str, ...] = ()
    products: tuple[str, ...] = ()
    affected_versions: tuple[str, ...] = ()
    default_ports: tuple[int, ...] = ()
    source_hash: str = ""

    def corpus(self) -> str:
        """All free text that can carry product/family/protocol evidence."""
        parts = [
            self.path,
            self.description,
            *self.references,
            *self.targets,
            *self.platforms,
            *self.vendors,
            *self.products,
            *self.affected_versions,
            *self.required_options,
        ]
        return " ".join(part for part in parts if part)


def _module_path(source: Any) -> str:
    path = str(_get(source, "path", "fullname", "module_path", "name", default="") or "")
    return path.strip().strip("/")


def _module_ports(options: Mapping[str, Any], targets: Iterable[str]) -> tuple[int, ...]:
    ports: list[int] = []
    for key in ("RPORT", "rport", "PORT", "port"):
        value = options.get(key) if isinstance(options, Mapping) else None
        if value not in (None, ""):
            with contextlib.suppress(TypeError, ValueError):
                ports.append(int(value))
    for target in targets:
        for match in _PORT_RE.finditer(target):
            ports.append(int(match.group(1)))
    return tuple(dict.fromkeys(port for port in ports if 0 < port <= 65535))


def module_facts(module: Any) -> ModuleFacts:
    """Normalize a module mapping/object into the facts the mapping uses."""
    path = _module_path(module)
    module_type = str(_get(module, "module_type", "type", "mtype", default="") or "").lower()
    if not module_type and "/" in path:
        module_type = path.split("/", 1)[0].lower()
    references = _as_tuple(_get(module, "references", "refs", default=()))
    cves = {
        cve.upper()
        for cve in _as_tuple(_get(module, "cves", "cve", default=()))
        if _CVE_RE.fullmatch(cve)
    }
    for reference in references:
        cves.update(match.upper() for match in _CVE_RE.findall(reference))
    options = _get(module, "options", "datastore", "default_options", default={})
    if not isinstance(options, Mapping):
        options = {}
    required = _as_tuple(
        _get(module, "required_options", "required", default=())
    ) + tuple(
        str(key)
        for key, value in options.items()
        if isinstance(value, Mapping) and value.get("required")
    )
    targets = _as_tuple(_get(module, "targets", "target_names", default=()))
    explicit_ports: list[int] = []
    for item in _get(module, "ports", "default_ports", default=()) or ():
        try:
            explicit_ports.append(int(item))
        except (TypeError, ValueError):
            continue
    check = _get(module, "check_supported", "has_check", "check", default=None)
    return ModuleFacts(
        path=path,
        module_type=module_type,
        description=str(_get(module, "description", "summary", default="") or ""),
        references=references,
        cves=tuple(sorted(cves)),
        targets=targets,
        platforms=_as_tuple(_get(module, "platforms", "platform", default=())),
        rank=str(_get(module, "rank", "module_rank", default="") or ""),
        options=dict(options),
        required_options=tuple(dict.fromkeys(required)),
        check_supported=_as_bool(check),
        vendors=_as_tuple(_get(module, "vendors", "vendor", default=())),
        products=_as_tuple(_get(module, "products", "product", default=())),
        affected_versions=_as_tuple(
            _get(module, "affected_versions", "firmware_ranges", "versions", default=())
        ),
        default_ports=tuple(
            dict.fromkeys((*explicit_ports, *_module_ports(options, targets)))
        ),
        source_hash=str(_get(module, "sha256", "source_hash", "hash", default="") or ""),
    )


# ------------------------------------------------------------------ catalogue
def _catalogue_entries(data: Any) -> list[Any]:
    if isinstance(data, list):
        return list(data)
    if isinstance(data, Mapping):
        for key in ("modules", "entries", "items", "catalogue"):
            value = data.get(key)
            if isinstance(value, list):
                return list(value)
        return []
    return []


def load_catalogue(source: Any) -> list[Any]:
    """Accept whatever the 8a catalogue or a test hands us and return records.

    Supported shapes: ``None``, a path to a JSON/JSONL catalogue, a mapping
    with a ``modules``/``entries`` list, an object exposing ``all()``,
    ``modules()`` or ``entries()``, or any iterable of module records.
    """
    if source is None:
        return []
    if isinstance(source, (str, Path)):
        path = Path(source)
        text = path.read_text(encoding="utf-8")
        if path.suffix == ".jsonl":
            return [json.loads(line) for line in text.splitlines() if line.strip()]
        return _catalogue_entries(json.loads(text))
    if isinstance(source, Mapping):
        return _catalogue_entries(source)
    for attribute in ("all", "modules", "entries"):
        value = getattr(source, attribute, None)
        if value is not None:
            value = value() if callable(value) else value
            return list(value)
    try:
        return list(source)
    except TypeError:
        raise TypeError(
            "catalogue must be a path, mapping, iterable or catalogue object"
        ) from None


# --------------------------------------------------------------- version math
def _version_tuple(value: str) -> tuple[int, ...]:
    match = _VERSION_RE.search(value or "")
    if not match:
        return ()
    return tuple(int(part) for part in match.group(0).split("."))


def _compare_versions(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    width = max(len(left), len(right))
    lhs = left + (0,) * (width - len(left))
    rhs = right + (0,) * (width - len(right))
    return (lhs > rhs) - (lhs < rhs)


def _version_matches(version: str, spec: str) -> bool | None:
    """Return True/False for a parsed range clause, or None if unparseable."""
    observed = _version_tuple(version)
    text = (spec or "").strip().lower()
    if not observed or not text:
        return None
    clauses = [clause.strip() for clause in re.split(r",|\band\b", text) if clause.strip()]
    if not clauses:
        return None
    for clause in clauses:
        match = re.match(r"^(<=|>=|<|>|==|=|~>)?\s*(.+)$", clause)
        if match is None:
            return None
        operator = match.group(1) or "="
        rest = match.group(2).strip()
        if " - " in rest:
            low_text, _, high_text = rest.partition(" - ")
            low, high = _version_tuple(low_text), _version_tuple(high_text)
            if not low or not high:
                return None
            if not (_compare_versions(observed, low) >= 0 and _compare_versions(observed, high) <= 0):
                return False
            continue
        target = _version_tuple(rest)
        if not target:
            return None
        comparison = _compare_versions(observed, target)
        if operator in ("=", "=="):
            ok = comparison == 0 or (
                len(observed) > len(target) and observed[: len(target)] == target
            )
        elif operator == "<":
            ok = comparison < 0
        elif operator == "<=":
            ok = comparison <= 0
        elif operator == ">":
            ok = comparison > 0
        elif operator == ">=":
            ok = comparison >= 0
        elif operator == "~>":
            ok = comparison >= 0 and observed[: max(1, len(target) - 1)] == target[:-1]
        else:
            return None
        if not ok:
            return False
    return True


# ------------------------------------------------------------------- candidate
@dataclass(frozen=True, slots=True)
class ModuleCandidate:
    """One module judged against one asset, with its evidence spelled out."""

    module: str
    state: MappingState
    rationale: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    required_credentials: tuple[str, ...] = ()
    target_constraints: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.module:
            raise ValueError("module must be a non-empty module path")
        if not isinstance(self.state, MappingState):
            object.__setattr__(self, "state", MappingState(self.state))

    def to_dict(self) -> dict[str, Any]:
        return {
            "module": self.module,
            "state": self.state.value,
            "rationale": list(self.rationale),
            "evidence_refs": list(self.evidence_refs),
            "required_credentials": list(self.required_credentials),
            "target_constraints": list(self.target_constraints),
        }


def _required_credentials(module: ModuleFacts) -> tuple[str, ...]:
    names = [
        name
        for name in (*module.required_options, *module.options.keys())
        if _CREDENTIAL_OPTION_RE.search(str(name))
    ]
    return tuple(dict.fromkeys(names))


def _vendor_conflict(asset: AssetFacts, module: ModuleFacts) -> str:
    if not asset.vendor or not module.vendors:
        return ""
    asset_vendor = _norm(asset.vendor)
    for vendor in module.vendors:
        normalized = _norm(vendor)
        if normalized and (normalized in asset_vendor or asset_vendor in normalized):
            return ""
    return (
        f"module vendor(s) {', '.join(module.vendors)} contradict asset vendor "
        f"{asset.vendor!r}"
    )


def _version_conflict(asset: AssetFacts, module: ModuleFacts) -> str:
    if not asset.firmware or not module.affected_versions:
        return ""
    results = [_version_matches(asset.firmware, spec) for spec in module.affected_versions]
    if any(result is True for result in results):
        return ""
    if all(result is False for result in results):
        return (
            f"module affected versions ({', '.join(module.affected_versions)}) exclude "
            f"asset firmware {asset.firmware!r}"
        )
    return ""


def _platform_conflict(asset: AssetFacts, module: ModuleFacts) -> str:
    if not asset.platform or not module.platforms:
        return ""
    asset_platform = _norm(asset.platform)
    aliases = {"unix"} if asset_platform in {"linux", "bsd", "macos", "darwin"} else set()
    for platform in module.platforms:
        normalized = _norm(platform)
        if normalized and (normalized in asset_platform or asset_platform in normalized):
            return ""
        if normalized in aliases:
            return ""
    return (
        f"module platform(s) {', '.join(module.platforms)} do not cover asset "
        f"platform {asset.platform!r}"
    )


def _map_one(asset: AssetFacts, module: ModuleFacts) -> ModuleCandidate:
    rationale: list[str] = []
    evidence: list[str] = [*asset.evidence_refs]
    constraints = [*module.targets, *module.platforms]

    if not module.path:
        return ModuleCandidate(
            module="<unknown>",
            state=MappingState.NOT_APPLICABLE,
            rationale=("module record has no path",),
        )
    if module.module_type not in SUPPORTED_MODULE_TYPES:
        return ModuleCandidate(
            module=module.path,
            state=MappingState.NOT_APPLICABLE,
            rationale=(
                f"module type {module.module_type or 'unknown'!r} is not supported for "
                "camera assessment (no payload/post/evasion modules)",
            ),
            target_constraints=tuple(constraints),
        )

    conflict = _vendor_conflict(asset, module) or _version_conflict(asset, module) or _platform_conflict(
        asset, module
    )
    if conflict:
        return ModuleCandidate(
            module=module.path,
            state=MappingState.NOT_APPLICABLE,
            rationale=(conflict,),
            target_constraints=tuple(constraints),
        )

    corpus = module.corpus()

    # -- exact product/family evidence
    product_hits: list[str] = []
    for label, term in (
        ("vendor/family", asset.vendor),
        ("model", asset.model),
    ):
        if term and (
            _contains_term(corpus, term)
            or any(_contains_term(vendor, term) for vendor in module.vendors)
            or any(_contains_term(product, term) for product in module.products)
        ):
            product_hits.append(f"{label} {term!r}")
            evidence.append(f"asset:{label}:{term}")

    # -- affected service/protocol/port evidence
    service_hits: list[str] = []
    asset_protocols = asset.protocols()
    for port in module.default_ports:
        if port in asset.ports:
            service_hits.append(f"port {port}")
            evidence.append(f"service:port:{port}")
    for family, aliases in _PROTOCOL_ALIASES.items():
        if not (aliases & asset_protocols):
            continue
        if any(_contains_term(corpus, alias) for alias in aliases):
            service_hits.append(f"protocol {family}")
            evidence.append(f"service:protocol:{family}")

    # -- firmware/version range evidence
    version_hits: list[str] = []
    if asset.firmware:
        for spec in module.affected_versions:
            if _version_matches(asset.firmware, spec):
                version_hits.append(f"version range {spec!r}")
                evidence.append(f"asset:firmware:{asset.firmware}")

    # -- verified vulnerability evidence
    verified: list[str] = []
    if module.path.lower() in asset.verified_modules:
        verified.append(f"asset has a verified finding for {module.path}")
    for cve in asset.verified_cves:
        if cve in module.cves:
            verified.append(f"asset has verified {cve} and the module references it")
    if verified:
        evidence.extend(f"asset:verified:{cve}" for cve in asset.verified_cves if cve in module.cves)

    # -- generic keyword-only match (never evidence on its own)
    generic_hits = [word for word in _GENERIC_KEYWORDS if _contains_term(corpus, word)]

    # -- required credentials
    credentials = _required_credentials(module)
    credential_gap = bool(credentials) and not asset.credential_refs
    if credentials:
        rationale.append(
            "requires credentials: "
            + ", ".join(credentials)
            + ("" if not credential_gap else " (asset has none configured)")
        )

    if product_hits:
        rationale.append("exact product/family evidence: " + ", ".join(product_hits))
    if service_hits:
        rationale.append("affected service evidence: " + ", ".join(service_hits))
    if version_hits:
        rationale.append("firmware/version range matches: " + ", ".join(version_hits))
    if module.check_supported:
        rationale.append("module declares check support")

    if verified:
        rationale.extend(verified)
        return ModuleCandidate(
            module=module.path,
            state=MappingState.VERIFIED_VULNERABLE,
            rationale=tuple(rationale),
            evidence_refs=tuple(dict.fromkeys(evidence)),
            required_credentials=credentials,
            target_constraints=tuple(constraints),
        )

    if credential_gap:
        state = MappingState.CANDIDATE
        rationale.append("capped at candidate: required credentials are not configured")
    elif product_hits and (service_hits or version_hits or not module.default_ports):
        state = (
            MappingState.CHECK_SUPPORTED if module.check_supported else MappingState.LIKELY_APPLICABLE
        )
    elif product_hits or service_hits:
        state = MappingState.CANDIDATE
    elif generic_hits:
        state = MappingState.NOT_APPLICABLE
        rationale.append(
            "keyword-only match ("
            + ", ".join(generic_hits)
            + ") is not proof of applicability"
        )
    else:
        state = MappingState.NOT_APPLICABLE
        rationale.append("no defensible product, service, version or target link")

    if state is MappingState.CANDIDATE and not product_hits and service_hits:
        rationale.append("service match only: product/family identity is unconfirmed")

    return ModuleCandidate(
        module=module.path,
        state=state,
        rationale=tuple(rationale),
        evidence_refs=tuple(dict.fromkeys(evidence)),
        required_credentials=credentials,
        target_constraints=tuple(constraints),
    )


def map_modules_to_asset(asset: Any, catalogue: Any) -> list[ModuleCandidate]:
    """Return one :class:`ModuleCandidate` per catalogue module, best first.

    ``asset`` is an asset mapping/object (as stored by ``inventory``) and
    ``catalogue`` is anything :func:`load_catalogue` understands.
    """
    facts = asset_facts(asset)
    candidates = [_map_one(facts, module_facts(module)) for module in load_catalogue(catalogue)]
    return sorted(
        candidates,
        key=lambda candidate: (-candidate.state.rank, candidate.module),
    )
