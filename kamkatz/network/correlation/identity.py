"""Asset identity resolution for capture correlation.

The resolver answers one question: given observed network evidence (an IP, a
MAC, a serial), which asset identity does it belong to?

It is deliberately conservative.  A port number, a banner or a protocol alone
never establishes an identity - those are hints attached to an observation,
not identifiers.  When no identifier matches, the observation stays an
``unattributed:<ip>`` candidate with :attr:`MatchConfidence.UNATTRIBUTED`
confidence so an operator can review it later.  An explicit operator mapping
always wins over anything the resolver derives.

The resolver is duck-typed and accepts, as its source:

* an object exposing ``resolve(evidence)`` (a custom resolver),
* a mapping of identifier -> asset id (the operator mapping), or
* one asset record or an iterable of records: :class:`~kamkatz.core.models.Device`
  objects, AssetSnapshot-like records (anything with ``asset_id``/``identity``)
  or plain mappings such as ``Device.to_dict()`` output.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from kamkatz.storage.asset_history import pseudonymize

from .models import (
    UNATTRIBUTED_PREFIX,
    CorrelationIdentityError,
    CorrelationValidationError,
    MatchConfidence,
)

__all__ = [
    "AssetMatch",
    "IdentityEvidence",
    "IdentityResolver",
    "ResolverSource",
]

_IDENTIFIER_ORDER: tuple[str, ...] = ("serial", "mac", "ip")
_CONFIDENCE_BY_KIND: dict[str, MatchConfidence] = {
    "serial": MatchConfidence.CONFIRMED,
    "mac": MatchConfidence.HIGH,
    "ip": MatchConfidence.MEDIUM,
}
_RECORD_KEYS = frozenset(
    {
        "asset_id",
        "identity",
        "services",
        "host",
        "serial",
        "mac",
        "ip",
        "vendor",
        "model",
        "intel",
        "extra",
    }
)
_HEX_DIGITS = frozenset("0123456789abcdef")


def _normalize_ip(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text.lower()


def _normalize_mac(value: str) -> str:
    text = str(value or "").strip().lower()
    digits = "".join(char for char in text if char in _HEX_DIGITS)
    return digits if len(digits) == 12 else text


def _normalize_serial(value: str) -> str:
    return str(value or "").strip().casefold()


def _normalize_identifier(kind: str, value: str) -> str:
    if kind == "ip":
        return _normalize_ip(value)
    if kind == "mac":
        return _normalize_mac(value)
    if kind == "serial":
        return _normalize_serial(value)
    raise CorrelationValidationError(f"unknown identifier kind: {kind!r}")


def _mac_variants(digits: str) -> set[str]:
    if len(digits) != 12:
        return set()
    pairs = [digits[index : index + 2] for index in range(0, 12, 2)]
    return {
        digits,
        ":".join(pairs),
        "-".join(pairs),
        ".".join(digits[index : index + 4] for index in range(0, 12, 4)),
    }


def _lookup_values(kind: str, value: str) -> tuple[str, ...]:
    """Raw normalized variants plus their stable pseudonyms.

    AssetSnapshot-style records pseudonymize IP/MAC/serial before storing them,
    so a lookup has to consider the pseudonym of every common spelling of the
    observed value, not only the raw text.
    """
    normalized = _normalize_identifier(kind, value)
    if not normalized:
        return ()
    variants = {normalized}
    if kind == "mac":
        variants |= _mac_variants(normalized)
    names: set[str] = set()
    for variant in variants:
        names.add(variant)
        names.add(pseudonymize(kind, variant))
    return tuple(sorted(names))


def _field(record: Any, name: str, default: Any = "") -> Any:
    if isinstance(record, Mapping):
        return record.get(name, default)
    return getattr(record, name, default)


@dataclass(frozen=True, slots=True)
class IdentityEvidence:
    """One observed thing that may or may not identify an asset.

    ``port`` and ``protocol`` are kept for context and for custom resolvers,
    but the built-in matching never uses them: a service banner alone cannot
    establish identity.
    """

    ip: str = ""
    mac: str = ""
    serial: str = ""
    port: int = 0
    protocol: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "ip", _normalize_ip(self.ip))
        object.__setattr__(self, "mac", _normalize_mac(self.mac))
        object.__setattr__(self, "serial", _normalize_serial(self.serial))
        if isinstance(self.port, bool) or not isinstance(self.port, int) or not 0 <= self.port <= 65535:
            raise CorrelationValidationError("evidence port must be an integer in 0..65535")
        object.__setattr__(self, "protocol", str(self.protocol or "").strip().lower())

    @property
    def identifiers(self) -> tuple[tuple[str, str], ...]:
        """Non-empty identifiers, strongest first (serial, mac, ip)."""
        values = {"serial": self.serial, "mac": self.mac, "ip": self.ip}
        return tuple((kind, values[kind]) for kind in _IDENTIFIER_ORDER if values[kind])


@dataclass(frozen=True, slots=True)
class AssetMatch:
    """The identity verdict for one piece of evidence."""

    asset_id: str
    confidence: MatchConfidence = MatchConfidence.UNATTRIBUTED
    evidence: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        asset_id = str(self.asset_id or "").strip()
        if not asset_id:
            raise CorrelationIdentityError("asset match requires a non-empty asset id")
        object.__setattr__(self, "asset_id", asset_id)
        try:
            confidence = MatchConfidence(self.confidence)
        except ValueError as exc:
            raise CorrelationIdentityError(f"unknown match confidence: {self.confidence!r}") from exc
        object.__setattr__(self, "confidence", confidence)
        object.__setattr__(self, "evidence", tuple(sorted(set(self.evidence or ()))))

    @property
    def attributed(self) -> bool:
        """Whether this is a real asset identity rather than a candidate."""
        return self.confidence.attributed and not self.asset_id.startswith(UNATTRIBUTED_PREFIX)

    def to_dict(self) -> dict[str, Any]:
        return {
            "asset_id": self.asset_id,
            "confidence": self.confidence.value,
            "attributed": self.attributed,
            "evidence": list(self.evidence),
        }


@runtime_checkable
class ResolverSource(Protocol):
    """Minimal contract for a custom resolver object."""

    def resolve(self, evidence: IdentityEvidence) -> AssetMatch | str | Mapping[str, Any] | None: ...


def _coerce_match(raw: Any) -> AssetMatch:
    if isinstance(raw, AssetMatch):
        return raw
    if isinstance(raw, str):
        return AssetMatch(raw, MatchConfidence.MEDIUM, ("custom-resolver",))
    if isinstance(raw, Mapping):
        return AssetMatch(
            asset_id=str(raw.get("asset_id", "")),
            confidence=raw.get("confidence", MatchConfidence.MEDIUM),
            evidence=tuple(raw.get("evidence") or ("custom-resolver",)),
        )
    raise CorrelationIdentityError(
        "a custom resolver must return an AssetMatch, an asset id or a mapping"
    )


def _looks_like_asset_record(mapping: Mapping[Any, Any]) -> bool:
    return bool(set(mapping) & _RECORD_KEYS)


def _record_identifiers(record: Any) -> list[tuple[str, str]]:
    """Every identifier a Device/AssetSnapshot/mapping record exposes."""
    pairs: list[tuple[str, str]] = []
    for kind, names in (
        ("ip", ("ip", "host", "address")),
        ("mac", ("mac", "mac_address", "hw_addr")),
        ("serial", ("serial", "serial_number")),
    ):
        for name in names:
            value = _field(record, name, "")
            if value:
                pairs.append((kind, str(value)))
    identity = _field(record, "identity", None)
    if isinstance(identity, Mapping):
        for kind in ("ip", "mac", "serial"):
            value = identity.get(kind)
            if value:
                pairs.append((kind, str(value)))
    for container_name in ("extra", "intel"):
        container = _field(record, container_name, None)
        if not isinstance(container, Mapping):
            continue
        for key, value in container.items():
            if not value:
                continue
            lowered = str(key).lower()
            if "mac" in lowered:
                pairs.append(("mac", str(value)))
            elif "serial" in lowered:
                pairs.append(("serial", str(value)))
            elif lowered in ("ip", "host", "address"):
                pairs.append(("ip", str(value)))
    return pairs


class IdentityResolver:
    """Resolve observed identifiers to asset identities, conservatively.

    ``source`` is duck-typed (see the module docstring).  ``operator_mapping``
    is an explicit identifier -> asset id override applied before anything
    else; it is also used when ``source`` itself is an operator mapping.
    """

    def __init__(
        self,
        source: Any = None,
        *,
        operator_mapping: Mapping[str, str] | None = None,
    ) -> None:
        self._custom: Any = None
        self._operator: dict[tuple[str, str], str] = {}
        self._index: dict[tuple[str, str], set[str]] = {}

        if operator_mapping is not None:
            self._add_operator_mapping(operator_mapping)
        if source is None:
            return
        if callable(getattr(source, "resolve", None)):
            self._custom = source
        elif isinstance(source, Mapping):
            if _looks_like_asset_record(source):
                self._index_record(source)
            else:
                self._add_operator_mapping(source)
        elif _looks_like_asset_object(source):
            self._index_record(source)
        elif isinstance(source, Iterable):
            for item in source:
                self._index_record(item)
        else:
            raise CorrelationIdentityError(
                "resolver source must be a resolver, operator mapping or asset records"
            )

    # ------------------------------------------------------------------ building
    def _add_operator_mapping(self, mapping: Mapping[str, str]) -> None:
        if not isinstance(mapping, Mapping):
            raise CorrelationIdentityError("operator mapping must be a mapping")
        for raw_key, raw_asset in mapping.items():
            asset = str(raw_asset).strip()
            if not asset:
                raise CorrelationIdentityError(f"operator mapping for {raw_key!r} has no asset id")
            for kind in ("ip", "mac", "serial"):
                if _matches_kind(kind, str(raw_key)):
                    normalized = _normalize_identifier(kind, str(raw_key))
                    self._operator[(kind, normalized)] = asset
                    break

    def _index_record(self, record: Any) -> None:
        asset_id = str(_field(record, "asset_id", "") or _field(record, "host", "") or "").strip()
        if not asset_id:
            raise CorrelationIdentityError("asset record has no asset_id (or host) to match against")
        for kind, value in _record_identifiers(record):
            normalized = _normalize_identifier(kind, value)
            if normalized:
                self._index.setdefault((kind, normalized), set()).add(asset_id)

    def _operator_asset(self, kind: str, value: str) -> str:
        for candidate in _lookup_values(kind, value):
            asset = self._operator.get((kind, candidate))
            if asset:
                return asset
        return ""

    # ------------------------------------------------------------------ resolving
    def resolve(self, evidence: IdentityEvidence | Mapping[str, Any]) -> AssetMatch:
        """Resolve one observation; never guesses an identity from a port."""
        if isinstance(evidence, Mapping):
            evidence = IdentityEvidence(
                ip=str(evidence.get("ip") or evidence.get("address") or ""),
                mac=str(evidence.get("mac") or ""),
                serial=str(evidence.get("serial") or ""),
                port=int(evidence.get("port") or 0),
                protocol=str(evidence.get("protocol") or ""),
            )
        if not isinstance(evidence, IdentityEvidence):
            raise TypeError("evidence must be an IdentityEvidence or a mapping")

        for kind, value in evidence.identifiers:
            asset = self._operator_asset(kind, value)
            if asset:
                return AssetMatch(asset, MatchConfidence.OPERATOR, (f"operator-mapping:{kind}",))

        if self._custom is not None:
            raw = self._custom.resolve(evidence)
            if raw is not None:
                return _coerce_match(raw)

        for kind, value in evidence.identifiers:
            matched: set[str] = set()
            for candidate in _lookup_values(kind, value):
                matched.update(self._index.get((kind, candidate), ()))
            if not matched:
                continue
            notes = [f"{kind}-match"]
            if len(matched) > 1:
                notes.append("ambiguous:" + ",".join(sorted(matched)))
            return AssetMatch(sorted(matched)[0], _CONFIDENCE_BY_KIND[kind], tuple(notes))

        candidate = (
            f"{UNATTRIBUTED_PREFIX}{evidence.ip}"
            if evidence.ip
            else f"{UNATTRIBUTED_PREFIX}unknown"
        )
        return AssetMatch(candidate, MatchConfidence.UNATTRIBUTED, ("no-identifier-match",))


def _matches_kind(kind: str, raw: str) -> bool:
    """Whether ``raw`` can plausibly be an identifier of ``kind``.

    Used only to classify operator mapping keys: an IP parses as an address, a
    MAC is twelve hex digits, and everything else is treated as a serial.
    """
    text = str(raw or "").strip()
    if kind == "ip":
        try:
            ipaddress.ip_address(text)
        except ValueError:
            return False
        return True
    if kind == "mac":
        return len(_normalize_mac(text)) == 12
    return bool(text)


def _looks_like_asset_object(source: Any) -> bool:
    return any(hasattr(source, name) for name in ("asset_id", "host", "identity"))
