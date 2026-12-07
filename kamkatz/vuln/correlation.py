"""Correlate reconnaissance observations with vulnerability catalog entries.

Every match states its basis and keeps the observation ids that produced it.
The confidence ladder is conservative on purpose:

* ``CONFIRMED`` requires an observation that actually verified the weakness
  (``verified: true`` and the entry's CVE or id named in that observation).
* A firmware version comparison - even combined with a vendor string - is at
  most ``POSSIBLE``.  ``STRONGLY_INDICATED`` needs agreeing signals such as a
  model pattern, an embedded-stack hit or an observed CVE id.
* ``NOT_AFFECTED`` is only reported when the identity is strong (vendor and
  model) and the parsed firmware is at or above the entry's fixed release.

OEM/embedded-stack entries are matched against actual stack evidence (for
example a ``GoAhead`` server header) and, when the entry declares one, the
affected firmware range - never against the brand alone.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from ..firmware.version_parser import (
    FirmwareRange,
    Version,
    parse_dahua_firmware,
    parse_generic_firmware,
    parse_hikvision_firmware,
)
from .knowledge_base import VulnerabilityKnowledgeBase, bundled_knowledge_base
from .models import FindingConfidence, VulnerabilityEntry

_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)


class MatchBasis(str, Enum):
    """What produced a match."""

    VENDOR = "vendor"
    MODEL = "model"
    FIRMWARE = "firmware"
    STACK = "stack"
    CVE_OBSERVED = "cve_observed"
    PROTOCOL = "protocol"


#: Bases ordered from most to least specific; the first hit becomes ``match_basis``.
_BASIS_PRIORITY = (
    MatchBasis.CVE_OBSERVED,
    MatchBasis.MODEL,
    MatchBasis.FIRMWARE,
    MatchBasis.STACK,
    MatchBasis.VENDOR,
    MatchBasis.PROTOCOL,
)


@dataclass(slots=True)
class VulnerabilityMatch:
    """One entry correlated to one asset, with its evidence."""

    entry: VulnerabilityEntry
    asset_id: str
    match_basis: MatchBasis
    confidence: FindingConfidence
    evidence_refs: list[str] = field(default_factory=list)
    affected_version_rationale: str = ""


# ----------------------------------------------------------------- asset access
def _asset_field(asset: Any, name: str, default: Any = "") -> Any:
    value = (
        asset.get(name, default)
        if isinstance(asset, Mapping)
        else getattr(asset, name, default)
    )
    return default if value is None else value


def _obs_field(obs: Any, name: str, default: Any = "") -> Any:
    value = (
        obs.get(name, default)
        if isinstance(obs, Mapping)
        else getattr(obs, name, default)
    )
    return default if value is None else value


def _obs_id(obs: Any) -> str:
    return str(_obs_field(obs, "id", ""))


def _obs_data(obs: Any) -> dict[str, Any]:
    data = _obs_field(obs, "data", {})
    return dict(data) if isinstance(data, Mapping) else {}


def _flatten_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, Mapping):
        return " ".join(f"{key} {_flatten_text(item)}" for key, item in value.items())
    if isinstance(value, (list, tuple, set)):
        return " ".join(_flatten_text(item) for item in value)
    return str(value)


# ------------------------------------------------------------------- matching
def _pattern_hit(pattern: str, text: str) -> bool:
    if not pattern or not text:
        return False
    try:
        return re.search(pattern, text, re.IGNORECASE) is not None
    except re.error:
        return pattern.lower() in text.lower()


def _range_state(rng: FirmwareRange, version: Version) -> str:
    """Classify ``version`` against ``rng``: in-range / fixed / below / above."""
    key = version.sort_key()
    if rng.fixed_from is not None and key >= rng.fixed_from.sort_key():
        return "fixed"
    if rng.affected_from is not None and key < rng.affected_from.sort_key():
        return "below"
    if rng.affected_to is not None and key > rng.affected_to.sort_key():
        return "above"
    return "in-range"


def _parse_firmware(text: str, vendor: str) -> Version | None:
    if not text:
        return None
    lowered = vendor.lower()
    parsers = [parse_generic_firmware]
    if lowered.startswith("hik"):
        parsers.insert(0, parse_hikvision_firmware)
    elif lowered.startswith("dahua"):
        parsers.insert(0, parse_dahua_firmware)
    for parser in parsers:
        version = parser(text)
        if version is not None:
            return version
    return None


def _firmware_candidates(
    asset: Any, observations: list[Any]
) -> list[tuple[Version, str]]:
    """Parsed firmware versions with the evidence reference that carried them."""
    vendor = str(_asset_field(asset, "vendor", "") or "")
    found: list[tuple[Version, str]] = []
    seen: set[tuple[int, int, int, int]] = set()

    def add(text: str, ref: str) -> None:
        version = _parse_firmware(text, vendor)
        if version is None or version.sort_key() in seen:
            return
        seen.add(version.sort_key())
        found.append((version, ref))

    add(str(_asset_field(asset, "firmware", "") or ""), "asset:firmware")
    for obs in observations:
        data = _obs_data(obs)
        for key, value in data.items():
            if not isinstance(value, str):
                continue
            key_text = str(key).lower()
            if any(token in key_text for token in ("firmware", "version", "build")):
                add(value, f"{_obs_id(obs) or 'observation'}:{key}")
    return found


def _asset_cve_tokens(asset: Any, observations: list[Any]) -> set[str]:
    chunks = [
        _flatten_text(_asset_field(asset, "intel", {})),
        _flatten_text(_asset_field(asset, "findings", [])),
        _flatten_text(_asset_field(asset, "osint", {})),
    ]
    for obs in observations:
        chunks.append(_flatten_text(_obs_data(obs)))
        chunks.append(str(_obs_field(obs, "target", "")))
    return {token.upper() for token in _CVE_RE.findall(" ".join(chunks))}


def _verification_tokens(observations: list[Any]) -> set[str]:
    """CVE ids / entry ids that an observation explicitly verified.

    Only observations that carry ``verified: true`` (or ``confirmed: true``)
    count; a banner that merely names a CVE is not a verification.
    """
    tokens: set[str] = set()
    for obs in observations:
        data = _obs_data(obs)
        if not (data.get("verified") is True or data.get("confirmed") is True):
            continue
        for token in _CVE_RE.findall(_flatten_text(data) + " " + str(_obs_field(obs, "target", ""))):
            tokens.add(token.upper())
        entry_id = data.get("entry_id")
        if entry_id:
            tokens.add(str(entry_id).upper())
    return tokens


def _protocol_tokens(observations: list[Any], capabilities: list[str]) -> set[str]:
    tokens = {str(cap).lower() for cap in capabilities or []}
    for obs in observations:
        proto = str(_obs_field(obs, "protocol", "")).lower()
        if proto:
            tokens.add(proto)
    return tokens


def _protocol_hit(name: str, tokens: set[str]) -> bool:
    needle = name.strip().lower()
    if not needle:
        return False
    return any(needle == token or needle in token for token in tokens)


class VulnerabilityCorrelator:
    """Turn asset facts and observations into explainable vulnerability matches."""

    def __init__(self, kb: VulnerabilityKnowledgeBase | None = None) -> None:
        self.kb = kb if kb is not None else bundled_knowledge_base()

    def correlate(
        self,
        asset: Any,
        observations: list[Any],
        capabilities: list[str],
    ) -> list[VulnerabilityMatch]:
        """Match every catalog entry against one asset.

        ``asset`` is a :class:`kamkatz.core.models.Device` or any mapping
        with ``host``/``vendor``/``model``/``firmware`` keys; ``observations``
        are :class:`kamkatz.recon.planner.Observation` values or mappings.
        Results are strongest first.
        """
        asset_id = str(
            _asset_field(asset, "host", "")
            or _asset_field(asset, "asset_id", "")
            or "asset"
        )
        vendor = str(_asset_field(asset, "vendor", "") or "")
        model = str(_asset_field(asset, "model", "") or "")
        observations = list(observations or [])
        capabilities = list(capabilities or [])

        evidence_text = " ".join(
            [
                vendor,
                model,
                str(_asset_field(asset, "firmware", "") or ""),
                str(_asset_field(asset, "device_type", "") or ""),
                _flatten_text([_obs_data(o) for o in observations]),
                _flatten_text([_obs_field(o, "target", "") for o in observations]),
            ]
        )
        firmware = _firmware_candidates(asset, observations)
        cve_tokens = _asset_cve_tokens(asset, observations)
        verified_tokens = _verification_tokens(observations)
        protocols = _protocol_tokens(observations, capabilities)

        matches: list[VulnerabilityMatch] = []
        for entry in self.kb.all_entries():
            match = self._match_entry(
                entry,
                asset_id=asset_id,
                vendor=vendor,
                model=model,
                evidence_text=evidence_text,
                firmware=firmware,
                cve_tokens=cve_tokens,
                verified_tokens=verified_tokens,
                protocols=protocols,
            )
            if match is not None:
                matches.append(match)
        matches.sort(
            key=lambda m: (-m.confidence.rank, -m.entry.severity.rank, m.entry.entry_id)
        )
        return matches

    # -- one entry -----------------------------------------------------------
    def _match_entry(
        self,
        entry: VulnerabilityEntry,
        *,
        asset_id: str,
        vendor: str,
        model: str,
        evidence_text: str,
        firmware: list[tuple[Version, str]],
        cve_tokens: set[str],
        verified_tokens: set[str],
        protocols: set[str],
    ) -> VulnerabilityMatch | None:
        bases: set[MatchBasis] = set()
        refs: list[str] = []
        states: set[str] = set()
        matched_version: Version | None = None

        for product in entry.affected_products:
            product_vendor = product.vendor.strip()
            product_name = product.product.strip()

            if product_vendor and product_vendor != "*":
                if vendor and product_vendor.lower() in vendor.lower():
                    bases.add(MatchBasis.VENDOR)
                    refs.append(f"asset:vendor={vendor}")
                elif product_vendor.lower() in evidence_text.lower():
                    bases.add(MatchBasis.VENDOR)
                    refs.append(f"observation:vendor-token={product_vendor}")

            if product_name and product_name.lower() in evidence_text.lower():
                bases.add(MatchBasis.STACK)
                refs.append(f"observation:stack={product_name}")

            if product_name and _protocol_hit(product_name, protocols):
                bases.add(MatchBasis.PROTOCOL)
                refs.append(f"capability:{product_name.lower()}")

            for pattern in product.model_patterns:
                if _pattern_hit(pattern, model) or _pattern_hit(pattern, evidence_text):
                    bases.add(MatchBasis.MODEL)
                    refs.append(f"observation:model-pattern={pattern}")

            if product.firmware_range is not None:
                for version, ref in firmware:
                    state = _range_state(product.firmware_range, version)
                    states.add(state)
                    if state == "in-range":
                        bases.add(MatchBasis.FIRMWARE)
                        if matched_version is None:
                            matched_version = version
                            refs.append(ref)

        for cve in entry.cves:
            if cve.upper() in cve_tokens or cve.lower() in evidence_text.lower():
                bases.add(MatchBasis.CVE_OBSERVED)
                refs.append(f"observation:cve={cve}")

        if not bases:
            return None

        confidence = self._confidence(entry, bases, states, matched_version, verified_tokens)
        basis = next(item for item in _BASIS_PRIORITY if item in bases)
        rationale = _rationale(entry, bases, states, matched_version)
        return VulnerabilityMatch(
            entry=entry,
            asset_id=asset_id,
            match_basis=basis,
            confidence=confidence,
            evidence_refs=_unique(refs),
            affected_version_rationale=rationale,
        )

    @staticmethod
    def _confidence(
        entry: VulnerabilityEntry,
        bases: set[MatchBasis],
        states: set[str],
        matched_version: Version | None,
        verified_tokens: set[str],
    ) -> FindingConfidence:
        verified = any(
            token.upper() in verified_tokens
            for token in [entry.entry_id, *entry.cves]
        )
        if verified:
            return FindingConfidence.CONFIRMED
        if MatchBasis.CVE_OBSERVED in bases:
            return FindingConfidence.STRONGLY_INDICATED
        if "in-range" in states:
            if MatchBasis.MODEL in bases:
                return FindingConfidence.STRONGLY_INDICATED
            # A version comparison alone is never more than possible.
            return FindingConfidence.POSSIBLE
        if (
            "fixed" in states
            and matched_version is None
            and MatchBasis.VENDOR in bases
            and MatchBasis.MODEL in bases
        ):
            return FindingConfidence.NOT_AFFECTED
        return FindingConfidence.POSSIBLE


def _rationale(
    entry: VulnerabilityEntry,
    bases: set[MatchBasis],
    states: set[str],
    matched_version: Version | None,
) -> str:
    parts: list[str] = []
    has_range = any(product.firmware_range is not None for product in entry.affected_products)
    if "in-range" in states and matched_version is not None:
        parts.append(
            f"firmware {matched_version.display} is inside the declared affected range"
        )
    elif "fixed" in states and matched_version is None:
        parts.append("firmware is at or above the fixed release")
    elif states:
        parts.append("firmware is outside the declared affected range")
    elif has_range:
        parts.append("asset firmware unknown or unparseable; version applicability unproven")
    else:
        parts.append("entry declares no firmware range; version applicability cannot be proven")
    if MatchBasis.CVE_OBSERVED in bases:
        parts.append("CVE id observed in evidence")
    if MatchBasis.MODEL in bases:
        parts.append("model pattern matched")
    if MatchBasis.STACK in bases:
        parts.append("embedded stack/product matched")
    if MatchBasis.VENDOR in bases:
        parts.append("vendor matched")
    if MatchBasis.PROTOCOL in bases:
        parts.append("protocol capability matched")
    return "; ".join(parts)


def _unique(values: list[str]) -> list[str]:
    out: list[str] = []
    for value in values:
        if value and value not in out:
            out.append(value)
    return out
