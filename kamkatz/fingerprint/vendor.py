"""Vendor/OEM identity profiles and explainable fingerprint matching.

A profile is a declarative YAML document (see
``kamkatz/data/schemas/vendor_profile_schema.yaml``) describing one
manufacturer, retail brand, OEM platform, firmware family, SoC family or
embedded stack.

Brand, OEM, model, firmware and SoC are deliberately separate concepts:

* ``brand`` is the name on the product (manufacturer or retail brand).
* ``oem`` is the platform builder that may have produced it.
* model, firmware and SoC evidence live in their own fields and profiles.

An alias is a lookup convenience only.  It can never confirm an OEM
relationship: :meth:`VendorProfileRegistry.match_fingerprints` scores only
fingerprint observations, and only a matched ``oem_platform`` profile can ever
set the ``oem`` field on a hypothesis.
"""

from __future__ import annotations

import functools
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import date
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from ..core.models import Confidence

#: Version of the profile document format implemented by this module.
SCHEMA_VERSION = 1

#: Allowed ``kind`` values.  A kind says what the profile describes, not who built it.
PROFILE_KINDS: tuple[str, ...] = (
    "manufacturer",
    "retail_brand",
    "oem_platform",
    "firmware_family",
    "soc_family",
    "embedded_stack",
)

#: Lifecycle of a profile.  ``verified`` requires a fixture or authorized device.
PROFILE_STATUSES: tuple[str, ...] = ("research", "experimental", "verified", "deprecated")

#: Confidence labels attached to a single fingerprint.
FINGERPRINT_CONFIDENCES: tuple[str, ...] = ("low", "medium", "high")

#: Review lifecycle of a data pack (independent of its research ``status``).
PROFILE_REVIEW_STATUSES: tuple[str, ...] = (
    "unreviewed",
    "provisional",
    "reviewed",
    "rejected",
    "deprecated",
)

#: Rule id/version attached to hypotheses produced by the fingerprint matcher.
FINGERPRINT_RULE_ID = "vendor.fingerprint"
FINGERPRINT_RULE_VERSION = 1

#: A fingerprint at or above this weight is a "high-confidence rule" and needs
#: both a positive and a negative fixture before it can be trusted.
HIGH_CONFIDENCE_WEIGHT = 0.8

#: Observation types understood by :meth:`VendorProfileRegistry.match_fingerprints`.
OBSERVATION_TYPES: tuple[str, ...] = (
    "http_server",
    "http_realm",
    "http_title",
    "http_body",
    "http_header",
    "cookie",
    "rtsp",
    "onvif",
    "port",
    "path",
    "mdns",
    "ssdp",
    "snmp",
    "tls_cert",
    "firmware_string",
    "model_string",
)

#: Profile kinds that describe a product brand rather than a platform family.
_BRAND_KINDS = frozenset({"manufacturer", "retail_brand"})
_OEM_KIND = "oem_platform"

#: Score thresholds for the explainable confidence ladder.  Weights rank
#: evidence; they are not probabilities.
_CONFIRM_SCORE = 1.4
_LIKELY_SCORE = 0.8
_STRONG_WEIGHT = 0.9

_PROFILE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


# --------------------------------------------------------------------------- errors
class VendorProfileError(ValueError):
    """Raised when a vendor profile document is unreadable or invalid."""

    def __init__(self, source: str | Path, errors: list[str]) -> None:
        self.source = str(source)
        self.errors = list(errors)
        detail = "; ".join(self.errors) or "invalid profile"
        super().__init__(f"{self.source}: {detail}")


# --------------------------------------------------------------------------- models
@dataclass(frozen=True, slots=True)
class Fingerprint:
    """One weighted observation pattern that hints at a profile."""

    observation_type: str
    pattern: str
    weight: float = 0.5
    confidence: str = "medium"
    source: str = ""
    last_verified: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "observation_type": self.observation_type,
            "pattern": self.pattern,
            "weight": self.weight,
            "confidence": self.confidence,
            "source": self.source,
            "last_verified": self.last_verified,
        }


@dataclass(frozen=True, slots=True)
class VendorProfile:
    """One vendor/OEM/platform identity profile."""

    profile_id: str
    kind: str
    canonical: str
    aliases: tuple[str, ...] = ()
    related_brands: tuple[str, ...] = ()
    possible_oem_relationships: tuple[str, ...] = ()
    caveats: tuple[str, ...] = ()
    device_roles: tuple[str, ...] = ()
    model_patterns: tuple[str, ...] = ()
    protocol_candidates: tuple[str, ...] = ()
    vendor_adapters: tuple[str, ...] = ()
    fingerprints: tuple[Fingerprint, ...] = ()
    firmware_patterns: tuple[str, ...] = ()
    soc_hints: tuple[str, ...] = ()
    checks: tuple[str, ...] = ()
    fixtures: tuple[str, ...] = ()
    status: str = "research"
    source_path: str = ""

    @property
    def is_brand(self) -> bool:
        """True when this profile describes a product brand."""
        return self.kind in _BRAND_KINDS

    @property
    def is_oem_platform(self) -> bool:
        """True when this profile describes an OEM/ODM platform family."""
        return self.kind == _OEM_KIND

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": SCHEMA_VERSION,
            "profile_id": self.profile_id,
            "kind": self.kind,
            "names": {"canonical": self.canonical, "aliases": list(self.aliases)},
            "relationships": {
                "parent_or_related_brands": list(self.related_brands),
                "possible_oem_relationships": list(self.possible_oem_relationships),
                "caveats": list(self.caveats),
            },
            "products": {
                "device_roles": list(self.device_roles),
                "model_patterns": list(self.model_patterns),
            },
            "protocols": {
                "supported_candidates": list(self.protocol_candidates),
                "vendor_adapters": list(self.vendor_adapters),
            },
            "fingerprints": [fingerprint.to_dict() for fingerprint in self.fingerprints],
            "firmware": {"patterns": list(self.firmware_patterns)},
            "soc_hints": list(self.soc_hints),
            "checks": list(self.checks),
            "fixtures": list(self.fixtures),
            "status": self.status,
        }


@dataclass(frozen=True, slots=True)
class VendorObservation:
    """A single observation fed into fingerprint matching."""

    observation_type: str
    value: str
    observed_at: str | None = None

    @classmethod
    def coerce(cls, item: Any) -> VendorObservation | None:
        """Normalize a dict or object into a :class:`VendorObservation`.

        Dicts may use ``observation_type``/``kind``/``type`` plus
        ``value``/``pattern``.  Objects with matching attributes work too.
        Anything unrecognized becomes ``None`` instead of raising, because
        observations come from hostile devices.
        """
        if isinstance(item, cls):
            return item
        if isinstance(item, Mapping):
            observation_type = item.get("observation_type") or item.get("kind") or item.get("type")
            value = item.get("value", item.get("pattern"))
            observed_at = item.get("observed_at", item.get("timestamp"))
            if observation_type and value is not None:
                return cls(
                    str(observation_type),
                    str(value),
                    str(observed_at) if observed_at is not None else None,
                )
            return None
        observation_type = (
            getattr(item, "observation_type", None)
            or getattr(item, "kind", None)
            or getattr(item, "type", None)
        )
        value = getattr(item, "value", None)
        if value is None:
            value = getattr(item, "pattern", None)
        observed_at = getattr(item, "observed_at", None) or getattr(item, "timestamp", None)
        if observation_type and value is not None:
            return cls(
                str(observation_type),
                str(value),
                str(observed_at) if observed_at is not None else None,
            )
        return None


@dataclass(frozen=True, slots=True)
class MatchedFingerprint:
    """One fingerprint that fired against one observation."""

    profile_id: str
    observation_type: str
    pattern: str
    weight: float
    confidence: str
    matched_value: str
    observed_at: str | None = None

    @property
    def evidence_ref(self) -> str:
        return f"{self.profile_id}:{self.observation_type}:{self.pattern}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "observation_type": self.observation_type,
            "pattern": self.pattern,
            "weight": self.weight,
            "confidence": self.confidence,
            "matched_value": self.matched_value,
            "observed_at": self.observed_at,
            "evidence_ref": self.evidence_ref,
        }


@dataclass(slots=True)
class VendorHypothesis:
    """One ranked identity hypothesis produced by fingerprint matching.

    ``brand`` and ``oem`` are independent: a brand profile sets only
    ``brand``, an OEM platform profile sets only ``oem``, and neither is
    derived from an alias.
    """

    vendor_id: str
    brand: str | None = None
    oem: str | None = None
    confidence: Confidence = Confidence.POSSIBLE
    evidence_refs: list[str] = field(default_factory=list)
    matched_fingerprints: list[MatchedFingerprint] = field(default_factory=list)
    #: Evidence that argues against this hypothesis (conflicting indicators).
    contradictory_evidence: list[str] = field(default_factory=list)
    #: Rule that produced the hypothesis and the version of its logic.
    rule_id: str = FINGERPRINT_RULE_ID
    rule_version: int = FINGERPRINT_RULE_VERSION
    #: Most recent observation timestamp seen for the matched fingerprints.
    last_observed: str | None = None
    #: Other plausible candidates when the evidence is ambiguous.
    alternatives: list[str] = field(default_factory=list)
    #: Manual corrections, oldest first (``"<actor>@<at>: <from>-><to> (<reason>)"``).
    override_history: list[str] = field(default_factory=list)

    @property
    def score(self) -> float:
        """Sum of the matched fingerprint weights (a ranking aid, not a probability)."""
        return round(sum(match.weight for match in self.matched_fingerprints), 3)

    @property
    def confidence_band(self) -> str:
        """Calibrated band label; never a false-precision percentage."""
        if self.contradictory_evidence:
            return "unknown"
        if self.confidence is Confidence.CONFIRMED:
            return "confirmed"
        if self.confidence is Confidence.LIKELY:
            return "high"
        if self.score > 0:
            return "low"
        return "unknown"

    def to_dict(self) -> dict[str, Any]:
        return {
            "vendor_id": self.vendor_id,
            "brand": self.brand,
            "oem": self.oem,
            "confidence": self.confidence.value,
            "confidence_band": self.confidence_band,
            "score": self.score,
            "score_is_probability": False,
            "evidence_refs": list(self.evidence_refs),
            "matched_fingerprints": [match.to_dict() for match in self.matched_fingerprints],
            "contradictory_evidence": list(self.contradictory_evidence),
            "rule_id": self.rule_id,
            "rule_version": self.rule_version,
            "last_observed": self.last_observed,
            "alternatives": list(self.alternatives),
            "override_history": list(self.override_history),
        }


# --------------------------------------------------------------------------- matching helpers
def _match_fingerprint(
    profile_id: str,
    fingerprint: Fingerprint,
    observation: VendorObservation,
) -> MatchedFingerprint | None:
    if fingerprint.observation_type != observation.observation_type:
        return None
    if fingerprint.observation_type == "port":
        hit = fingerprint.pattern.strip() == observation.value.strip()
    else:
        hit = fingerprint.pattern.casefold() in observation.value.casefold()
    if not hit:
        return None
    return MatchedFingerprint(
        profile_id=profile_id,
        observation_type=fingerprint.observation_type,
        pattern=fingerprint.pattern,
        weight=fingerprint.weight,
        confidence=fingerprint.confidence,
        matched_value=observation.value,
        observed_at=observation.observed_at,
    )


def fingerprint_matches(fingerprint: Fingerprint, observation: VendorObservation) -> bool:
    """Public wrapper over the matching semantics used by the registry.

    Substring (case-insensitive) for every observation type except ``port``,
    which requires exact equality.  Fixtures in data packs are checked with
    this so they cannot drift from the real matcher.
    """
    return _match_fingerprint("", fingerprint, observation) is not None


def _confidence_for(matched: list[MatchedFingerprint]) -> Confidence:
    score = sum(match.weight for match in matched)
    if score >= _CONFIRM_SCORE and len(matched) >= 2:
        return Confidence.CONFIRMED
    if score >= _LIKELY_SCORE or max(match.weight for match in matched) >= _STRONG_WEIGHT:
        return Confidence.LIKELY
    return Confidence.POSSIBLE


# --------------------------------------------------------------------------- registry
class VendorProfileRegistry:
    """In-memory registry of vendor profiles loaded from YAML documents."""

    def __init__(self) -> None:
        self._profiles: dict[str, VendorProfile] = {}

    def __len__(self) -> int:
        return len(self._profiles)

    def __contains__(self, profile_id: object) -> bool:
        return isinstance(profile_id, str) and self.get(profile_id) is not None

    # ------------------------------------------------------------------ loading
    def load_profile(self, path: str | Path) -> VendorProfile:
        """Load, validate and register one profile document."""
        path = Path(path)
        data = _read_profile(path)
        errors = validate_profile_data(data)
        if errors:
            raise VendorProfileError(path, errors)
        profile = _build_profile(data, path)
        self._profiles[profile.profile_id] = profile
        return profile

    def load_directory(self, directory: str | Path) -> int:
        """Load every ``*.yaml``/``*.yml`` profile in ``directory``; returns the count.

        Profile ids must be unique across the directory: two files declaring the
        same id are rejected instead of silently overwriting one another.
        """
        loaded = 0
        seen: dict[str, Path] = {}
        for path in sorted(Path(directory).glob("*.y*ml")):
            data = _read_profile(path)
            errors = validate_profile_data(data)
            if errors:
                raise VendorProfileError(path, errors)
            profile_id = str(data["profile_id"])
            if profile_id in seen:
                raise VendorProfileError(
                    path,
                    [f"duplicate profile_id {profile_id!r} (already loaded from {seen[profile_id].name})"],
                )
            seen[profile_id] = path
            self._profiles[profile_id] = _build_profile(data, path)
            loaded += 1
        return loaded

    # ------------------------------------------------------------------ lookup
    def get(self, profile_id: str) -> VendorProfile | None:
        """Find a profile by id, canonical name or alias (case-insensitive).

        Alias lookup is a convenience for humans.  It carries no identity
        claim and is never consulted by :meth:`match_fingerprints`.
        """
        key = profile_id.strip().casefold()
        if key in self._profiles:
            return self._profiles[key]
        profiles = self.all_profiles()
        for profile in profiles:
            if profile.canonical.casefold() == key:
                return profile
        for profile in profiles:
            if any(alias.casefold() == key for alias in profile.aliases):
                return profile
        return None

    def all_profiles(self) -> list[VendorProfile]:
        """Every loaded profile, ordered by profile id for determinism."""
        return [self._profiles[key] for key in sorted(self._profiles)]

    # ------------------------------------------------------------------ matching
    def match_fingerprints(self, observations: Iterable[Any]) -> list[VendorHypothesis]:
        """Score observations against every loaded profile.

        Returns one hypothesis per profile with at least one matching
        fingerprint, best first.  A fingerprint counts once per profile even
        when several observations contain it.
        """
        coerced = [
            observation
            for item in observations
            if (observation := VendorObservation.coerce(item)) is not None
        ]
        hypotheses: list[VendorHypothesis] = []
        for profile in self.all_profiles():
            matched: list[MatchedFingerprint] = []
            seen: set[tuple[str, str]] = set()
            for fingerprint in profile.fingerprints:
                key = (fingerprint.observation_type, fingerprint.pattern)
                if key in seen:
                    continue
                for observation in coerced:
                    match = _match_fingerprint(profile.profile_id, fingerprint, observation)
                    if match is not None:
                        matched.append(match)
                        seen.add(key)
                        break
            if not matched:
                continue
            hypotheses.append(
                VendorHypothesis(
                    vendor_id=profile.profile_id,
                    brand=profile.canonical if profile.is_brand else None,
                    # Only a matched OEM platform profile may ever claim OEM identity.
                    oem=profile.canonical if profile.is_oem_platform else None,
                    confidence=_confidence_for(matched),
                    evidence_refs=[match.evidence_ref for match in matched],
                    matched_fingerprints=matched,
                )
            )
        hypotheses.sort(key=lambda h: (-h.score, -len(h.matched_fingerprints), h.vendor_id))
        for hypothesis in hypotheses:
            observed = [
                match.observed_at for match in hypothesis.matched_fingerprints if match.observed_at
            ]
            hypothesis.last_observed = max(observed) if observed else None
            hypothesis.alternatives = [
                other.vendor_id for other in hypotheses if other is not hypothesis
            ][:4]
        return hypotheses


# --------------------------------------------------------------------------- validation
def validate_profile_data(data: Any) -> list[str]:
    """Validate parsed profile data against schema version 1.

    Returns a list of human-readable problems; an empty list means valid.
    """
    errors: list[str] = []
    if not isinstance(data, Mapping):
        return ["profile must be a mapping"]

    if data.get("schema_version") != SCHEMA_VERSION:
        errors.append(f"schema_version must be {SCHEMA_VERSION}")
    profile_id = data.get("profile_id")
    if not isinstance(profile_id, str) or not _PROFILE_ID_RE.match(profile_id):
        errors.append("profile_id must be a lowercase identifier (a-z, 0-9, '-', '_')")
    if data.get("kind") not in PROFILE_KINDS:
        errors.append(f"kind must be one of: {', '.join(PROFILE_KINDS)}")

    names = data.get("names")
    if not isinstance(names, Mapping):
        errors.append("names must be a mapping")
    else:
        canonical = names.get("canonical")
        if not isinstance(canonical, str) or not canonical.strip():
            errors.append("names.canonical must be a non-empty string")
        _check_str_list(names, "aliases", "names.aliases", errors)

    relationships = data.get("relationships")
    if relationships is not None:
        if not isinstance(relationships, Mapping):
            errors.append("relationships must be a mapping")
        else:
            for key in ("parent_or_related_brands", "possible_oem_relationships", "caveats"):
                _check_str_list(relationships, key, f"relationships.{key}", errors)

    products = data.get("products")
    if products is not None:
        if not isinstance(products, Mapping):
            errors.append("products must be a mapping")
        else:
            for key in ("device_roles", "model_patterns"):
                _check_str_list(products, key, f"products.{key}", errors)

    protocols = data.get("protocols")
    if protocols is not None:
        if not isinstance(protocols, Mapping):
            errors.append("protocols must be a mapping")
        else:
            for key in ("supported_candidates", "vendor_adapters"):
                _check_str_list(protocols, key, f"protocols.{key}", errors)

    fingerprints = data.get("fingerprints")
    if fingerprints is not None:
        if not isinstance(fingerprints, list):
            errors.append("fingerprints must be a list")
        else:
            for index, entry in enumerate(fingerprints):
                _validate_fingerprint(entry, index, errors)

    firmware = data.get("firmware")
    if firmware is not None:
        if not isinstance(firmware, Mapping):
            errors.append("firmware must be a mapping")
        else:
            _check_str_list(firmware, "patterns", "firmware.patterns", errors)

    for key in ("soc_hints", "checks", "fixtures"):
        _check_str_list(data, key, key, errors)

    _validate_rule_fixtures(data, errors)
    _validate_review(data, errors)
    _validate_version_history(data, errors)

    if data.get("status") not in PROFILE_STATUSES:
        errors.append(f"status must be one of: {', '.join(PROFILE_STATUSES)}")
    return errors


def _validate_rule_fixtures(data: Mapping[str, Any], errors: list[str]) -> None:
    """Validate the per-rule positive/negative fixture matrix."""
    entries = data.get("rule_fixtures")
    if entries is None:
        return
    if not isinstance(entries, list):
        errors.append("rule_fixtures must be a list")
        return
    declared: set[tuple[Any, Any]] = set()
    for fingerprint in data.get("fingerprints") or []:
        if isinstance(fingerprint, Mapping):
            declared.add((fingerprint.get("observation_type"), fingerprint.get("pattern")))
    seen: set[tuple[Any, Any]] = set()
    for index, entry in enumerate(entries):
        where = f"rule_fixtures[{index}]"
        if not isinstance(entry, Mapping):
            errors.append(f"{where} must be a mapping")
            continue
        key = (entry.get("observation_type"), entry.get("pattern"))
        if not all(isinstance(part, str) and part for part in key):
            errors.append(f"{where} requires observation_type and pattern")
            continue
        if key not in declared:
            errors.append(f"{where} references an undeclared fingerprint {key[0]}:{key[1]}")
        if key in seen:
            errors.append(f"{where} duplicates a fixture for {key[0]}:{key[1]}")
        seen.add(key)
        for side in ("positive", "negative"):
            value = entry.get(side)
            if not isinstance(value, str) or not value.strip():
                errors.append(f"{where}.{side} must be a non-empty string")


def _validate_review(data: Mapping[str, Any], errors: list[str]) -> None:
    review = data.get("review")
    if review is None:
        return
    if not isinstance(review, Mapping):
        errors.append("review must be a mapping")
        return
    if review.get("status") not in PROFILE_REVIEW_STATUSES:
        errors.append(f"review.status must be one of: {', '.join(PROFILE_REVIEW_STATUSES)}")
    reviewer = review.get("reviewer")
    if reviewer is not None and not isinstance(reviewer, str):
        errors.append("review.reviewer must be a string")
    reviewed_at = review.get("reviewed_at")
    if reviewed_at is not None and not _is_date_value(reviewed_at):
        errors.append("review.reviewed_at must be YYYY-MM-DD or null")
    rationale = review.get("rationale")
    if rationale is not None and not isinstance(rationale, str):
        errors.append("review.rationale must be a string")


def _validate_version_history(data: Mapping[str, Any], errors: list[str]) -> None:
    history = data.get("version_history")
    if history is None:
        return
    if not isinstance(history, list):
        errors.append("version_history must be a list")
        return
    for index, entry in enumerate(history):
        where = f"version_history[{index}]"
        if not isinstance(entry, Mapping):
            errors.append(f"{where} must be a mapping")
            continue
        version = entry.get("version")
        if not isinstance(version, (str, int)) or isinstance(version, bool) or not str(version):
            errors.append(f"{where}.version is required")
        change = entry.get("change")
        if not isinstance(change, str) or not change.strip():
            errors.append(f"{where}.change must be a non-empty string")
        entry_date = entry.get("date")
        if entry_date is not None and not _is_date_value(entry_date):
            errors.append(f"{where}.date must be YYYY-MM-DD")
        source = entry.get("source")
        if source is not None and not isinstance(source, str):
            errors.append(f"{where}.source must be a string")


def _is_date_value(value: Any) -> bool:
    """True for a real ``date``/``datetime`` or an ISO ``YYYY-MM-DD`` string.

    YAML parses an unquoted ``2026-12-08`` into :class:`datetime.date`, so both
    the string and the parsed form are accepted.
    """
    if isinstance(value, date):
        return True
    if not isinstance(value, str) or not _DATE_RE.match(value):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _validate_fingerprint(entry: Any, index: int, errors: list[str]) -> None:
    where = f"fingerprints[{index}]"
    if not isinstance(entry, Mapping):
        errors.append(f"{where} must be a mapping")
        return
    if entry.get("observation_type") not in OBSERVATION_TYPES:
        errors.append(f"{where}.observation_type must be one of: {', '.join(OBSERVATION_TYPES)}")
    pattern = entry.get("pattern")
    if not isinstance(pattern, str) or not pattern.strip():
        errors.append(f"{where}.pattern must be a non-empty string")
    weight = entry.get("weight")
    if (
        isinstance(weight, bool)
        or not isinstance(weight, (int, float))
        or not 0.0 <= float(weight) <= 1.0
    ):
        errors.append(f"{where}.weight must be a number between 0 and 1")
    if entry.get("confidence") not in FINGERPRINT_CONFIDENCES:
        errors.append(f"{where}.confidence must be one of: {', '.join(FINGERPRINT_CONFIDENCES)}")
    source = entry.get("source")
    if not isinstance(source, str) or not source.strip():
        errors.append(f"{where}.source must be a non-empty string (URL or fixture id)")
    if "last_verified" not in entry:
        errors.append(f"{where}.last_verified is required (a date or null)")
    else:
        last_verified = entry.get("last_verified")
        if last_verified is not None:
            if not isinstance(last_verified, str) or not _DATE_RE.match(last_verified):
                errors.append(f"{where}.last_verified must be YYYY-MM-DD or null")
            else:
                try:
                    date.fromisoformat(last_verified)
                except ValueError:
                    errors.append(f"{where}.last_verified is not a real date")


def _check_str_list(mapping: Mapping[str, Any], key: str, where: str, errors: list[str]) -> None:
    value = mapping.get(key)
    if value is None:
        return
    if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
        errors.append(f"{where} must be a list of strings")


def validate_profile_file(path: str | Path) -> list[str]:
    """Validate one profile file; unreadable or malformed files return problems."""
    try:
        data = _read_profile(Path(path))
    except VendorProfileError as exc:
        return exc.errors
    return validate_profile_data(data)


# --------------------------------------------------------------------------- parsing
def _read_profile(path: Path) -> Any:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise VendorProfileError(path, [f"cannot read file: {exc}"]) from exc
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise VendorProfileError(path, [f"invalid YAML: {exc}"]) from exc


def _str_tuple(value: Any) -> tuple[str, ...]:
    if not value:
        return ()
    return tuple(str(item) for item in value)


def _build_profile(data: Mapping[str, Any], path: Path) -> VendorProfile:
    names = data["names"]
    relationships = data.get("relationships") or {}
    products = data.get("products") or {}
    protocols = data.get("protocols") or {}
    firmware = data.get("firmware") or {}
    return VendorProfile(
        profile_id=str(data["profile_id"]),
        kind=str(data["kind"]),
        canonical=str(names["canonical"]),
        aliases=_str_tuple(names.get("aliases")),
        related_brands=_str_tuple(relationships.get("parent_or_related_brands")),
        possible_oem_relationships=_str_tuple(relationships.get("possible_oem_relationships")),
        caveats=_str_tuple(relationships.get("caveats")),
        device_roles=_str_tuple(products.get("device_roles")),
        model_patterns=_str_tuple(products.get("model_patterns")),
        protocol_candidates=_str_tuple(protocols.get("supported_candidates")),
        vendor_adapters=_str_tuple(protocols.get("vendor_adapters")),
        fingerprints=tuple(
            Fingerprint(
                observation_type=str(entry["observation_type"]),
                pattern=str(entry["pattern"]),
                weight=float(entry.get("weight", 0.5)),
                confidence=str(entry.get("confidence", "medium")),
                source=str(entry.get("source", "")),
                last_verified=entry.get("last_verified"),
            )
            for entry in data.get("fingerprints") or ()
        ),
        firmware_patterns=_str_tuple(firmware.get("patterns")),
        soc_hints=_str_tuple(data.get("soc_hints")),
        checks=_str_tuple(data.get("checks")),
        fixtures=_str_tuple(data.get("fixtures")),
        status=str(data["status"]),
        source_path=str(path),
    )


# --------------------------------------------------------------------------- bundled data
def bundled_vendor_dir() -> Path:
    """Directory holding the vendor profiles shipped with KAMKATZ."""
    return Path(str(resources.files("kamkatz.data").joinpath("vendors")))


def bundled_schema_path() -> Path:
    """Path of the bundled vendor profile schema document."""
    return Path(
        str(resources.files("kamkatz.data").joinpath("schemas").joinpath(
            "vendor_profile_schema.yaml"
        ))
    )


def load_schema() -> dict[str, Any]:
    """Load the bundled schema document (declarative reference for validators)."""
    raw = yaml.safe_load(bundled_schema_path().read_text(encoding="utf-8"))
    return raw if isinstance(raw, dict) else {}


@functools.lru_cache(maxsize=1)
def bundled_registry() -> VendorProfileRegistry:
    """Registry loaded from the profiles bundled in ``kamkatz/data/vendors``."""
    registry = VendorProfileRegistry()
    registry.load_directory(bundled_vendor_dir())
    return registry
