"""Versioned vulnerability-intelligence models.

Severity and confidence are separate values: severity says how bad the
weakness would be, confidence says how strongly the evidence supports that
*this* asset is affected.  A firmware version comparison alone can therefore
never produce :attr:`FindingConfidence.CONFIRMED` - that requires technical
verification evidence (see :mod:`kamkatz.vuln.correlation`).

Every entry carries its own ``schema_version``.  Unknown versions are rejected
by the loader instead of being guessed at, and each entry keeps the provenance
of where it was loaded from in :mod:`kamkatz.vuln.knowledge_base`.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from ..core.models import Severity
from ..firmware.version_parser import FirmwareRange, Version, parse_generic_firmware

#: Version of the vulnerability entry format implemented by this module.
SCHEMA_VERSION = "1.0"

#: Schema versions this build accepts.  Unknown versions are rejected, never guessed.
SUPPORTED_SCHEMA_VERSIONS: frozenset[str] = frozenset({SCHEMA_VERSION})

#: Allowed ``Reference.source`` values.
REFERENCE_SOURCES: tuple[str, ...] = ("vendor", "nvd", "cisa", "research", "other")

#: CVSS versions the schema can carry.
CVSS_VERSIONS: tuple[str, ...] = ("2.0", "3.0", "3.1", "4.0")


class FindingConfidence(str, Enum):
    """How strongly the evidence supports an affected / not-affected claim.

    Deliberately independent of :class:`kamkatz.core.models.Severity`: a
    confirmed low-severity issue is still low severity, and a critical issue
    inferred from a version string alone is still only possible.
    """

    #: the weakness was exercised and the response proved it
    CONFIRMED = "confirmed"
    #: multiple independent signals agree, but nothing was exercised
    STRONGLY_INDICATED = "strongly-indicated"
    #: a version, banner or model hint suggests it; unverified
    POSSIBLE = "possible"
    #: evidence actively shows the asset is outside the affected set
    NOT_AFFECTED = "not-affected"
    #: evidence exists but does not decide either way
    INCONCLUSIVE = "inconclusive"
    #: no evidence could be gathered for this claim
    UNSUPPORTED = "unsupported"

    @property
    def rank(self) -> int:
        """Strength ordering, highest for the best-supported claim."""
        return _CONFIDENCE_RANK[self.value]


_CONFIDENCE_RANK = {
    "confirmed": 5,
    "strongly-indicated": 4,
    "possible": 3,
    "inconclusive": 2,
    "not-affected": 1,
    "unsupported": 0,
}


# --------------------------------------------------------------------- helpers
def _as_str_list(value: Any) -> list[str]:
    """Normalize a YAML scalar/list into ``list[str]`` without inventing data."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, Mapping):
        return [str(key) for key in value]
    return [str(item) for item in value if item is not None]


def _optional_str(value: Any) -> str | None:
    if value is None or value == "":
        return None
    return str(value)


def _version_text(version: Version) -> str:
    text = f"{version.major}.{version.minor}.{version.patch}"
    if version.build:
        text += f" build {version.build}"
    return text


def _version_from(value: Any) -> Version | None:
    if value is None or value == "":
        return None
    if isinstance(value, Version):
        return value
    return parse_generic_firmware(str(value))


def firmware_range_to_dict(rng: FirmwareRange | None) -> dict[str, str | None] | None:
    """Serialize an affected window for YAML/JSON, keeping empty bounds ``None``."""
    if rng is None:
        return None
    return {
        "affected_from": _version_text(rng.affected_from) if rng.affected_from else None,
        "affected_to": _version_text(rng.affected_to) if rng.affected_to else None,
        "fixed_from": _version_text(rng.fixed_from) if rng.fixed_from else None,
    }


def firmware_range_from_dict(data: Mapping[str, Any] | FirmwareRange | None) -> FirmwareRange | None:
    """Parse an affected window; unparseable versions become ``None`` bounds."""
    if not data:
        return None
    if isinstance(data, FirmwareRange):
        return data
    if not isinstance(data, Mapping):
        raise TypeError(f"firmware_range must be a mapping, got {type(data).__name__}")
    return FirmwareRange(
        affected_from=_version_from(data.get("affected_from")),
        affected_to=_version_from(data.get("affected_to")),
        fixed_from=_version_from(data.get("fixed_from")),
    )


# --------------------------------------------------------------------- models
@dataclass(slots=True)
class CVSSScore:
    """One CVSS score as published by a scoring authority."""

    version: str
    vector: str
    base_score: float
    severity_label: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "vector": self.vector,
            "base_score": self.base_score,
            "severity_label": self.severity_label,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CVSSScore:
        if not isinstance(data, Mapping):
            raise TypeError(f"cvss score must be a mapping, got {type(data).__name__}")
        return cls(
            version=str(data.get("version") or ""),
            vector=str(data.get("vector") or ""),
            base_score=float(data.get("base_score") or 0.0),
            severity_label=str(data.get("severity_label") or ""),
        )


@dataclass(slots=True)
class Reference:
    """A public reference for an entry, tagged with where it came from."""

    url: str
    source: str = "other"          # vendor / nvd / cisa / research / other
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"url": self.url, "source": self.source, "tags": list(self.tags)}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | str) -> Reference:
        if isinstance(data, str):
            return cls(url=data)
        if not isinstance(data, Mapping):
            raise TypeError(f"reference must be a mapping or url, got {type(data).__name__}")
        return cls(
            url=str(data.get("url") or ""),
            source=str(data.get("source") or "other"),
            tags=_as_str_list(data.get("tags")),
        )


@dataclass(slots=True)
class AffectedProduct:
    """One product family an entry applies to.

    ``vendor`` may be ``"*"`` for a generic entry or an embedded stack shared
    across brands (for example ``GoAhead``), in which case the match rests on
    the product/stack evidence rather than on the brand alone.
    """

    vendor: str
    product: str = ""
    model_patterns: list[str] = field(default_factory=list)
    firmware_range: FirmwareRange | None = None
    hardware_revisions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "vendor": self.vendor,
            "product": self.product,
            "model_patterns": list(self.model_patterns),
            "firmware_range": firmware_range_to_dict(self.firmware_range),
            "hardware_revisions": list(self.hardware_revisions),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AffectedProduct:
        if not isinstance(data, Mapping):
            raise TypeError(f"affected product must be a mapping, got {type(data).__name__}")
        return cls(
            vendor=str(data.get("vendor") or ""),
            product=str(data.get("product") or ""),
            model_patterns=_as_str_list(data.get("model_patterns")),
            firmware_range=firmware_range_from_dict(data.get("firmware_range")),
            hardware_revisions=_as_str_list(data.get("hardware_revisions")),
        )


@dataclass(slots=True)
class VulnerabilityEntry:
    """One versioned vulnerability-intelligence record."""

    entry_id: str
    title: str
    schema_version: str = SCHEMA_VERSION
    description: str = ""
    severity: Severity = Severity.INFO
    confidence: FindingConfidence = FindingConfidence.POSSIBLE
    cves: list[str] = field(default_factory=list)
    cwe: list[str] = field(default_factory=list)
    cvss: list[CVSSScore] = field(default_factory=list)
    cpe_matches: list[str] = field(default_factory=list)
    affected_products: list[AffectedProduct] = field(default_factory=list)
    references: list[Reference] = field(default_factory=list)
    vendor_advisory_ids: list[str] = field(default_factory=list)
    published_at: str | None = None
    last_checked: str | None = None
    source_provenance: str = ""
    remediation: str = ""
    wild_exploited: bool = False
    kev_due_date: str | None = None

    def vendors(self) -> list[str]:
        """Named vendors (never the ``*`` wildcard), in declaration order."""
        seen: list[str] = []
        for product in self.affected_products:
            vendor = product.vendor.strip()
            if vendor and vendor != "*" and vendor not in seen:
                seen.append(vendor)
        return seen

    def to_dict(self) -> dict[str, Any]:
        return {
            "entry_id": self.entry_id,
            "schema_version": self.schema_version,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "cves": list(self.cves),
            "cwe": list(self.cwe),
            "cvss": [score.to_dict() for score in self.cvss],
            "cpe_matches": list(self.cpe_matches),
            "affected_products": [product.to_dict() for product in self.affected_products],
            "references": [ref.to_dict() for ref in self.references],
            "vendor_advisory_ids": list(self.vendor_advisory_ids),
            "published_at": self.published_at,
            "last_checked": self.last_checked,
            "source_provenance": self.source_provenance,
            "remediation": self.remediation,
            "wild_exploited": self.wild_exploited,
            "kev_due_date": self.kev_due_date,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VulnerabilityEntry:
        """Build an entry from YAML data, tolerating legacy field names.

        Missing fields fall back to safe defaults; malformed enum values raise
        ``ValueError`` so the loader can report the offending file instead of
        silently downgrading an entry.
        """
        if not isinstance(data, Mapping):
            raise TypeError(f"vulnerability entry must be a mapping, got {type(data).__name__}")

        severity_raw = data.get("severity", Severity.INFO)
        severity = (
            severity_raw
            if isinstance(severity_raw, Severity)
            else Severity(str(severity_raw).lower())
        )
        confidence_raw = data.get("confidence", FindingConfidence.POSSIBLE.value)
        confidence = (
            confidence_raw
            if isinstance(confidence_raw, FindingConfidence)
            else FindingConfidence(str(confidence_raw).lower())
        )

        products_raw = data.get("affected_products") or []
        if isinstance(products_raw, Mapping):
            products_raw = [products_raw]
        cvss_raw = data.get("cvss") or []
        if isinstance(cvss_raw, Mapping):
            cvss_raw = [cvss_raw]
        refs_raw = data.get("references") or []
        if isinstance(refs_raw, (str, Mapping)):
            refs_raw = [refs_raw]

        return cls(
            entry_id=str(data.get("entry_id") or data.get("id") or ""),
            title=str(data.get("title") or ""),
            schema_version=str(data.get("schema_version") or SCHEMA_VERSION),
            description=" ".join(str(data.get("description") or "").split()),
            severity=severity,
            confidence=confidence,
            cves=_as_str_list(data.get("cves")),
            cwe=_as_str_list(data.get("cwe")),
            cvss=[CVSSScore.from_dict(item) for item in cvss_raw],
            cpe_matches=_as_str_list(data.get("cpe_matches")),
            affected_products=[AffectedProduct.from_dict(item) for item in products_raw],
            references=[Reference.from_dict(item) for item in refs_raw],
            vendor_advisory_ids=_as_str_list(data.get("vendor_advisory_ids")),
            published_at=_optional_str(data.get("published_at")),
            last_checked=_optional_str(data.get("last_checked")),
            source_provenance=str(data.get("source_provenance") or ""),
            remediation=str(data.get("remediation") or ""),
            wild_exploited=bool(data.get("wild_exploited", data.get("wild", False))),
            kev_due_date=_optional_str(data.get("kev_due_date")),
        )
