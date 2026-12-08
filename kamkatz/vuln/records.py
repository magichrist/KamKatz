"""Normalized vulnerability reference records shared by every provider.

A provider adapter returns :class:`VulnerabilityRecord` values instead of its
own native output.  The record follows the normalized field list in the v3
plan (``03-vulnerability-intelligence.md`` §4) but only carries fields a
provider could actually populate: an empty field means "the source did not
say", never "assumed safe".  In particular CVSS, EPSS, affected ranges and
fixed versions are only ever copied from a source - they are never inferred.

Every record keeps:

* ``provider`` and ``provider_ids`` - where it came from and that source's
  own identifiers (EDB id, CVE id, OSV id, ...);
* ``source_timestamp`` - when the source says the record changed, falling back
  to when it was retrieved;
* ``content_hash`` - SHA-256 of the exact source content the record was built
  from, so a cached record can be proven identical to the one imported;
* ``raw`` / ``raw_format`` - the untransformed provider output, retained so a
  parser bug is always auditable against the original bytes;
* ``applicability`` - the standing caveat that a reference is not proof of
  vulnerability.

:meth:`VulnerabilityRecord.to_canonical` maps a record to the storage-layer
:class:`kamkatz.storage.canonical.VulnerabilityReference` (Phase 2) without
modifying that module.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from .models import CVSSScore, Reference

#: Version of the record document format implemented here.
SCHEMA_VERSION = "1.0"

#: Standing caveat attached to every provider result.
APPLICABILITY_CAVEAT = (
    "A vulnerability or exploit reference is not proof that a target is "
    "affected. Confirm applicability against the exact product, firmware "
    "version and configuration before acting on it."
)


def content_sha256(text: str) -> str:
    """SHA-256 hex digest of ``text`` encoded as UTF-8."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _str_tuple(values: Any) -> tuple[str, ...]:
    if values is None:
        return ()
    if isinstance(values, str):
        values = (values,)
    return tuple(str(item) for item in values if item is not None and str(item))


def _mapping(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        return {}
    return {str(key): item for key, item in value.items()}


@dataclass(frozen=True, slots=True)
class VulnerabilityRecord:
    """One normalized advisory/exploit reference with full provenance."""

    reference_id: str
    provider: str
    provider_ids: tuple[str, ...] = ()
    cve: str = ""
    title: str = ""
    description: str = ""
    source_url: str = ""
    published_at: str = ""
    modified_at: str = ""
    retrieved_at: str = ""
    cvss: tuple[CVSSScore, ...] = ()
    epss: float | None = None
    epss_retrieved_at: str = ""
    kev: bool = False
    kev_due_date: str = ""
    cpe: tuple[str, ...] = ()
    package_ids: tuple[str, ...] = ()
    affected_ranges: tuple[str, ...] = ()
    fixed_versions: tuple[str, ...] = ()
    references: tuple[Reference, ...] = ()
    content_hash: str = ""
    data_pack_version: str = ""
    confidence: str = "reference"
    missing_fields: tuple[str, ...] = ()
    raw: str = ""
    raw_format: str = "text"
    applicability: str = APPLICABILITY_CAVEAT
    provenance: Mapping[str, Any] = field(default_factory=dict)
    schema_version: str = SCHEMA_VERSION

    @property
    def source_timestamp(self) -> str:
        """Best available source time: modified, published, else retrieved."""
        return self.modified_at or self.published_at or self.retrieved_at

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "reference_id": self.reference_id,
            "provider": self.provider,
            "provider_ids": list(self.provider_ids),
            "cve": self.cve,
            "title": self.title,
            "description": self.description,
            "source_url": self.source_url,
            "published_at": self.published_at,
            "modified_at": self.modified_at,
            "retrieved_at": self.retrieved_at,
            "source_timestamp": self.source_timestamp,
            "cvss": [score.to_dict() for score in self.cvss],
            "epss": self.epss,
            "epss_retrieved_at": self.epss_retrieved_at,
            "kev": self.kev,
            "kev_due_date": self.kev_due_date,
            "cpe": list(self.cpe),
            "package_ids": list(self.package_ids),
            "affected_ranges": list(self.affected_ranges),
            "fixed_versions": list(self.fixed_versions),
            "references": [ref.to_dict() for ref in self.references],
            "content_hash": self.content_hash,
            "data_pack_version": self.data_pack_version,
            "confidence": self.confidence,
            "missing_fields": list(self.missing_fields),
            "raw": self.raw,
            "raw_format": self.raw_format,
            "applicability": self.applicability,
            "provenance": dict(self.provenance),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VulnerabilityRecord:
        if not isinstance(data, Mapping):
            raise TypeError(f"vulnerability record must be a mapping, got {type(data).__name__}")
        version = str(data.get("schema_version") or SCHEMA_VERSION)
        if version != SCHEMA_VERSION:
            raise ValueError(f"unsupported vulnerability record schema_version {version!r}")
        cvss_raw = data.get("cvss") or []
        refs_raw = data.get("references") or []
        epss_raw = data.get("epss")
        return cls(
            reference_id=str(data.get("reference_id") or ""),
            provider=str(data.get("provider") or ""),
            provider_ids=_str_tuple(data.get("provider_ids")),
            cve=str(data.get("cve") or ""),
            title=str(data.get("title") or ""),
            description=str(data.get("description") or ""),
            source_url=str(data.get("source_url") or ""),
            published_at=str(data.get("published_at") or ""),
            modified_at=str(data.get("modified_at") or ""),
            retrieved_at=str(data.get("retrieved_at") or ""),
            cvss=tuple(CVSSScore.from_dict(item) for item in cvss_raw),
            epss=None if epss_raw is None else float(epss_raw),
            epss_retrieved_at=str(data.get("epss_retrieved_at") or ""),
            kev=bool(data.get("kev", False)),
            kev_due_date=str(data.get("kev_due_date") or ""),
            cpe=_str_tuple(data.get("cpe")),
            package_ids=_str_tuple(data.get("package_ids")),
            affected_ranges=_str_tuple(data.get("affected_ranges")),
            fixed_versions=_str_tuple(data.get("fixed_versions")),
            references=tuple(Reference.from_dict(item) for item in refs_raw),
            content_hash=str(data.get("content_hash") or ""),
            data_pack_version=str(data.get("data_pack_version") or ""),
            confidence=str(data.get("confidence") or "reference"),
            missing_fields=_str_tuple(data.get("missing_fields")),
            raw=str(data.get("raw") or ""),
            raw_format=str(data.get("raw_format") or "text"),
            applicability=str(data.get("applicability") or APPLICABILITY_CAVEAT),
            provenance=_mapping(data.get("provenance")),
            schema_version=version,
        )

    # -- interop with the canonical storage model ---------------------------
    def to_canonical(self):
        """Map to :class:`kamkatz.storage.canonical.VulnerabilityReference`.

        Imported lazily so the vulnerability package stays usable without the
        storage layer; this module only reads the canonical type.
        """
        from ..storage.canonical import VulnerabilityReference

        score_metadata: dict[str, Any] = {
            "cvss": [score.to_dict() for score in self.cvss],
            "epss": self.epss,
            "epss_retrieved_at": self.epss_retrieved_at,
            "kev": self.kev,
            "kev_due_date": self.kev_due_date,
            "cpe": list(self.cpe),
            "package_ids": list(self.package_ids),
            "fixed_versions": list(self.fixed_versions),
            "missing_fields": list(self.missing_fields),
            "confidence": self.confidence,
        }
        provenance: dict[str, Any] = dict(self.provenance)
        provenance.update(
            {
                "source_url": self.source_url,
                "content_hash": self.content_hash,
                "raw_format": self.raw_format,
                "applicability": self.applicability,
            }
        )
        return VulnerabilityReference(
            reference_id=self.reference_id,
            provider=self.provider,
            provider_ids=self.provider_ids,
            cve=self.cve,
            title=self.title,
            affected_ranges=self.affected_ranges,
            source_timestamp=self.source_timestamp,
            score_metadata=score_metadata,
            provenance=provenance,
            data_pack_version=self.data_pack_version,
        )


def dedupe_records(records: list[VulnerabilityRecord]) -> list[VulnerabilityRecord]:
    """Drop exact reference-id duplicates, keeping the first occurrence."""
    seen: set[str] = set()
    out: list[VulnerabilityRecord] = []
    for record in records:
        key = record.reference_id or f"{record.provider}:{record.content_hash}"
        if key in seen:
            continue
        seen.add(key)
        out.append(record)
    return out


def record_to_json(record: VulnerabilityRecord) -> str:
    """Canonical JSON for a record (stable key order, used for hashing)."""
    return json.dumps(record.to_dict(), sort_keys=True, separators=(",", ":"), default=str)
