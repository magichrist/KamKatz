"""NVD and CISA KEV wrapped as sync providers.

These adapters reuse the existing clients in :mod:`kamkatz.vuln.cve_sources`
instead of re-implementing HTTP.  The clients already:

* stay disabled unless explicitly enabled (no socket is opened by default),
* cache successful responses on disk, and
* degrade to an empty payload on any HTTP/parse failure.

The providers add the registry contract on top: a uniform health snapshot, a
normalized record per answer and a sync that writes the offline cache with a
source timestamp and content hash.  When the network is disabled or failing,
search falls back to that cache instead of returning nothing silently.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from .cache import ProviderCache
from .cve_sources import (
    KEV_URL,
    CISAKEVClient,
    NVDClient,
    kev_lookup,
    parse_nvd_item,
)
from .models import Reference
from .providers import (
    DataMode,
    ProviderCapability,
    ProviderHealth,
    SyncOptions,
    SyncResult,
    VulnerabilityQuery,
    utc_now,
)
from .records import VulnerabilityRecord, content_sha256

#: Default age after which a cached snapshot is reported stale (7 days).
DEFAULT_MAX_AGE_SECONDS = 7 * 24 * 3600

_NVD_GAPS = ("epss", "cpe", "affected_ranges", "fixed_versions")
_KEV_GAPS = ("cvss", "epss", "cpe", "affected_ranges", "fixed_versions", "description")


def _cache_health(
    name: str,
    cache: ProviderCache | None,
    *,
    max_age_seconds: int,
    network_enabled: bool,
    detail_ok: str,
    detail_off: str,
    capabilities: tuple[str, ...],
) -> ProviderHealth:
    cached = cache.read(name) if cache is not None else None
    available = network_enabled or cached is not None
    if network_enabled:
        mode = DataMode.NETWORK.value
    elif cached is not None:
        mode = DataMode.CACHE.value
    else:
        mode = DataMode.UNAVAILABLE.value
    stale = True if cached is None else cached.is_stale(max_age_seconds)
    problems: list[str] = []
    if not available:
        problems.append("source is disabled and no offline cache exists")
    elif cached is None:
        problems.append("no cached snapshot yet")
    elif stale:
        problems.append(f"cached snapshot is older than {max_age_seconds} seconds")
    return ProviderHealth(
        name=name,
        available=available,
        data_mode=mode,
        source_timestamp=cached.source_timestamp if cached else None,
        content_hash=cached.content_hash if cached else "",
        stale=stale,
        detail=detail_ok if network_enabled else detail_off,
        capabilities=capabilities,
        problems=tuple(problems),
    )


def _merge_cache(
    cache: ProviderCache,
    name: str,
    records: list[VulnerabilityRecord],
    *,
    source_timestamp: str,
) -> None:
    """Merge ``records`` into the cached snapshot, newest first-wins."""
    existing = cache.read(name)
    merged: list[VulnerabilityRecord] = []
    seen: set[str] = set()
    for record in records + list(existing.records if existing else ()):
        if record.reference_id in seen:
            continue
        seen.add(record.reference_id)
        merged.append(record)
    cache.write(name, merged, source_timestamp=source_timestamp)


class NVDProvider:
    """NVD CVE metadata as a searchable/syncable provider."""

    name = "nvd"
    local_first = False

    def __init__(
        self,
        client: NVDClient | None = None,
        cache: ProviderCache | None = None,
        *,
        max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS,
    ) -> None:
        self.client = client or NVDClient()
        self.cache = cache
        self.max_age_seconds = max_age_seconds

    # -- health --------------------------------------------------------------
    def health(self) -> ProviderHealth:
        return _cache_health(
            self.name,
            self.cache,
            max_age_seconds=self.max_age_seconds,
            network_enabled=self.client.enabled,
            detail_ok="NVD API enabled; answers may be cached",
            detail_off="NVD API disabled; offline cache only",
            capabilities=(
                ProviderCapability.SEARCH.value,
                ProviderCapability.SYNC.value,
                ProviderCapability.NETWORK.value,
                ProviderCapability.OFFLINE_CACHE.value,
            ),
        )

    # -- search --------------------------------------------------------------
    def search(self, query: VulnerabilityQuery) -> list[VulnerabilityRecord]:
        cve = query.cve.strip().upper()
        if not cve:
            # The NVD client fetches by CVE id only; free-text search is a gap.
            return []
        payload = self.client.fetch(cve)
        record = nvd_record(payload) if payload else None
        if record is not None:
            if self.cache is not None:
                _merge_cache(
                    self.cache, self.name, [record], source_timestamp=record.source_timestamp
                )
            return [record]
        if self.cache is not None:
            return self.cache.search(self.name, [cve], limit=query.limit)
        return []

    # -- sync ----------------------------------------------------------------
    def sync(self, options: SyncOptions) -> SyncResult:
        if not self.client.enabled:
            return SyncResult(
                provider=self.name,
                status="unavailable",
                message="NVD API is disabled; enable it before syncing",
            )
        if not options.cves:
            return SyncResult(
                provider=self.name,
                status="skipped",
                message="no CVE ids supplied; NVD sync fetches by CVE id",
            )
        records: list[VulnerabilityRecord] = []
        for cve in options.cves:
            payload = self.client.fetch(cve)
            record = nvd_record(payload) if payload else None
            if record is not None:
                records.append(record)
        if not records:
            return SyncResult(
                provider=self.name,
                status="error",
                message="NVD returned nothing for the requested CVE ids",
            )
        timestamp = max(record.source_timestamp for record in records)
        if self.cache is not None:
            _merge_cache(self.cache, self.name, records, source_timestamp=timestamp)
        cached = self.cache.read(self.name) if self.cache is not None else None
        return SyncResult(
            provider=self.name,
            status="ok",
            fetched=len(records),
            stored=len(cached.records) if cached else len(records),
            source_timestamp=timestamp,
            content_hash=cached.content_hash if cached else "",
        )


class KEVProvider:
    """CISA Known Exploited Vulnerabilities catalog as a provider."""

    name = "cisa-kev"
    local_first = False

    def __init__(
        self,
        client: CISAKEVClient | None = None,
        cache: ProviderCache | None = None,
        *,
        max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS,
    ) -> None:
        self.client = client or CISAKEVClient()
        self.cache = cache
        self.max_age_seconds = max_age_seconds

    def health(self) -> ProviderHealth:
        return _cache_health(
            self.name,
            self.cache,
            max_age_seconds=self.max_age_seconds,
            network_enabled=self.client.enabled,
            detail_ok="CISA KEV feed enabled; answers may be cached",
            detail_off="CISA KEV feed disabled; offline cache only",
            capabilities=(
                ProviderCapability.SEARCH.value,
                ProviderCapability.SYNC.value,
                ProviderCapability.NETWORK.value,
                ProviderCapability.OFFLINE_CACHE.value,
            ),
        )

    def search(self, query: VulnerabilityQuery) -> list[VulnerabilityRecord]:
        cve = query.cve.strip().upper()
        if not cve:
            return []
        catalog = self.client.fetch()
        item = kev_lookup(catalog, cve)
        if item is not None:
            record = kev_record(item, catalog_version=str(catalog.get("catalogVersion") or ""))
            if self.cache is not None:
                _merge_cache(
                    self.cache, self.name, [record], source_timestamp=record.source_timestamp
                )
            return [record]
        if self.cache is not None:
            return self.cache.search(self.name, [cve], limit=query.limit)
        return []

    def sync(self, options: SyncOptions) -> SyncResult:
        if not self.client.enabled:
            return SyncResult(
                provider=self.name,
                status="unavailable",
                message="CISA KEV feed is disabled; enable it before syncing",
            )
        catalog = self.client.fetch()
        items = catalog.get("vulnerabilities") if isinstance(catalog, Mapping) else None
        if not isinstance(items, list):
            return SyncResult(
                provider=self.name,
                status="error",
                message="CISA KEV response was empty or malformed",
            )
        version = str(catalog.get("catalogVersion") or "")
        records = [
            kev_record(item, catalog_version=version)
            for item in items
            if isinstance(item, Mapping) and item.get("cveID")
        ]
        timestamp = version or utc_now()
        if self.cache is not None and records:
            self.cache.write(self.name, records, source_timestamp=timestamp)
        cached = self.cache.read(self.name) if self.cache is not None else None
        return SyncResult(
            provider=self.name,
            status="ok",
            fetched=len(records),
            stored=len(cached.records) if cached else len(records),
            source_timestamp=timestamp,
            content_hash=cached.content_hash if cached else "",
        )


# ---------------------------------------------------------------- record builders
def nvd_record(payload: Mapping[str, Any] | None) -> VulnerabilityRecord | None:
    """Normalize one NVD payload into a record, or ``None`` when unusable."""
    if not payload:
        return None
    parsed = parse_nvd_item(dict(payload))
    cve = str(parsed.get("cve_id") or "").upper()
    if not cve:
        return None
    raw = json.dumps(payload, sort_keys=True, default=str)
    references = tuple(parsed.get("references") or ())
    return VulnerabilityRecord(
        reference_id=f"nvd:{cve}",
        provider="nvd",
        provider_ids=(cve,),
        cve=cve,
        title=cve,
        description=str(parsed.get("description") or ""),
        source_url=f"https://nvd.nist.gov/vuln/detail/{cve}",
        published_at=str(parsed.get("published") or ""),
        retrieved_at=utc_now(),
        cvss=tuple(parsed.get("cvss") or ()),
        references=references,
        content_hash=content_sha256(raw),
        data_pack_version="nvd-2.0",
        missing_fields=_NVD_GAPS,
        raw=raw,
        raw_format="nvd-json",
        provenance={"cwe": list(parsed.get("cwe") or []), "source": "nvd-api"},
    )


def kev_record(item: Mapping[str, Any], *, catalog_version: str = "") -> VulnerabilityRecord:
    """Normalize one CISA KEV item into a record."""
    cve = str(item.get("cveID") or "").strip().upper()
    raw = json.dumps(dict(item), sort_keys=True, default=str)
    vendor = str(item.get("vendorProject") or "")
    product = str(item.get("product") or "")
    date_added = str(item.get("dateAdded") or "")
    due = str(item.get("dueDate") or "")
    title = " ".join(part for part in (vendor, product) if part).strip() or cve
    description = str(item.get("shortDescription") or "")
    if not description and date_added:
        description = f"Listed in CISA KEV on {date_added}."
    return VulnerabilityRecord(
        reference_id=f"cisa-kev:{cve}",
        provider="cisa-kev",
        provider_ids=(cve,),
        cve=cve,
        title=title,
        description=description,
        source_url=KEV_URL,
        published_at=date_added,
        retrieved_at=utc_now(),
        kev=True,
        kev_due_date=due,
        references=(Reference(url=KEV_URL, source="cisa", tags=["known-exploited"]),),
        content_hash=content_sha256(raw),
        data_pack_version=catalog_version,
        missing_fields=_KEV_GAPS,
        raw=raw,
        raw_format="kev-json",
        provenance={
            "catalog_version": catalog_version,
            "vendor_project": vendor,
            "product": product,
            "required_action": str(item.get("requiredAction") or ""),
            "known_ransomware_campaign_use": str(
                item.get("knownRansomwareCampaignUse") or ""
            ),
        },
    )
