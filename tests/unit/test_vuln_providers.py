"""Unit tests for the provider registry, health report and NVD/KEV adapters."""

from __future__ import annotations

from pathlib import Path

import httpx

from kamkatz.vuln.cache import ProviderCache
from kamkatz.vuln.cve_sources import CISAKEVClient, NVDClient
from kamkatz.vuln.providers import (
    ProviderHealth,
    ProviderRegistry,
    SyncOptions,
    VulnerabilityProvider,
    VulnerabilityQuery,
)
from kamkatz.vuln.records import VulnerabilityRecord
from kamkatz.vuln.sync_providers import KEVProvider, NVDProvider, kev_record, nvd_record

NVD_PAYLOAD = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2021-12345",
                "published": "2021-03-01T10:00:00.000",
                "descriptions": [{"lang": "en", "value": "ACME camera auth bypass."}],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "cvssData": {
                                "version": "3.1",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                "baseScore": 9.8,
                                "baseSeverity": "CRITICAL",
                            }
                        }
                    ]
                },
                "references": [
                    {"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-12345", "tags": []}
                ],
            }
        }
    ]
}

KEV_PAYLOAD = {
    "catalogVersion": "2024.01.01",
    "vulnerabilities": [
        {
            "cveID": "CVE-2021-12345",
            "vendorProject": "ACME",
            "product": "Camera",
            "dateAdded": "2021-11-03",
            "dueDate": "2021-11-17",
            "shortDescription": "ACME camera flaw.",
        }
    ],
}


def _transport(payload: dict) -> httpx.MockTransport:
    return httpx.MockTransport(lambda request: httpx.Response(200, json=payload))


class LocalProvider:
    """Minimal in-memory provider used to exercise the registry."""

    name = "local"
    local_first = True

    def __init__(self) -> None:
        self.searched = 0

    def health(self) -> ProviderHealth:
        return ProviderHealth(
            name=self.name, available=True, data_mode="local", capabilities=("search",)
        )

    def search(self, query: VulnerabilityQuery) -> list[VulnerabilityRecord]:
        self.searched += 1
        return [
            VulnerabilityRecord(
                reference_id="local:one",
                provider=self.name,
                title="Hikvision local hit",
                content_hash="a" * 64,
            )
        ]

    def sync(self, options: SyncOptions):
        from kamkatz.vuln.providers import SyncResult

        return SyncResult(provider=self.name, status="skipped")


class BrokenProvider:
    """Provider that fails in every operation."""

    name = "broken"
    local_first = False

    def health(self) -> ProviderHealth:
        raise RuntimeError("health exploded")

    def search(self, query: VulnerabilityQuery) -> list[VulnerabilityRecord]:
        raise RuntimeError("search exploded")

    def sync(self, options: SyncOptions):
        raise RuntimeError("sync exploded")


# --------------------------------------------------------------------- registry
def test_protocol_is_structural() -> None:
    assert isinstance(LocalProvider(), VulnerabilityProvider)
    assert isinstance(BrokenProvider(), VulnerabilityProvider)


def test_registry_rejects_duplicate_names() -> None:
    registry = ProviderRegistry()
    registry.register(LocalProvider())
    try:
        registry.register(LocalProvider())
    except ValueError as exc:
        assert "already registered" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected ValueError")


def test_provider_failure_does_not_block_local_search() -> None:
    registry = ProviderRegistry()
    registry.register(BrokenProvider())
    local = LocalProvider()
    registry.register(local)

    outcome = registry.search(VulnerabilityQuery(text="Hikvision"))
    assert [record.provider for record in outcome.records] == ["local"]
    assert outcome.providers_searched[0] == "local"  # local-first ordering
    assert [issue.provider for issue in outcome.issues] == ["broken"]
    assert outcome.providers_failed == ["broken"]
    assert local.searched == 1


def test_registry_search_can_select_providers() -> None:
    registry = ProviderRegistry()
    registry.register(BrokenProvider())
    registry.register(LocalProvider())
    outcome = registry.search(VulnerabilityQuery(text="x"), names=["local"])
    assert outcome.providers_searched == ["local"]
    assert outcome.issues == []


def test_registry_sync_converts_failure_to_result() -> None:
    registry = ProviderRegistry()
    registry.register(BrokenProvider())
    result = registry.sync("broken")
    assert result.status == "error"
    assert "sync exploded" in result.message
    missing = registry.sync("absent")
    assert missing.status == "unavailable"


def test_update_status_survives_a_broken_health_and_summarizes() -> None:
    registry = ProviderRegistry()
    registry.register(BrokenProvider())
    registry.register(LocalProvider())
    report = registry.update_status()
    statuses = {item.name: item for item in report.providers}
    assert statuses["local"].available is True
    assert statuses["broken"].available is False
    assert report.summary["total"] == 2
    assert report.summary["available"] == 1
    assert report.summary["unavailable"] == 1
    document = report.to_dict()
    assert document["providers"][0]["name"] in {"broken", "local"}


# ------------------------------------------------------------------- NVD / KEV
def test_nvd_provider_unavailable_without_network_or_cache() -> None:
    provider = NVDProvider(NVDClient(enabled=False))
    health = provider.health()
    assert health.available is False
    assert health.data_mode == "unavailable"
    assert provider.search(VulnerabilityQuery(cve="CVE-2021-12345")) == []


def test_nvd_provider_search_falls_back_to_cache(tmp_path: Path) -> None:
    cache = ProviderCache(tmp_path)
    record = nvd_record(NVD_PAYLOAD)
    assert record is not None
    cache.write("nvd", [record], source_timestamp="2021-03-01")
    provider = NVDProvider(NVDClient(enabled=False), cache)
    results = provider.search(VulnerabilityQuery(cve="CVE-2021-12345"))
    assert [item.reference_id for item in results] == ["nvd:CVE-2021-12345"]
    assert results[0].cvss[0].base_score == 9.8


def test_nvd_provider_sync_writes_cache_with_provenance(tmp_path: Path) -> None:
    cache = ProviderCache(tmp_path)
    client = NVDClient(enabled=True, transport=_transport(NVD_PAYLOAD))
    provider = NVDProvider(client, cache)
    result = provider.sync(SyncOptions(cves=("CVE-2021-12345",)))
    assert result.status == "ok"
    assert result.fetched == 1
    cached = cache.read("nvd")
    assert cached is not None
    assert cached.content_hash
    assert cached.source_timestamp == "2021-03-01"
    assert cached.records[0].cve == "CVE-2021-12345"
    assert "epss" in cached.records[0].missing_fields


def test_kev_provider_search_and_sync(tmp_path: Path) -> None:
    cache = ProviderCache(tmp_path)
    client = CISAKEVClient(enabled=True, transport=_transport(KEV_PAYLOAD))
    provider = KEVProvider(client, cache)
    results = provider.search(VulnerabilityQuery(cve="CVE-2021-12345"))
    assert len(results) == 1
    assert results[0].kev is True
    assert results[0].kev_due_date == "2021-11-17"
    assert results[0].provider == "cisa-kev"
    sync = provider.sync(SyncOptions())
    assert sync.status == "ok"
    cached = cache.read("cisa-kev")
    assert cached is not None
    assert cached.source_timestamp == "2024.01.01"
    assert cached.content_hash


def test_kev_record_never_invents_scores() -> None:
    record = kev_record(KEV_PAYLOAD["vulnerabilities"][0], catalog_version="2024.01.01")
    assert record.cvss == ()
    assert record.epss is None
    assert record.affected_ranges == ()
    assert record.fixed_versions == ()


# ------------------------------------------------------------- canonical bridge
def test_record_maps_to_canonical_reference() -> None:
    record = nvd_record(NVD_PAYLOAD)
    assert record is not None
    canonical = record.to_canonical()
    assert canonical.reference_id == "nvd:CVE-2021-12345"
    assert canonical.provider == "nvd"
    assert canonical.cve == "CVE-2021-12345"
    assert canonical.source_timestamp == "2021-03-01"
    assert canonical.provenance["content_hash"] == record.content_hash
    document = canonical.to_dict()
    assert document["provider_ids"] == ["CVE-2021-12345"]
