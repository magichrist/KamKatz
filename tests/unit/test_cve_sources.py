"""Unit tests for the optional NVD / CISA KEV enrichment sources.

All HTTP is answered by ``httpx.MockTransport``; disabled clients are checked
against transports that fail loudly if they are ever used.
"""

from __future__ import annotations

import json
from pathlib import Path

import httpx

from kamkatz.vuln.cve_sources import (
    CISAKEVClient,
    NVDClient,
    apply_kev_enrichment,
    apply_nvd_enrichment,
    kev_lookup,
    load_offline_kev,
    load_offline_nvd,
    parse_nvd_item,
)
from kamkatz.vuln.models import CVSSScore, VulnerabilityEntry

NVD_PAYLOAD = {
    "resultsPerPage": 1,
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
                    ],
                    "cvssMetricV2": [
                        {
                            "cvssData": {
                                "version": "2.0",
                                "vectorString": "AV:N/AC:L/Au:N/C:P/I:P/A:P",
                                "baseScore": 7.5,
                            }
                        }
                    ],
                },
                "weaknesses": [{"description": [{"lang": "en", "value": "CWE-287"}]}],
                "references": [
                    {
                        "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-12345",
                        "tags": ["Vendor Advisory"],
                    }
                ],
            }
        }
    ],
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
        }
    ],
}


def _failing_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        raise AssertionError(f"network used while disabled: {request.url}")

    return httpx.MockTransport(handler)


def _json_transport(payload: dict, seen: list[httpx.Request] | None = None) -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request)
        return httpx.Response(200, json=payload)

    return httpx.MockTransport(handler)


def _entry(**overrides: object) -> VulnerabilityEntry:
    base: dict = {
        "entry_id": "acme-1",
        "title": "ACME bypass",
        "cves": ["CVE-2021-12345"],
    }
    base.update(overrides)
    return VulnerabilityEntry(**base)  # type: ignore[arg-type]


# ------------------------------------------------------------ disabled clients
def test_nvd_disabled_by_default_never_uses_network() -> None:
    client = NVDClient(transport=_failing_transport())
    assert client.enabled is False
    assert client.fetch("CVE-2021-12345") == {}


def test_kev_disabled_by_default_never_uses_network() -> None:
    client = CISAKEVClient(transport=_failing_transport())
    assert client.enabled is False
    assert client.fetch() == {}


# -------------------------------------------------------------- NVD fetching
def test_nvd_fetch_enabled_returns_payload_and_caches(tmp_path: Path) -> None:
    seen: list[httpx.Request] = []
    client = NVDClient(
        enabled=True, cache_dir=tmp_path, transport=_json_transport(NVD_PAYLOAD, seen)
    )
    assert client.fetch("cve-2021-12345") == NVD_PAYLOAD
    assert len(seen) == 1
    assert seen[0].url.params["cveId"] == "CVE-2021-12345"
    assert (tmp_path / "nvd" / "CVE-2021-12345.json").is_file()

    # A second client with the same cache answers without any transport.
    cached = NVDClient(enabled=True, cache_dir=tmp_path, transport=_failing_transport())
    assert cached.fetch("CVE-2021-12345") == NVD_PAYLOAD


def test_nvd_http_error_degrades_to_empty(tmp_path: Path) -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(503))
    client = NVDClient(enabled=True, cache_dir=tmp_path, transport=transport)
    assert client.fetch("CVE-2021-12345") == {}


def test_nvd_connect_error_degrades_to_empty(tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("unreachable", request=request)

    client = NVDClient(enabled=True, cache_dir=tmp_path, transport=httpx.MockTransport(handler))
    assert client.fetch("CVE-2021-12345") == {}


def test_nvd_empty_cve_id_returns_empty() -> None:
    client = NVDClient(enabled=True, transport=_failing_transport())
    assert client.fetch("  ") == {}


# --------------------------------------------------------------- KEV fetching
def test_kev_fetch_enabled_returns_payload_and_caches(tmp_path: Path) -> None:
    client = CISAKEVClient(
        enabled=True, cache_dir=tmp_path, transport=_json_transport(KEV_PAYLOAD)
    )
    assert client.fetch() == KEV_PAYLOAD
    assert json.loads((tmp_path / "kev.json").read_text(encoding="utf-8")) == KEV_PAYLOAD

    cached = CISAKEVClient(enabled=True, cache_dir=tmp_path, transport=_failing_transport())
    assert cached.fetch() == KEV_PAYLOAD


def test_kev_http_error_degrades_to_empty(tmp_path: Path) -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(500))
    client = CISAKEVClient(enabled=True, cache_dir=tmp_path, transport=transport)
    assert client.fetch() == {}


# ------------------------------------------------------------- offline bundles
def test_load_offline_kev_accepts_catalog_document(tmp_path: Path) -> None:
    path = tmp_path / "kev.json"
    path.write_text(json.dumps(KEV_PAYLOAD), encoding="utf-8")
    catalog = load_offline_kev(path)
    assert catalog["catalogVersion"] == "2024.01.01"
    assert len(catalog["vulnerabilities"]) == 1


def test_load_offline_kev_accepts_bare_list_and_drops_items_without_cve(tmp_path: Path) -> None:
    path = tmp_path / "kev.json"
    path.write_text(
        json.dumps([{"cveID": "CVE-2021-12345"}, {"vendorProject": "no cve"}, "junk"]),
        encoding="utf-8",
    )
    catalog = load_offline_kev(path)
    assert [item["cveID"] for item in catalog["vulnerabilities"]] == ["CVE-2021-12345"]


def test_load_offline_kev_rejects_unknown_shape(tmp_path: Path) -> None:
    path = tmp_path / "kev.json"
    path.write_text(json.dumps({"unexpected": True}), encoding="utf-8")
    try:
        load_offline_kev(path)
    except ValueError as exc:
        assert "KEV" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected ValueError")


def test_load_offline_nvd_accepts_api_response(tmp_path: Path) -> None:
    path = tmp_path / "nvd.json"
    path.write_text(json.dumps(NVD_PAYLOAD), encoding="utf-8")
    bundle = load_offline_nvd(path)
    assert list(bundle) == ["CVE-2021-12345"]


def test_load_offline_nvd_accepts_item_list_and_mapping(tmp_path: Path) -> None:
    item = NVD_PAYLOAD["vulnerabilities"][0]
    list_path = tmp_path / "list.json"
    list_path.write_text(json.dumps([item]), encoding="utf-8")
    assert list(load_offline_nvd(list_path)) == ["CVE-2021-12345"]

    map_path = tmp_path / "map.json"
    map_path.write_text(json.dumps({"CVE-2020-0001": item}), encoding="utf-8")
    assert list(load_offline_nvd(map_path)) == ["CVE-2020-0001"]


# ---------------------------------------------------------------- enrichment
def test_kev_lookup_is_case_insensitive() -> None:
    assert kev_lookup(KEV_PAYLOAD, "cve-2021-12345") is not None
    assert kev_lookup(KEV_PAYLOAD, "CVE-1999-0001") is None
    assert kev_lookup({}, "CVE-2021-12345") is None


def test_apply_kev_enrichment_marks_wild_and_due_date() -> None:
    enriched = apply_kev_enrichment(_entry(), KEV_PAYLOAD)
    assert enriched.wild_exploited is True
    assert enriched.kev_due_date == "2021-11-17"


def test_apply_kev_enrichment_leaves_unlisted_entry_unchanged() -> None:
    entry = _entry(cves=["CVE-1999-0001"])
    assert apply_kev_enrichment(entry, KEV_PAYLOAD) is entry


def test_parse_nvd_item_extracts_metadata() -> None:
    parsed = parse_nvd_item(NVD_PAYLOAD)
    assert parsed["cve_id"] == "CVE-2021-12345"
    assert parsed["published"] == "2021-03-01"
    assert parsed["description"] == "ACME camera auth bypass."
    assert parsed["cwe"] == ["CWE-287"]
    assert {score.version for score in parsed["cvss"]} == {"3.1", "2.0"}
    assert parsed["references"][0].source == "nvd"


def test_parse_nvd_item_handles_missing_and_single_item_payloads() -> None:
    assert parse_nvd_item({}) == {}
    assert parse_nvd_item(None) == {}
    single = NVD_PAYLOAD["vulnerabilities"][0]
    assert parse_nvd_item(single)["cve_id"] == "CVE-2021-12345"


def test_apply_nvd_enrichment_fills_empty_fields() -> None:
    parsed = parse_nvd_item(NVD_PAYLOAD)
    enriched = apply_nvd_enrichment(_entry(), parsed)
    assert enriched.cvss == [
        CVSSScore(
            "3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"
        ),
        CVSSScore("2.0", "AV:N/AC:L/Au:N/C:P/I:P/A:P", 7.5, ""),
    ]
    assert enriched.cwe == ["CWE-287"]
    assert enriched.published_at == "2021-03-01"
    assert enriched.references


def test_apply_nvd_enrichment_never_overwrites_existing_data() -> None:
    own = CVSSScore("3.1", "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L", 4.2, "medium")
    entry = _entry(cvss=[own], cwe=["CWE-79"], published_at="2020-01-01")
    enriched = apply_nvd_enrichment(entry, parse_nvd_item(NVD_PAYLOAD))
    assert enriched.cvss == [own]
    assert enriched.cwe == ["CWE-79"]
    assert enriched.published_at == "2020-01-01"


def test_apply_nvd_enrichment_with_empty_parse_returns_entry() -> None:
    entry = _entry()
    assert apply_nvd_enrichment(entry, {}) is entry
