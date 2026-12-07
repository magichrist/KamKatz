"""Optional CVE enrichment sources (NVD, CISA KEV) with offline bundles.

Network access is opt-in and off by default: a client constructed without
``enabled=True`` returns empty enrichment and never opens a socket.  Enabled
responses are cached on disk so repeated runs stay cheap, and both sources can
be loaded from an offline data bundle instead of the network.  Enrichment only
ever *fills in* catalog data - it never downgrades a severity or removes an
entry's own CVSS score.
"""

from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx

from .models import CVSSScore, Reference, VulnerabilityEntry

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)

#: NVD metric blocks in preference order, with the CVSS version each carries.
_METRIC_BLOCKS: tuple[tuple[str, str], ...] = (
    ("cvssMetricV40", "4.0"),
    ("cvssMetricV31", "3.1"),
    ("cvssMetricV30", "3.0"),
    ("cvssMetricV2", "2.0"),
)


def default_cache_dir() -> Path:
    """Per-user cache for downloaded CVE metadata."""
    return Path.home() / ".kamkatz" / "cve-cache"


# ---------------------------------------------------------------------- clients
class NVDClient:
    """Fetch CVE metadata from the NVD 2.0 API, with a local JSON cache.

    ``transport`` is an ``httpx`` transport seam used by tests to answer
    requests without a network.
    """

    def __init__(
        self,
        *,
        enabled: bool = False,
        cache_dir: str | Path | None = None,
        api_key: str = "",
        timeout: float = 10.0,
        transport: httpx.BaseTransport | None = None,
        base_url: str = NVD_API_URL,
    ) -> None:
        self.enabled = bool(enabled)
        self.cache_dir = Path(cache_dir) if cache_dir is not None else None
        self.api_key = api_key
        self.timeout = timeout
        self.transport = transport
        self.base_url = base_url

    def fetch(self, cve_id: str) -> dict[str, Any]:
        """Return the raw NVD payload for one CVE, or ``{}`` when unavailable."""
        if not self.enabled:
            return {}
        cve_id = cve_id.strip().upper()
        if not cve_id:
            return {}
        cached = self._read_cache(cve_id)
        if cached is not None:
            return cached
        try:
            headers = {"apiKey": self.api_key} if self.api_key else {}
            with httpx.Client(
                transport=self.transport, timeout=self.timeout, trust_env=False
            ) as client:
                response = client.get(self.base_url, params={"cveId": cve_id}, headers=headers)
                response.raise_for_status()
                data = response.json()
        except (httpx.HTTPError, ValueError, OSError):
            return {}
        if not isinstance(data, dict):
            return {}
        self._write_cache(cve_id, data)
        return data

    # -- cache ---------------------------------------------------------------
    def _cache_path(self, cve_id: str) -> Path | None:
        if self.cache_dir is None:
            return None
        return self.cache_dir / "nvd" / f"{cve_id}.json"

    def _read_cache(self, cve_id: str) -> dict[str, Any] | None:
        path = self._cache_path(cve_id)
        if path is None or not path.is_file():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def _write_cache(self, cve_id: str, data: dict[str, Any]) -> None:
        path = self._cache_path(cve_id)
        if path is None:
            return
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        except OSError:
            pass


class CISAKEVClient:
    """Fetch the CISA Known Exploited Vulnerabilities catalog, cached locally."""

    def __init__(
        self,
        *,
        enabled: bool = False,
        cache_dir: str | Path | None = None,
        timeout: float = 10.0,
        transport: httpx.BaseTransport | None = None,
        url: str = KEV_URL,
    ) -> None:
        self.enabled = bool(enabled)
        self.cache_dir = Path(cache_dir) if cache_dir is not None else None
        self.timeout = timeout
        self.transport = transport
        self.url = url

    def fetch(self) -> dict[str, Any]:
        """Return the KEV catalog, or ``{}`` when unavailable."""
        if not self.enabled:
            return {}
        cached = self._read_cache()
        if cached is not None:
            return cached
        try:
            with httpx.Client(
                transport=self.transport, timeout=self.timeout, trust_env=False
            ) as client:
                response = client.get(self.url)
                response.raise_for_status()
                data = response.json()
        except (httpx.HTTPError, ValueError, OSError):
            return {}
        if not isinstance(data, dict):
            return {}
        self._write_cache(data)
        return data

    def _cache_path(self) -> Path | None:
        if self.cache_dir is None:
            return None
        return self.cache_dir / "kev.json"

    def _read_cache(self) -> dict[str, Any] | None:
        path = self._cache_path()
        if path is None or not path.is_file():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def _write_cache(self, data: dict[str, Any]) -> None:
        path = self._cache_path()
        if path is None:
            return
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        except OSError:
            pass


# ------------------------------------------------------------------ offline data
def load_offline_kev(path: str | Path) -> dict[str, Any]:
    """Load a KEV catalog from disk.

    Accepts the full catalog document, a bare list of vulnerability items or a
    single item.  Items without a ``cveID`` are dropped; the result always has
    a ``vulnerabilities`` list.
    """
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    catalog: dict[str, Any] = {}
    if isinstance(raw, dict) and isinstance(raw.get("vulnerabilities"), list):
        catalog = dict(raw)
        items = raw["vulnerabilities"]
    elif isinstance(raw, list):
        items = raw
    elif isinstance(raw, dict) and raw.get("cveID"):
        items = [raw]
    else:
        raise ValueError(f"{path}: not a KEV catalog document")
    catalog["vulnerabilities"] = [
        dict(item) for item in items if isinstance(item, dict) and item.get("cveID")
    ]
    return catalog


def load_offline_nvd(path: str | Path) -> dict[str, dict[str, Any]]:
    """Load NVD CVE metadata from disk, keyed by CVE id.

    Accepts an NVD 2.0 response, a list of vulnerability items, a single
    vulnerability item, or a mapping of CVE id to payload.
    """
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    items: list[Any]
    if isinstance(raw, dict) and isinstance(raw.get("vulnerabilities"), list):
        items = raw["vulnerabilities"]
    elif isinstance(raw, list):
        items = raw
    elif isinstance(raw, dict) and isinstance(raw.get("cve"), dict):
        items = [raw]
    elif isinstance(raw, dict):
        return {
            str(key).upper(): value
            for key, value in raw.items()
            if isinstance(value, dict)
        }
    else:
        raise ValueError(f"{path}: not an NVD CVE document")

    out: dict[str, dict[str, Any]] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        cve = item.get("cve")
        cve_id = str(cve.get("id") or "").upper() if isinstance(cve, dict) else ""
        if cve_id:
            out[cve_id] = item
    return out


# ------------------------------------------------------------------- enrichment
def _first_vulnerability(data: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(data, dict):
        return {}
    vulns = data.get("vulnerabilities")
    if isinstance(vulns, list) and vulns and isinstance(vulns[0], dict):
        return vulns[0]
    if isinstance(data.get("cve"), dict):
        return data
    return {}


def parse_nvd_item(data: dict[str, Any] | None) -> dict[str, Any]:
    """Normalize an NVD payload into enrichment fields.

    Returns a mapping with ``cve_id``, ``description``, ``published``,
    ``cvss`` (list of :class:`CVSSScore`), ``cwe`` and ``references``.  Missing
    data stays empty - nothing is inferred.
    """
    vuln = _first_vulnerability(data)
    cve = vuln.get("cve") if isinstance(vuln.get("cve"), dict) else {}
    if not cve:
        return {}

    description = ""
    for item in cve.get("descriptions", []) or []:
        if isinstance(item, dict) and item.get("lang") == "en":
            description = str(item.get("value") or "")
            break

    cvss: list[CVSSScore] = []
    seen: set[tuple[str, str]] = set()
    metrics = cve.get("metrics") if isinstance(cve.get("metrics"), dict) else {}
    for block, default_version in _METRIC_BLOCKS:
        for metric in metrics.get(block, []) or []:
            if not isinstance(metric, dict):
                continue
            cvss_data = metric.get("cvssData") if isinstance(metric.get("cvssData"), dict) else {}
            score = cvss_data.get("baseScore")
            if score is None:
                continue
            version = str(cvss_data.get("version") or default_version)
            vector = str(cvss_data.get("vectorString") or "")
            if (version, vector) in seen:
                continue
            seen.add((version, vector))
            label = cvss_data.get("baseSeverity") or metric.get("baseSeverity") or ""
            cvss.append(
                CVSSScore(
                    version=version,
                    vector=vector,
                    base_score=float(score),
                    severity_label=str(label).lower(),
                )
            )

    cwe: list[str] = []
    for weakness in cve.get("weaknesses", []) or []:
        if not isinstance(weakness, dict):
            continue
        for item in weakness.get("description", []) or []:
            value = str((item or {}).get("value") or "") if isinstance(item, dict) else ""
            if value.startswith("CWE-") and value not in cwe:
                cwe.append(value)

    references: list[Reference] = []
    for ref in cve.get("references", []) or []:
        if not isinstance(ref, dict):
            continue
        url = str(ref.get("url") or "")
        if not url:
            continue
        source = "nvd" if "nvd.nist.gov" in url else "other"
        tags = [str(tag) for tag in ref.get("tags", []) or []]
        references.append(Reference(url=url, source=source, tags=tags))

    published = str(cve.get("published") or "")
    return {
        "cve_id": str(cve.get("id") or ""),
        "description": description,
        "published": published[:10] if published else "",
        "cvss": cvss,
        "cwe": cwe,
        "references": references,
    }


def kev_lookup(catalog: dict[str, Any] | None, cve_id: str) -> dict[str, Any] | None:
    """Return the KEV item for ``cve_id``, if the catalog lists it."""
    if not catalog:
        return None
    needle = cve_id.strip().upper()
    for item in catalog.get("vulnerabilities", []) or []:
        if isinstance(item, dict) and str(item.get("cveID") or "").upper() == needle:
            return item
    return None


def apply_kev_enrichment(
    entry: VulnerabilityEntry, catalog: dict[str, Any] | None
) -> VulnerabilityEntry:
    """Mark an entry as wild-exploited when any of its CVEs is in KEV."""
    wild = entry.wild_exploited
    due = entry.kev_due_date
    for cve in entry.cves:
        item = kev_lookup(catalog, cve)
        if item is None:
            continue
        wild = True
        due = due or (str(item["dueDate"]) if item.get("dueDate") else None)
    if wild == entry.wild_exploited and due == entry.kev_due_date:
        return entry
    return replace(entry, wild_exploited=wild, kev_due_date=due)


def apply_nvd_enrichment(
    entry: VulnerabilityEntry, parsed: dict[str, Any] | None
) -> VulnerabilityEntry:
    """Fill empty entry fields from parsed NVD metadata; never overwrite."""
    if not parsed:
        return entry
    cvss = list(entry.cvss) or list(parsed.get("cvss") or [])
    cwe = list(entry.cwe) or list(parsed.get("cwe") or [])
    references = list(entry.references)
    known = {ref.url for ref in references}
    for ref in parsed.get("references") or []:
        if ref.url and ref.url not in known:
            references.append(ref)
            known.add(ref.url)
    published = entry.published_at or (parsed.get("published") or None)
    if (
        cvss == entry.cvss
        and cwe == entry.cwe
        and len(references) == len(entry.references)
        and published == entry.published_at
    ):
        return entry
    return replace(entry, cvss=cvss, cwe=cwe, references=references, published_at=published)
