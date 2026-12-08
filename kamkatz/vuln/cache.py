"""Local offline cache for vulnerability providers.

The cache is what makes search work without a network: every successful
provider sync writes its normalized records plus the source timestamp and a
content hash of the payload.  A later search can therefore run entirely from
disk and still report *which* snapshot it answered from and whether that
snapshot is stale.

Layout::

    <root>/<provider>/records.json

``records.json`` is::

    {
      "schema_version": "1.0",
      "provider": "nvd",
      "source_timestamp": "2024-01-01T00:00:00Z",
      "retrieved_at": "2024-01-02T03:04:05Z",
      "content_hash": "<sha256 of the records payload>",
      "records": [ ... normalized record dicts ... ]
    }

Writes are atomic (temp file then ``os.replace``) so a crash can never leave a
half-written cache that later looks valid.  A document whose stored content
hash no longer matches its records is treated as corrupt and ignored rather
than trusted.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .records import SCHEMA_VERSION, VulnerabilityRecord

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")


class CacheError(ValueError):
    """Raised for an invalid provider name or unreadable cache document."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse_timestamp(value: str) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def payload_hash(records: Iterable[Mapping[str, Any]]) -> str:
    """SHA-256 of the records payload in canonical JSON form."""
    import hashlib

    canonical = json.dumps(
        [dict(item) for item in records], sort_keys=True, separators=(",", ":"), default=str
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class CachedSource:
    """One cached provider snapshot with its provenance."""

    provider: str
    source_timestamp: str
    retrieved_at: str
    content_hash: str
    records: tuple[VulnerabilityRecord, ...]
    path: str = ""

    def age_seconds(self, now: datetime | None = None) -> float | None:
        """Seconds since the snapshot was retrieved, or ``None`` if unknown."""
        retrieved = _parse_timestamp(self.retrieved_at)
        if retrieved is None:
            return None
        current = now or datetime.now(timezone.utc)
        return max(0.0, (current - retrieved).total_seconds())

    def is_stale(self, max_age_seconds: float, now: datetime | None = None) -> bool:
        age = self.age_seconds(now)
        return age is None or age > max_age_seconds


class ProviderCache:
    """Filesystem cache of normalized provider records."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)

    # -- paths ---------------------------------------------------------------
    def provider_dir(self, provider: str) -> Path:
        name = str(provider).strip().lower()
        if not _NAME_RE.fullmatch(name):
            raise CacheError(f"invalid provider name {provider!r}")
        return self.root / name

    def path_for(self, provider: str) -> Path:
        return self.provider_dir(provider) / "records.json"

    def providers(self) -> list[str]:
        if not self.root.is_dir():
            return []
        return sorted(
            item.name
            for item in self.root.iterdir()
            if item.is_dir() and (item / "records.json").is_file()
        )

    # -- read ----------------------------------------------------------------
    def read(self, provider: str) -> CachedSource | None:
        """Read a snapshot, or ``None`` when absent, unreadable or corrupt."""
        path = self.path_for(provider)
        if not path.is_file():
            return None
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if not isinstance(document, Mapping):
            return None
        if str(document.get("schema_version") or "") != SCHEMA_VERSION:
            return None
        raw_records = document.get("records")
        if not isinstance(raw_records, list):
            return None
        expected = str(document.get("content_hash") or "")
        if expected and expected != payload_hash(raw_records):
            # The file was edited or truncated after writing: do not trust it.
            return None
        records: list[VulnerabilityRecord] = []
        for item in raw_records:
            if not isinstance(item, Mapping):
                return None
            try:
                records.append(VulnerabilityRecord.from_dict(item))
            except (TypeError, ValueError):
                return None
        return CachedSource(
            provider=provider,
            source_timestamp=str(document.get("source_timestamp") or ""),
            retrieved_at=str(document.get("retrieved_at") or ""),
            content_hash=expected or payload_hash(raw_records),
            records=tuple(records),
            path=str(path),
        )

    def is_stale(
        self, provider: str, max_age_seconds: float, now: datetime | None = None
    ) -> bool:
        """True when there is no snapshot or it is older than ``max_age_seconds``."""
        cached = self.read(provider)
        return cached is None or cached.is_stale(max_age_seconds, now)

    # -- write ---------------------------------------------------------------
    def write(
        self,
        provider: str,
        records: Iterable[VulnerabilityRecord],
        *,
        source_timestamp: str = "",
        retrieved_at: str | None = None,
    ) -> CachedSource:
        """Atomically store ``records`` and return the written snapshot."""
        items = [record.to_dict() for record in records]
        digest = payload_hash(items)
        stamp = retrieved_at or _utc_now()
        document = {
            "schema_version": SCHEMA_VERSION,
            "provider": provider,
            "source_timestamp": source_timestamp or stamp,
            "retrieved_at": stamp,
            "content_hash": digest,
            "records": items,
        }
        path = self.path_for(provider)
        path.parent.mkdir(parents=True, exist_ok=True)
        serialized = json.dumps(document, indent=2, sort_keys=False) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            prefix=".records-", suffix=".tmp", dir=str(path.parent)
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(serialized)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, path)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        return CachedSource(
            provider=provider,
            source_timestamp=document["source_timestamp"],
            retrieved_at=stamp,
            content_hash=digest,
            records=tuple(VulnerabilityRecord.from_dict(item) for item in items),
            path=str(path),
        )

    # -- search --------------------------------------------------------------
    def search(self, provider: str, terms: Iterable[str], *, limit: int = 100) -> list[VulnerabilityRecord]:
        """Case-insensitive substring search over a cached snapshot."""
        cached = self.read(provider)
        if cached is None:
            return []
        needles = [term.strip().lower() for term in terms if term and term.strip()]
        if not needles:
            return list(cached.records[:limit])
        out: list[VulnerabilityRecord] = []
        for record in cached.records:
            haystack = " ".join(
                [
                    record.title,
                    record.description,
                    record.cve,
                    *record.provider_ids,
                    *record.affected_ranges,
                    *record.package_ids,
                ]
            ).lower()
            if all(needle in haystack for needle in needles):
                out.append(record)
                if len(out) >= limit:
                    break
        return out
