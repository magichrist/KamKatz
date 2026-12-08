"""SearchSploit / Exploit-DB provider adapter.

Search is local-first: it runs only the ``searchsploit`` executable (never the
exploit files it names) and falls back to the offline cache when the binary is
missing or fails.  ``sync`` indexes the local ``files_exploits.csv`` into the
cache - it never downloads anything and never runs an Exploit-DB update, which
is the searchsploit tool's own job.

Every result carries provenance (EDB id, path, database snapshot) and the
standing applicability caveat: a SearchSploit hit is a reference, not proof
that a target is vulnerable.
"""

from __future__ import annotations

import csv
import hashlib
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from ...vuln.artifacts import ArtifactKind, ImportedArtifact, import_artifact
from ...vuln.cache import ProviderCache
from ...vuln.providers import (
    DataMode,
    ProviderCapability,
    ProviderHealth,
    SyncOptions,
    SyncResult,
    VulnerabilityQuery,
    utc_now,
)
from ...vuln.records import VulnerabilityRecord
from .discovery import SearchSploitInstall, discover_searchsploit
from .parser import (
    ExploitDBResult,
    SearchSploitOutput,
    SearchSploitParseError,
    extract_cves,
    looks_like_json,
    parse_json_output,
    parse_text_output,
)
from .runner import CommandRunner, SubprocessRunner

#: Default age after which the local Exploit-DB snapshot is reported stale.
DEFAULT_MAX_AGE_DAYS = 30.0

#: Hard cap on CSV rows indexed by one sync, to keep memory bounded.
MAX_CSV_ROWS = 100_000

#: Cap on free-text terms passed to one searchsploit invocation.
MAX_TERMS = 8

_CSV_FIELDS = (
    "id",
    "file",
    "description",
    "date_published",
    "author",
    "type",
    "platform",
    "cve",
    "date_added",
    "date_updated",
    "verified",
    "codes",
    "tags",
    "application",
)


class SearchSploitError(RuntimeError):
    """SearchSploit could not answer and no cached result exists."""


@dataclass(frozen=True, slots=True)
class SearchSploitSearchResult:
    """One search answer plus where it came from."""

    records: tuple[VulnerabilityRecord, ...]
    data_mode: str
    raw: str = ""
    warnings: tuple[str, ...] = ()


class SearchSploitProvider:
    """Provider for a local SearchSploit install and its offline cache."""

    name = "searchsploit"
    local_first = True

    def __init__(
        self,
        install: SearchSploitInstall | None = None,
        *,
        runner: CommandRunner | None = None,
        cache: ProviderCache | None = None,
        database_path: str | Path | None = None,
        max_age_days: float = DEFAULT_MAX_AGE_DAYS,
        now: datetime | None = None,
        probe: bool = True,
    ) -> None:
        self.runner = runner or SubprocessRunner()
        self.cache = cache
        self.max_age_days = max_age_days
        self._now = now
        self.install = install or discover_searchsploit(
            database_path=database_path,
            runner=self.runner,
            probe=probe,
            now=now,
        )
        # ``None`` means "not known yet": try JSON, fall back to text.
        self._json_supported: bool | None = (
            self.install.options.json if self.install.options.help_available else None
        )
        self.last_output: SearchSploitOutput | None = None

    # -- health --------------------------------------------------------------
    def health(self) -> ProviderHealth:
        install = self.install
        cached = self.cache.read(self.name) if self.cache is not None else None
        problems: list[str] = []
        if not install.available:
            problems.append("searchsploit executable not found on PATH")
        if not install.database_present:
            problems.append("Exploit-DB database not found")
        age = install.database_age_days
        db_stale = age is not None and age > self.max_age_days
        if db_stale:
            problems.append(
                f"Exploit-DB database is {age:.1f} days old (threshold {self.max_age_days:g})"
            )
        cache_stale = cached is None or cached.is_stale(self.max_age_days * 86400, self._now)
        if install.database_present and install.available:
            mode = DataMode.LOCAL.value
        elif cached is not None:
            mode = DataMode.CACHE.value
        else:
            mode = DataMode.UNAVAILABLE.value
        available = install.available or cached is not None
        if cached is None:
            problems.append("no cached SearchSploit snapshot")
        return ProviderHealth(
            name=self.name,
            available=available,
            data_mode=mode,
            source_timestamp=install.database_updated_at
            or (cached.source_timestamp if cached else None),
            content_hash=cached.content_hash if cached else "",
            stale=bool(db_stale or cache_stale),
            detail=(
                f"searchsploit {install.version}" if install.version else "searchsploit (version unknown)"
            )
            + ("; Exploit-DB present" if install.database_present else "; no Exploit-DB"),
            capabilities=(
                ProviderCapability.SEARCH.value,
                ProviderCapability.LOCAL.value,
                ProviderCapability.OFFLINE_CACHE.value,
                ProviderCapability.SYNC.value,
            ),
            problems=tuple(problems),
        )

    # -- search --------------------------------------------------------------
    def search(self, query: VulnerabilityQuery) -> list[VulnerabilityRecord]:
        return list(self.search_detailed(query).records)

    def search_detailed(self, query: VulnerabilityQuery) -> SearchSploitSearchResult:
        """Run a search, reporting whether it came from the tool or the cache."""
        if self.install.executable is None:
            cached = self._cached_search(query)
            if cached:
                return SearchSploitSearchResult(
                    records=tuple(cached), data_mode=DataMode.CACHE.value
                )
            raise SearchSploitError(
                "searchsploit executable not found and no cached snapshot matches"
            )
        try:
            output = self._run_search(query)
        except SearchSploitError:
            cached = self._cached_search(query)
            if cached:
                return SearchSploitSearchResult(
                    records=tuple(cached), data_mode=DataMode.CACHE.value
                )
            raise
        self.last_output = output
        records = self._to_records(output.results)
        if self.cache is not None and records:
            self._merge_cache(records, source_timestamp=self._source_timestamp())
        return SearchSploitSearchResult(
            records=tuple(records),
            data_mode=DataMode.LOCAL.value,
            raw=output.raw,
            warnings=output.warnings,
        )

    def _argv(self, query: VulnerabilityQuery, *, json_output: bool) -> list[str]:
        install = self.install
        assert install.executable is not None
        args = [str(install.executable)]
        if json_output:
            args.append("--json")
        if install.options.disable_colour:
            args.append("--disable-colour")
        if query.cve.strip():
            args.extend(["--cve", query.cve.strip().upper()])
        else:
            terms = query.terms()
            if not terms:
                raise SearchSploitError("empty query: provide text, a CVE or a product field")
            args.extend(terms[:MAX_TERMS])
        return args

    def _run_search(self, query: VulnerabilityQuery) -> SearchSploitOutput:
        if self._json_supported is not False:
            result = self.runner(self._argv(query, json_output=True))
            if result.ok and looks_like_json(result.stdout):
                self._json_supported = True
                return parse_json_output(result.stdout)
            if self._json_supported is True:
                raise SearchSploitError(
                    f"searchsploit --json failed: {result.stderr.strip() or result.stdout.strip()}"
                )
            self._json_supported = False
        result = self.runner(self._argv(query, json_output=False))
        if not result.ok and not result.stdout.strip():
            raise SearchSploitError(
                f"searchsploit failed ({result.returncode}): {result.stderr.strip()}"
            )
        try:
            return parse_text_output(result.stdout)
        except SearchSploitParseError as exc:
            raise SearchSploitError(str(exc)) from exc

    def _to_records(self, results: tuple[ExploitDBResult, ...]) -> list[VulnerabilityRecord]:
        stamp = utc_now()
        pack = self._source_timestamp()
        db_path = str(self.install.database_path) if self.install.database_path else ""
        return [
            result.to_record(
                provider=self.name,
                retrieved_at=stamp,
                data_pack_version=pack,
                database_path=db_path,
            )
            for result in results
        ]

    def _source_timestamp(self) -> str:
        return self.install.database_updated_at or utc_now()

    def _cached_search(self, query: VulnerabilityQuery) -> list[VulnerabilityRecord]:
        if self.cache is None:
            return []
        terms = [query.cve.strip().upper()] if query.cve.strip() else query.terms()
        return self.cache.search(self.name, terms, limit=query.limit)

    def _merge_cache(
        self, records: list[VulnerabilityRecord], *, source_timestamp: str
    ) -> None:
        if self.cache is None:
            return
        existing = self.cache.read(self.name)
        merged: list[VulnerabilityRecord] = []
        seen: set[str] = set()
        for record in records + list(existing.records if existing else ()):
            if record.reference_id in seen:
                continue
            seen.add(record.reference_id)
            merged.append(record)
        self.cache.write(self.name, merged, source_timestamp=source_timestamp)

    # -- sync (local CSV only) -----------------------------------------------
    def sync(self, options: SyncOptions) -> SyncResult:
        """Index the local Exploit-DB CSV into the cache.

        This never downloads and never runs a database update: it reads the
        CSV that is already on disk (as inert data) and writes normalized
        records with the database timestamp and content hash.
        """
        database = self.install.database_path
        csv_path = self.install.database_csv
        if database is None or csv_path is None or not csv_path.is_file():
            return SyncResult(
                provider=self.name,
                status="unavailable",
                message="Exploit-DB database not found; nothing local to index",
            )
        if self.cache is None:
            return SyncResult(
                provider=self.name,
                status="skipped",
                message="no cache directory configured",
            )
        records, seen, skipped = self._read_csv(csv_path)
        source_timestamp = self.install.database_updated_at or utc_now()
        cached = self.cache.write(self.name, records, source_timestamp=source_timestamp)
        message = f"indexed {len(records)} Exploit-DB rows"
        if skipped:
            message += f"; skipped {skipped} malformed row(s)"
        if seen:
            message += f"; {seen} duplicate id(s) dropped"
        return SyncResult(
            provider=self.name,
            status="ok",
            fetched=len(records) + skipped,
            stored=len(cached.records),
            source_timestamp=source_timestamp,
            content_hash=cached.content_hash,
            message=message,
        )

    def _read_csv(self, csv_path: Path) -> tuple[list[VulnerabilityRecord], int, int]:
        records: list[VulnerabilityRecord] = []
        seen: set[str] = set()
        duplicates = 0
        skipped = 0
        pack = self.install.database_updated_at or ""
        db_path = str(self.install.database_path) if self.install.database_path else ""
        stamp = utc_now()
        with csv_path.open("r", encoding="utf-8", errors="replace", newline="") as handle:
            reader = csv.DictReader(handle)
            for index, row in enumerate(reader):
                if index >= MAX_CSV_ROWS:
                    break
                if not isinstance(row, Mapping):
                    skipped += 1
                    continue
                edb_id = str(row.get("id") or "").strip()
                path = str(row.get("file") or "").strip()
                title = str(row.get("description") or "").strip()
                if not path and not title:
                    skipped += 1
                    continue
                key = edb_id or path
                if key and key in seen:
                    duplicates += 1
                    continue
                seen.add(key)
                codes = str(row.get("codes") or row.get("cve") or "")
                cves = extract_cves(codes, title)
                raw = "|".join(
                    f"{name}={row.get(name, '')}" for name in _CSV_FIELDS if name in row
                )
                result = ExploitDBResult(
                    edb_id=edb_id,
                    title=title,
                    path=path,
                    date=str(row.get("date_published") or ""),
                    cves=cves,
                    content_hash=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
                    raw=raw,
                    metadata={
                        "author": str(row.get("author") or ""),
                        "type": str(row.get("type") or ""),
                        "platform": str(row.get("platform") or ""),
                        "verified": str(row.get("verified") or ""),
                        "source": "files_exploits.csv",
                    },
                )
                records.append(
                    result.to_record(
                        provider=self.name,
                        retrieved_at=stamp,
                        data_pack_version=pack,
                        database_path=db_path,
                    )
                )
        return records, duplicates, skipped

    # -- inert preview -------------------------------------------------------
    def preview(self, path: str | Path) -> ImportedArtifact:
        """Read one exploit file as inert text; it is never executed."""
        return import_artifact(path, kind=ArtifactKind.EXPLOITDB)
