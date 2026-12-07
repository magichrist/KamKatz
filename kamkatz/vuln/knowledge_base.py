"""Versioned vulnerability knowledge base with provenance.

Loads YAML catalog files, enforces the entry schema version, records where
every entry came from (source file, SHA-256 of the file content, load time)
and de-duplicates by ``entry_id``.  The bundled catalog lives in
``kamkatz/data/vulnerability_catalog/``; the legacy ``kamkatz/data/kb.yaml``
is kept untouched for the existing check pipeline.
"""

from __future__ import annotations

import hashlib
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass
from importlib import resources
from pathlib import Path

import yaml

from ..core.models import Severity
from .models import (
    SCHEMA_VERSION,
    SUPPORTED_SCHEMA_VERSIONS,
    VulnerabilityEntry,
)

_CATALOG_PKG = "kamkatz.data"
_CATALOG_DIR = "vulnerability_catalog"
_YAML_SUFFIXES = (".yaml", ".yml")


# ---------------------------------------------------------------------- errors
class CatalogError(ValueError):
    """Raised when a catalog file is unreadable or structurally invalid."""


class SchemaVersionError(CatalogError):
    """Raised when an entry declares a schema version this build cannot read."""


# ------------------------------------------------------------------ provenance
@dataclass(frozen=True, slots=True)
class Provenance:
    """Where one catalog file came from and when it was loaded."""

    source_file: str
    sha256: str
    loaded_at: float


# ------------------------------------------------------------------- the store
class VulnerabilityKnowledgeBase:
    """In-memory vulnerability catalog loaded from YAML documents.

    Later files never overwrite an earlier entry with the same id; the
    duplicate is recorded in :attr:`duplicates` instead so conflicting data is
    visible rather than silently merged.
    """

    def __init__(self) -> None:
        self._entries: dict[str, VulnerabilityEntry] = {}
        self._provenance: dict[str, Provenance] = {}
        self._sources: list[Provenance] = []
        self._duplicates: list[str] = []

    # -- loading -------------------------------------------------------------
    def load_directory(self, path: str | Path) -> int:
        """Load every YAML file in ``path``; returns the number of new entries.

        A single YAML file is accepted too.  Files load in sorted order so the
        first-wins de-duplication is deterministic.
        """
        loaded = 0
        for file in _yaml_files(Path(path)):
            loaded += self.load_yaml(file)
        return loaded

    def load_yaml(self, path: str | Path) -> int:
        """Load one YAML document and return the number of new entries."""
        file = Path(path)
        try:
            text = file.read_text(encoding="utf-8")
        except OSError as exc:
            raise CatalogError(f"{file}: cannot read catalog file: {exc}") from exc
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        try:
            raw = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise CatalogError(f"{file}: invalid YAML: {exc}") from exc
        if raw is None:
            return 0
        if not isinstance(raw, Mapping):
            raise CatalogError(f"{file}: catalog document must be a mapping")

        default_version = str(raw.get("schema_version") or SCHEMA_VERSION)
        self._check_version(file, default_version)

        entries_raw = raw.get("entries")
        if entries_raw is None:
            entries_raw = [raw] if ("entry_id" in raw or "id" in raw) else []
        if not isinstance(entries_raw, list):
            raise CatalogError(f"{file}: 'entries' must be a list")

        provenance = Provenance(
            source_file=str(file), sha256=digest, loaded_at=time.time()
        )
        loaded = 0
        for item in entries_raw:
            if not isinstance(item, Mapping):
                raise CatalogError(f"{file}: every entry must be a mapping")
            data = dict(item)
            data.setdefault("schema_version", default_version)
            self._check_version(file, str(data.get("schema_version")))
            try:
                entry = VulnerabilityEntry.from_dict(data)
            except (TypeError, ValueError) as exc:
                raise CatalogError(f"{file}: invalid entry: {exc}") from exc
            if not entry.entry_id:
                raise CatalogError(f"{file}: entry without an entry_id")
            if entry.entry_id in self._entries:
                self._duplicates.append(entry.entry_id)
                continue
            self._entries[entry.entry_id] = entry
            self._provenance[entry.entry_id] = provenance
            loaded += 1
        self._sources.append(provenance)
        return loaded

    @staticmethod
    def _check_version(file: Path, version: str) -> None:
        if version not in SUPPORTED_SCHEMA_VERSIONS:
            supported = ", ".join(sorted(SUPPORTED_SCHEMA_VERSIONS))
            raise SchemaVersionError(
                f"{file}: unsupported schema_version {version!r} (supported: {supported})"
            )

    # -- queries -------------------------------------------------------------
    def __len__(self) -> int:
        return len(self._entries)

    def __contains__(self, entry_id: object) -> bool:
        return entry_id in self._entries

    def get(self, entry_id: str) -> VulnerabilityEntry | None:
        return self._entries.get(entry_id)

    def all_entries(self) -> list[VulnerabilityEntry]:
        """Every entry, sorted by id for deterministic output."""
        return [self._entries[key] for key in sorted(self._entries)]

    def search(
        self,
        vendor: str | None = None,
        cve: str | None = None,
        severity: Severity | str | None = None,
        product: str | None = None,
    ) -> list[VulnerabilityEntry]:
        """Filter entries; every filter is case-insensitive and optional.

        ``vendor`` matches named vendors only - a wildcard (``*``) entry is
        not returned for a specific vendor search.  ``product`` matches the
        product name or any model pattern as a substring.
        """
        severity_value = _severity(severity) if severity is not None else None
        results: list[VulnerabilityEntry] = []
        for entry in self.all_entries():
            if vendor and not _vendor_matches(entry, vendor):
                continue
            if cve and not any(cve.lower() in item.lower() for item in entry.cves):
                continue
            if severity_value is not None and entry.severity != severity_value:
                continue
            if product and not _product_matches(entry, product):
                continue
            results.append(entry)
        return results

    # -- provenance ----------------------------------------------------------
    @property
    def sources(self) -> list[Provenance]:
        """One record per loaded file, in load order."""
        return list(self._sources)

    @property
    def duplicates(self) -> list[str]:
        """Entry ids seen more than once (the first occurrence was kept)."""
        return list(self._duplicates)

    def provenance(self, entry_id: str) -> Provenance | None:
        """Where the entry with this id was loaded from, if it is loaded."""
        return self._provenance.get(entry_id)


# --------------------------------------------------------------------- helpers
def _yaml_files(root: Path) -> list[Path]:
    if root.is_file():
        return [root] if root.suffix.lower() in _YAML_SUFFIXES else []
    if not root.is_dir():
        raise FileNotFoundError(f"vulnerability catalog not found: {root}")
    return sorted(
        file
        for file in root.iterdir()
        if file.is_file() and file.suffix.lower() in _YAML_SUFFIXES
    )


def _severity(value: Severity | str) -> Severity:
    if isinstance(value, Severity):
        return value
    return Severity(str(value).lower())


def _vendor_matches(entry: VulnerabilityEntry, vendor: str) -> bool:
    needle = vendor.strip().lower()
    return any(
        product.vendor.strip().lower() == needle
        for product in entry.affected_products
        if product.vendor.strip() and product.vendor.strip() != "*"
    )


def _product_matches(entry: VulnerabilityEntry, product: str) -> bool:
    needle = product.strip().lower()
    for affected in entry.affected_products:
        if needle in affected.product.lower():
            return True
        if any(_pattern_matches(pattern, product) for pattern in affected.model_patterns):
            return True
    return False


def _pattern_matches(pattern: str, text: str) -> bool:
    try:
        return re.search(pattern, text, re.IGNORECASE) is not None
    except re.error:
        return pattern.lower() in text.lower()


# --------------------------------------------------------------------- bundled
def bundled_catalog_dir() -> Path:
    """Directory holding the vulnerability catalog shipped with KAMKATZ."""
    return Path(str(resources.files(_CATALOG_PKG).joinpath(_CATALOG_DIR)))


def bundled_knowledge_base() -> VulnerabilityKnowledgeBase:
    """Load the bundled catalog into a fresh knowledge base."""
    kb = VulnerabilityKnowledgeBase()
    kb.load_directory(bundled_catalog_dir())
    return kb
