"""Unit tests for the versioned vulnerability knowledge base."""

from __future__ import annotations

import io
from argparse import Namespace
from pathlib import Path

import pytest
import yaml
from rich.console import Console

from kamkatz.cli import cmd_checks
from kamkatz.vuln.knowledge_base import (
    CatalogError,
    SchemaVersionError,
    VulnerabilityKnowledgeBase,
    bundled_catalog_dir,
    bundled_knowledge_base,
)


def _entry(entry_id: str = "acme-1", **overrides: object) -> dict:
    base: dict = {
        "entry_id": entry_id,
        "schema_version": "1.0",
        "title": f"Entry {entry_id}",
        "severity": "high",
        "confidence": "possible",
        "cves": ["CVE-2021-12345"],
        "affected_products": [{"vendor": "ACME", "product": "Camera"}],
    }
    base.update(overrides)
    return base


def _write(tmp_path: Path, name: str, document: object) -> Path:
    path = tmp_path / name
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return path


def _catalog(tmp_path: Path, entries: list[dict], name: str = "catalog.yaml") -> Path:
    return _write(tmp_path, name, {"schema_version": "1.0", "entries": entries})


# ------------------------------------------------------------------- loading
def test_load_yaml_returns_new_entry_count(tmp_path: Path) -> None:
    kb = VulnerabilityKnowledgeBase()
    assert kb.load_yaml(_catalog(tmp_path, [_entry()])) == 1
    assert len(kb) == 1
    assert "acme-1" in kb
    assert kb.get("acme-1") is not None
    assert kb.get("missing") is None


def test_load_directory_loads_every_yaml_file(tmp_path: Path) -> None:
    _catalog(tmp_path, [_entry("acme-1")], name="a.yaml")
    _catalog(tmp_path, [_entry("beta-2")], name="b.yml")
    (tmp_path / "notes.txt").write_text("ignored", encoding="utf-8")
    kb = VulnerabilityKnowledgeBase()
    assert kb.load_directory(tmp_path) == 2
    assert [e.entry_id for e in kb.all_entries()] == ["acme-1", "beta-2"]


def test_load_directory_accepts_a_single_file(tmp_path: Path) -> None:
    kb = VulnerabilityKnowledgeBase()
    assert kb.load_directory(_catalog(tmp_path, [_entry()])) == 1


def test_load_directory_missing_path_raises() -> None:
    with pytest.raises(FileNotFoundError):
        VulnerabilityKnowledgeBase().load_directory(Path("/nonexistent/catalog-dir"))


def test_empty_document_loads_nothing(tmp_path: Path) -> None:
    path = tmp_path / "empty.yaml"
    path.write_text("", encoding="utf-8")
    kb = VulnerabilityKnowledgeBase()
    assert kb.load_yaml(path) == 0
    assert kb.all_entries() == []


def test_non_mapping_document_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text("- just\n- a list\n", encoding="utf-8")
    with pytest.raises(CatalogError):
        VulnerabilityKnowledgeBase().load_yaml(path)


def test_invalid_yaml_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "broken.yaml"
    path.write_text("entries: [unclosed\n", encoding="utf-8")
    with pytest.raises(CatalogError):
        VulnerabilityKnowledgeBase().load_yaml(path)


def test_entry_without_id_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(CatalogError):
        VulnerabilityKnowledgeBase().load_yaml(
            _catalog(tmp_path, [{"title": "no id", "schema_version": "1.0"}])
        )


# ---------------------------------------------------------------- dedupe
def test_duplicate_entry_ids_are_deduped_first_wins(tmp_path: Path) -> None:
    _catalog(tmp_path, [_entry("acme-1", title="first")], name="a.yaml")
    _catalog(tmp_path, [_entry("acme-1", title="second")], name="b.yaml")
    kb = VulnerabilityKnowledgeBase()
    kb.load_directory(tmp_path)
    assert len(kb) == 1
    entry = kb.get("acme-1")
    assert entry is not None
    assert entry.title == "first"
    assert kb.duplicates == ["acme-1"]


# ------------------------------------------------------------ schema version
def test_unsupported_schema_version_is_rejected(tmp_path: Path) -> None:
    path = _catalog(tmp_path, [_entry(schema_version="9.9")])
    with pytest.raises(SchemaVersionError):
        VulnerabilityKnowledgeBase().load_yaml(path)


def test_file_level_schema_version_is_a_default(tmp_path: Path) -> None:
    entry = _entry()
    del entry["schema_version"]
    path = _write(tmp_path, "catalog.yaml", {"schema_version": "1.0", "entries": [entry]})
    kb = VulnerabilityKnowledgeBase()
    kb.load_yaml(path)
    loaded = kb.get("acme-1")
    assert loaded is not None
    assert loaded.schema_version == "1.0"


def test_file_level_schema_version_is_enforced(tmp_path: Path) -> None:
    path = _write(tmp_path, "catalog.yaml", {"schema_version": "2.0", "entries": []})
    with pytest.raises(SchemaVersionError):
        VulnerabilityKnowledgeBase().load_yaml(path)


# ---------------------------------------------------------------- provenance
def test_provenance_records_file_hash_and_time(tmp_path: Path) -> None:
    path = _catalog(tmp_path, [_entry()])
    kb = VulnerabilityKnowledgeBase()
    kb.load_yaml(path)
    record = kb.provenance("acme-1")
    assert record is not None
    assert record.source_file == str(path)
    assert len(record.sha256) == 64
    assert record.loaded_at > 0
    assert kb.provenance("missing") is None
    assert [source.source_file for source in kb.sources] == [str(path)]


def test_provenance_hash_changes_with_content(tmp_path: Path) -> None:
    first = _catalog(tmp_path, [_entry("acme-1")], name="a.yaml")
    second = _catalog(tmp_path, [_entry("acme-1", title="changed")], name="b.yaml")
    kb = VulnerabilityKnowledgeBase()
    kb.load_yaml(first)
    kb.load_yaml(second)
    hashes = {source.sha256 for source in kb.sources}
    assert len(hashes) == 2


# ------------------------------------------------------------------ search
@pytest.fixture()
def search_kb(tmp_path: Path) -> VulnerabilityKnowledgeBase:
    entries = [
        _entry(
            "acme-1",
            severity="critical",
            cves=["CVE-2021-12345"],
            affected_products=[{"vendor": "ACME", "model_patterns": ["ACME-\\d+"]}],
        ),
        _entry(
            "beta-2",
            severity="low",
            cves=["CVE-2020-9999"],
            affected_products=[{"vendor": "Beta", "product": "NVR"}],
        ),
        _entry(
            "generic-3", severity="high", cves=[], affected_products=[{"vendor": "*", "product": "GoAhead"}]
        ),
    ]
    kb = VulnerabilityKnowledgeBase()
    kb.load_yaml(_catalog(tmp_path, entries))
    return kb


def test_search_by_vendor_is_case_insensitive(search_kb: VulnerabilityKnowledgeBase) -> None:
    assert [e.entry_id for e in search_kb.search(vendor="acme")] == ["acme-1"]


def test_search_by_vendor_excludes_wildcard_entries(
    search_kb: VulnerabilityKnowledgeBase,
) -> None:
    assert "generic-3" not in [e.entry_id for e in search_kb.search(vendor="ACME")]


def test_search_by_cve_matches_substring(search_kb: VulnerabilityKnowledgeBase) -> None:
    assert [e.entry_id for e in search_kb.search(cve="2021-1234")] == ["acme-1"]


def test_search_by_severity_accepts_enum_and_text(
    search_kb: VulnerabilityKnowledgeBase,
) -> None:
    from kamkatz.core.models import Severity

    assert [e.entry_id for e in search_kb.search(severity=Severity.CRITICAL)] == ["acme-1"]
    assert [e.entry_id for e in search_kb.search(severity="low")] == ["beta-2"]


def test_search_by_product_matches_name_and_model_pattern(
    search_kb: VulnerabilityKnowledgeBase,
) -> None:
    assert [e.entry_id for e in search_kb.search(product="nvr")] == ["beta-2"]
    assert [e.entry_id for e in search_kb.search(product="acme-100")] == ["acme-1"]


def test_search_combines_filters(search_kb: VulnerabilityKnowledgeBase) -> None:
    assert search_kb.search(vendor="ACME", severity="low") == []
    assert [e.entry_id for e in search_kb.search(vendor="ACME", cve="CVE-2021")] == ["acme-1"]


# ------------------------------------------------------------------ bundled
def test_bundled_catalog_exists_and_loads() -> None:
    assert bundled_catalog_dir().is_dir()
    kb = bundled_knowledge_base()
    assert len(kb) >= 29
    assert kb.get("hikvision-auth-bypass") is not None
    assert kb.get("goahead-ldpreload-rce") is not None
    assert kb.duplicates == []


def test_bundled_catalog_migrated_fields() -> None:
    kb = bundled_knowledge_base()
    entry = kb.get("hikvision-auth-bypass")
    assert entry is not None
    assert entry.cves == ["CVE-2017-7921"]
    assert entry.wild_exploited is True
    assert entry.references
    assert entry.affected_products[0].firmware_range is not None
    generic = kb.get("default-credentials")
    assert generic is not None
    assert generic.affected_products[0].vendor == "*"


def test_checks_command_lists_vulnerability_catalogue() -> None:
    buffer = io.StringIO()
    console = Console(file=buffer, width=200)
    rc = cmd_checks(console, Namespace(enrich_nvd=False, enrich_kev=False))
    assert rc == 0
    output = buffer.getvalue()
    assert "verification modules" in output
    assert "vulnerability catalogue entries" in output
    assert "hikvision-auth-bypass" in output
