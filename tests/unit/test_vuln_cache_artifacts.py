"""Unit tests for the offline provider cache and inert artifact import."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from kamkatz.vuln.artifacts import ArtifactKind, classify_text, import_artifact
from kamkatz.vuln.cache import CacheError, ProviderCache
from kamkatz.vuln.records import VulnerabilityRecord


def _record(name: str = "one", **overrides: object) -> VulnerabilityRecord:
    base: dict = {
        "reference_id": f"test:{name}",
        "provider": "test",
        "provider_ids": (name,),
        "title": f"Title {name}",
        "description": "Dahua camera issue",
        "cve": "CVE-2020-0001",
        "content_hash": "b" * 64,
    }
    base.update(overrides)
    return VulnerabilityRecord(**base)  # type: ignore[arg-type]


# ------------------------------------------------------------------------ cache
def test_cache_round_trip_keeps_source_timestamp_and_hash(tmp_path: Path) -> None:
    cache = ProviderCache(tmp_path)
    written = cache.write(
        "nvd", [_record()], source_timestamp="2024-01-01T00:00:00Z", retrieved_at="2024-01-02T00:00:00Z"
    )
    assert written.content_hash
    read = cache.read("nvd")
    assert read is not None
    assert read.source_timestamp == "2024-01-01T00:00:00Z"
    assert read.retrieved_at == "2024-01-02T00:00:00Z"
    assert read.content_hash == written.content_hash
    assert [record.reference_id for record in read.records] == ["test:one"]


def test_cache_detects_a_tampered_document(tmp_path: Path) -> None:
    cache = ProviderCache(tmp_path)
    cache.write("nvd", [_record()], source_timestamp="2024-01-01")
    path = cache.path_for("nvd")
    document = json.loads(path.read_text(encoding="utf-8"))
    document["records"][0]["title"] = "tampered"
    path.write_text(json.dumps(document), encoding="utf-8")
    assert cache.read("nvd") is None


def test_cache_rejects_unknown_schema(tmp_path: Path) -> None:
    cache = ProviderCache(tmp_path)
    cache.write("nvd", [_record()])
    path = cache.path_for("nvd")
    document = json.loads(path.read_text(encoding="utf-8"))
    document["schema_version"] = "99.0"
    path.write_text(json.dumps(document), encoding="utf-8")
    assert cache.read("nvd") is None


def test_cache_rejects_path_traversal_names(tmp_path: Path) -> None:
    cache = ProviderCache(tmp_path)
    with pytest.raises(CacheError):
        cache.path_for("../escape")


def test_cache_staleness(tmp_path: Path) -> None:
    cache = ProviderCache(tmp_path)
    retrieved = datetime(2024, 1, 1, tzinfo=timezone.utc)
    cache.write("nvd", [_record()], retrieved_at=retrieved.isoformat())
    now = retrieved + timedelta(days=2)
    assert cache.is_stale("nvd", 3600, now) is True
    assert cache.is_stale("nvd", 3 * 86400, now) is False
    assert cache.is_stale("missing", 3 * 86400, now) is True


def test_cache_search_is_case_insensitive_and_ands_terms(tmp_path: Path) -> None:
    cache = ProviderCache(tmp_path)
    cache.write("searchsploit", [_record("one"), _record("two", title="Hikvision NVR")])
    assert [item.reference_id for item in cache.search("searchsploit", ["dahua"])] == [
        "test:one",
        "test:two",
    ]
    assert [item.reference_id for item in cache.search("searchsploit", ["hikvision", "nvr"])] == [
        "test:two"
    ]
    assert cache.search("missing", ["x"]) == []


# -------------------------------------------------------------------- artifacts
@pytest.mark.parametrize(
    ("name", "text", "expected"),
    [
        (
            "m.rb",
            "class MetasploitModule < Msf::Exploit::Remote\nregister_options([])",
            ArtifactKind.METASPLOIT,
        ),
        ("t.yaml", "id: camera-check\ninfo:\n  name: x\nhttp:\n  - matchers:", ArtifactKind.NUCLEI),
        ("s.nse", "description = 'x'\nportrule = function(host, port) end", ArtifactKind.NSE),
        ("p.py", "import requests\nprint('payload')", ArtifactKind.POC),
    ],
)
def test_classify_text(name: str, text: str, expected: ArtifactKind) -> None:
    assert classify_text(text, name) is expected


@pytest.mark.parametrize(
    ("name", "body"),
    [
        ("module.rb", 'raise "would have run"\nFile.write("EXECUTED", "x")\n'),
        ("template.yaml", "id: x\nhttp:\n  - request:\n      path:\n        - '{{x}}'\n"),
        ("script.nse", 'action = function() os.execute("touch EXECUTED") end\n'),
        ("poc.py", 'open("EXECUTED", "w").write("x")\n'),
    ],
)
def test_import_is_inert_and_never_executes(tmp_path: Path, name: str, body: str) -> None:
    marker = tmp_path / "EXECUTED"
    artifact_path = tmp_path / name
    artifact_path.write_text(body, encoding="utf-8")
    artifact = import_artifact(artifact_path)
    assert not marker.exists()
    assert artifact.executed is False
    assert artifact.text == body
    assert artifact.sha256 == hashlib.sha256(body.encode("utf-8")).hexdigest()
    assert artifact.size == len(body.encode("utf-8"))


def test_import_records_executable_bit_without_running(tmp_path: Path) -> None:
    marker = tmp_path / "EXECUTED"
    script = tmp_path / "run.sh"
    script.write_text(f"#!/bin/sh\ntouch {marker}\n", encoding="utf-8")
    script.chmod(0o755)
    artifact = import_artifact(script, kind=ArtifactKind.POC)
    assert artifact.executable is True
    assert artifact.executed is False
    assert not marker.exists()
