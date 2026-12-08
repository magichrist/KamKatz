"""Unit tests for release readiness checks.

Code only: the checks inspect the repository tree and the installed runtime, and
the CLI tests read only a temporary release-notes file.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from kamkatz import __version__
from kamkatz.app.data_packs import DataPackError
from kamkatz.app.release import (
    CHECKLIST_ITEMS,
    PACKAGE_DATA_EXPECTATIONS,
    ReleaseChecklist,
    audit_data_packs,
    check_release,
    packaging_smoke,
    preflight_data_pack,
    release_status,
    safe_activate_data_pack,
    smoke_cli_help,
)


def _confirmed_checklist() -> ReleaseChecklist:
    return ReleaseChecklist(**{name: True for name in CHECKLIST_ITEMS})


# ------------------------------------------------------------------ mechanics
def test_default_release_is_blocked_and_never_claims_all_pass() -> None:
    result = check_release()
    assert result["ready"] is False
    assert result["blocked_reasons"]
    assert set(result["items"]) == set(CHECKLIST_ITEMS)
    manual = [name for name, status in result["items"].items() if status == "manual"]
    assert len(manual) == len(CHECKLIST_ITEMS) - 1  # only the schema item is mechanical
    assert any("manual confirmation required" in reason for reason in result["blocked_reasons"])


def test_release_status_is_blocked_by_default() -> None:
    blocked, reasons = release_status()
    assert blocked is True
    assert reasons


def test_partial_confirmation_reports_only_the_missing_items() -> None:
    blocked, reasons = release_status(ReleaseChecklist(p0_gates_pass=True))
    assert blocked
    assert not any(reason.startswith("p0_gates_pass") for reason in reasons)
    assert any(reason.startswith("no_credential_leaks") for reason in reasons)


def test_missing_repository_files_block_the_release(tmp_path: Path) -> None:
    result = check_release(tmp_path, _confirmed_checklist())
    assert result["ready"] is False
    failed = {
        name for name, item in result["mechanical"].items() if item["status"] == "fail"
    }
    assert {"test_suite_present", "lock_file_present", "ci_config_present"} <= failed
    assert any("test_suite_present" in reason for reason in result["blocked_reasons"])


def test_check_release_writes_nothing(tmp_path: Path) -> None:
    before = sorted(path.name for path in tmp_path.iterdir())
    check_release(tmp_path)
    assert sorted(path.name for path in tmp_path.iterdir()) == before


# ------------------------------------------------------------ package data
def _fake_package_tree(
    root: Path, *, skip: set[str] = frozenset()
) -> Path:
    """Create one file per expected bundled-data directory under ``root/kamkatz``."""
    for relative, pattern in PACKAGE_DATA_EXPECTATIONS:
        if relative in skip:
            continue
        directory = root / "kamkatz" / relative
        directory.mkdir(parents=True, exist_ok=True)
        name = pattern.replace("*", "sample")
        (directory / name).write_text("fixture\n", encoding="utf-8")
    return root


def test_release_check_detects_missing_package_data(tmp_path: Path) -> None:
    _fake_package_tree(tmp_path, skip={"data/vendors"})
    result = check_release(tmp_path, _confirmed_checklist())
    check = result["mechanical"]["package_data_present"]
    assert check["status"] == "fail"
    assert "data/vendors" in check["detail"]
    assert any(reason.startswith("package_data_present") for reason in result["blocked_reasons"])


def test_release_check_passes_when_package_data_is_present(tmp_path: Path) -> None:
    _fake_package_tree(tmp_path)
    result = check_release(tmp_path, _confirmed_checklist())
    assert result["mechanical"]["package_data_present"]["status"] == "pass"


# ------------------------------------------------------------------ data packs
_VENDOR_PROFILE = {
    "schema_version": 1,
    "profile_id": "acme",
    "kind": "manufacturer",
    "names": {"canonical": "Acme", "aliases": []},
    "fingerprints": [
        {
            "observation_type": "http_title",
            "pattern": "Acme",
            "weight": 0.8,
            "confidence": "high",
            "source": "fixture:acme",
            "last_verified": None,
        }
    ],
    "status": "research",
}


def _write_pack(root: Path, *, version: str = "1.0", schema_version: int = 1) -> Path:
    pack = root / "pack"
    (pack / "vendors").mkdir(parents=True, exist_ok=True)
    manifest = {
        "schema_version": schema_version,
        "pack_id": "acme-pack",
        "version": version,
        "description": "test pack",
    }
    (pack / "manifest.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    (pack / "vendors" / "acme.yaml").write_text(
        yaml.safe_dump(_VENDOR_PROFILE), encoding="utf-8"
    )
    return pack


def test_failed_pack_activation_leaves_the_previous_pack_intact(tmp_path: Path) -> None:
    store = tmp_path / "store"
    good = _write_pack(tmp_path, version="1.0")
    safe_activate_data_pack(good, store)
    installed = store / "packs" / "acme-pack"
    before = (installed / "manifest.yaml").read_text(encoding="utf-8")
    assert yaml.safe_load(before)["version"] == "1.0"

    bad = _write_pack(tmp_path, version="2.0", schema_version=99)
    assert not preflight_data_pack(bad).valid
    with pytest.raises(DataPackError):
        safe_activate_data_pack(bad, store)

    after = (installed / "manifest.yaml").read_text(encoding="utf-8")
    assert after == before
    assert yaml.safe_load(after)["version"] == "1.0"
    assert audit_data_packs(store)[0]["valid"] is True


def test_audit_data_packs_reports_a_missing_manifest(tmp_path: Path) -> None:
    store = tmp_path / "store"
    installed = store / "packs" / "broken-pack"
    installed.mkdir(parents=True)
    (installed / "vendors").mkdir()
    rows = audit_data_packs(store)
    assert rows[0]["pack_id"] == "broken-pack"
    assert rows[0]["valid"] is False
    assert any("manifest is missing" in error for error in rows[0]["errors"])


def test_audit_data_packs_is_empty_without_a_store(tmp_path: Path) -> None:
    assert audit_data_packs(tmp_path / "absent") == []


# ------------------------------------------------------------------ packaging
def test_packaging_smoke_imports_and_finds_bundled_data() -> None:
    report = packaging_smoke()
    assert report["status"] == "pass", report
    assert report["version"] == __version__
    assert report["entry_point"] == "kamkatz.cli:main"
    for relative, _pattern in PACKAGE_DATA_EXPECTATIONS:
        assert report["counts"][relative] >= 1


def test_cli_help_smoke_passes() -> None:
    result = smoke_cli_help(timeout=180)
    assert result["status"] == "pass", result


# ------------------------------------------------------------------------ CLI
def test_release_cli_check_is_blocked(capsys) -> None:
    from kamkatz.cli import main

    assert main(["release", "check"]) == 1
    output = capsys.readouterr().out
    assert "mechanical checks" in output
    assert "release blocked" in output


def test_release_cli_check_json(capsys) -> None:
    from kamkatz.cli import main

    assert main(["release", "check", "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ready"] is False
    assert payload["blocked_reasons"]


def test_release_cli_notes_prints_the_file(tmp_path: Path, capsys) -> None:
    from kamkatz.cli import main

    notes = tmp_path / "notes.md"
    notes.write_text("# Notes\n\nComplete device coverage is NOT claimed.\n", encoding="utf-8")
    assert main(["release", "notes", "--path", str(notes)]) == 0
    output = capsys.readouterr().out
    assert "Notes" in output
    assert "NOT claimed" in output


def test_release_cli_notes_missing_file(tmp_path: Path, capsys) -> None:
    from kamkatz.cli import main

    assert main(["release", "notes", "--path", str(tmp_path / "absent.md")]) == 1
    assert "not found" in capsys.readouterr().out
