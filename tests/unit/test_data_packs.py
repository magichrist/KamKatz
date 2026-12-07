"""Unit tests for offline data packs: validate, diff, update and rollback.

Every test uses a fake local bundle; sockets are poisoned in the no-network
test to prove the module never reaches for one.
"""

from __future__ import annotations

import socket
from pathlib import Path

import pytest
import yaml

from kamkatz.app.data_packs import (
    DataPackError,
    diff_data_packs,
    list_data_packs,
    rollback_data_pack,
    update_from_bundle,
    validate_data_pack,
)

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


def _write_pack(
    root: Path,
    *,
    version: str = "1.0",
    profile: dict | None = None,
    schema_version: int = 1,
    pack_id: str = "acme-pack",
) -> Path:
    pack = root / "pack"
    (pack / "vendors").mkdir(parents=True, exist_ok=True)
    manifest = {
        "schema_version": schema_version,
        "pack_id": pack_id,
        "version": version,
        "description": "test pack",
    }
    (pack / "manifest.yaml").write_text(yaml.safe_dump(manifest), encoding="utf-8")
    data = profile if profile is not None else _VENDOR_PROFILE
    (pack / "vendors" / "acme.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    return pack


def _no_network(monkeypatch) -> None:
    def refuse(*_args, **_kwargs):
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)


# ------------------------------------------------------------------ validation
def test_validate_accepts_a_good_pack(tmp_path: Path) -> None:
    report = validate_data_pack(_write_pack(tmp_path))
    assert report.valid, report.errors
    assert report.manifest is not None
    assert report.manifest.pack_id == "acme-pack"
    assert report.manifest.version == "1.0"
    assert len(report.files) == 1
    assert report.files[0].kind == "vendors"


def test_validate_reports_a_missing_manifest(tmp_path: Path) -> None:
    (tmp_path / "pack").mkdir()
    report = validate_data_pack(tmp_path / "pack")
    assert not report.valid
    assert any("manifest is missing" in error for error in report.errors)


def test_validate_rejects_an_unsupported_schema_version(tmp_path: Path) -> None:
    report = validate_data_pack(_write_pack(tmp_path, schema_version=99))
    assert not report.valid
    assert any("unsupported schema_version" in error for error in report.errors)


def test_validate_rejects_an_invalid_vendor_profile(tmp_path: Path) -> None:
    bad = {**_VENDOR_PROFILE, "kind": "not-a-real-kind"}
    report = validate_data_pack(_write_pack(tmp_path, profile=bad))
    assert not report.valid
    assert any("acme.yaml" in error for error in report.errors)


def test_validate_rejects_symlinks(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    (pack / "vendors" / "link.yaml").symlink_to(pack / "vendors" / "acme.yaml")
    report = validate_data_pack(pack)
    assert not report.valid
    assert any("symbolic links" in error for error in report.errors)


def test_validate_warns_about_unknown_files_but_stays_valid(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    (pack / "README.md").write_text("notes\n", encoding="utf-8")
    report = validate_data_pack(pack)
    assert report.valid, report.errors
    assert any("README.md" in warning for warning in report.warnings)


def test_validate_reports_a_missing_path(tmp_path: Path) -> None:
    report = validate_data_pack(tmp_path / "does-not-exist")
    assert not report.valid
    assert any("does not exist" in error for error in report.errors)


# ------------------------------------------------------------------------ diff
def test_diff_detects_added_removed_and_changed_files(tmp_path: Path) -> None:
    current = tmp_path / "current"
    incoming = tmp_path / "incoming"
    for root in (current, incoming):
        (root / "vendors").mkdir(parents=True)
        (root / "vendors" / "same.yaml").write_text("same\n", encoding="utf-8")
    (current / "vendors" / "changed.yaml").write_text("old\n", encoding="utf-8")
    (incoming / "vendors" / "changed.yaml").write_text("new\n", encoding="utf-8")
    (current / "vendors" / "removed.yaml").write_text("gone\n", encoding="utf-8")
    (incoming / "vendors" / "added.yaml").write_text("new file\n", encoding="utf-8")

    diff = diff_data_packs(current, incoming)
    assert diff.added == ("vendors/added.yaml",)
    assert diff.removed == ("vendors/removed.yaml",)
    assert diff.changed == ("vendors/changed.yaml",)
    assert diff.unchanged == 1
    assert diff.has_changes
    assert "+1 added" in diff.summary()


def test_diff_against_nothing_is_all_added(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    diff = diff_data_packs(None, pack)
    assert diff.added == ("vendors/acme.yaml",)
    assert not diff.removed and not diff.changed


# ------------------------------------------------------------- update/rollback
def test_update_installs_and_lists(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    store = tmp_path / "store"
    result = update_from_bundle(pack, store, offline=True)
    assert result.changed
    assert result.offline
    assert result.installed_path.is_dir()
    assert (result.installed_path / "manifest.yaml").is_file()

    listed = list_data_packs(store)
    assert [item["pack_id"] for item in listed] == ["acme-pack"]
    assert listed[0]["version"] == "1.0"
    assert listed[0]["files"] == 1
    assert listed[0]["installed_at"]


def test_update_is_a_noop_when_nothing_changed(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path)
    store = tmp_path / "store"
    update_from_bundle(pack, store)
    second = update_from_bundle(pack, store)
    assert not second.changed
    assert second.backup_path is None


def test_update_keeps_a_backup_and_rollback_restores_it(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path, version="1.0")
    store = tmp_path / "store"
    update_from_bundle(pack, store)

    changed = {**_VENDOR_PROFILE, "names": {"canonical": "Acme Two", "aliases": []}}
    _write_pack(tmp_path, version="2.0", profile=changed)
    second = update_from_bundle(pack, store)
    assert second.changed
    assert second.previous_version == "1.0"
    assert second.backup_path is not None and second.backup_path.is_dir()
    assert second.diff.changed == ("vendors/acme.yaml",)

    restored = rollback_data_pack("acme-pack", store)
    assert restored.is_dir()
    manifest = yaml.safe_load((restored / "manifest.yaml").read_text(encoding="utf-8"))
    assert manifest["version"] == "1.0"
    profile = yaml.safe_load((restored / "vendors" / "acme.yaml").read_text(encoding="utf-8"))
    assert profile["names"]["canonical"] == "Acme"
    assert list_data_packs(store)[0]["version"] == "1.0"


def test_rollback_without_a_backup_fails(tmp_path: Path) -> None:
    with pytest.raises(DataPackError):
        rollback_data_pack("nothing", tmp_path / "store")


def test_update_rejects_an_invalid_bundle_without_installing(tmp_path: Path) -> None:
    pack = _write_pack(tmp_path, schema_version=99)
    store = tmp_path / "store"
    with pytest.raises(DataPackError):
        update_from_bundle(pack, store)
    assert not (store / "packs").exists()


def test_update_and_rollback_never_touch_the_network(tmp_path: Path, monkeypatch) -> None:
    _no_network(monkeypatch)
    pack = _write_pack(tmp_path, version="1.0")
    store = tmp_path / "store"
    update_from_bundle(pack, store)
    _write_pack(tmp_path, version="2.0")
    update_from_bundle(pack, store)
    rollback_data_pack("acme-pack", store)
    assert list_data_packs(store)


# ------------------------------------------------------------------------- CLI
def test_data_cli_validate_update_list_rollback(tmp_path: Path, capsys) -> None:
    from kamkatz.cli import main

    pack = _write_pack(tmp_path, version="1.0")
    store = tmp_path / "store"

    assert main(["data", "validate", str(pack)]) == 0
    assert "valid data pack" in capsys.readouterr().out

    assert main(["data", "update", str(pack), "--offline", "--store", str(store)]) == 0
    assert "installed acme-pack 1.0" in capsys.readouterr().out

    assert main(["data", "list", "--store", str(store)]) == 0
    assert "acme-pack 1.0" in capsys.readouterr().out

    _write_pack(tmp_path, version="2.0")
    assert main(["data", "update", str(pack), "--store", str(store)]) == 0

    assert main(["data", "rollback", "acme-pack", "--store", str(store)]) == 0
    assert "restored acme-pack" in capsys.readouterr().out


def test_data_cli_invalid_pack_returns_one(tmp_path: Path, capsys) -> None:
    from kamkatz.cli import main

    pack = _write_pack(tmp_path, schema_version=99)
    assert main(["data", "validate", str(pack)]) == 1
    assert "problem(s)" in capsys.readouterr().out
