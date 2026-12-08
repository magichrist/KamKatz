"""Unit tests for verified backup/restore of KamKatz data directories.

Code behavior only: temporary directories, no network, no subprocesses.
"""

from __future__ import annotations

import hashlib
import json
import zipfile
from pathlib import Path

import pytest

from kamkatz.storage.backup import (
    BACKUP_FORMAT,
    BACKUP_MANIFEST,
    BACKUP_SCHEMA_VERSION,
    BackupError,
    BackupIntegrityError,
    backup_directory,
    restore_backup,
)
from kamkatz.storage.database import RunRecord, RunStore


def _run_store(root: Path) -> RunStore:
    return RunStore(root)


def _write_manifest_entry(archive_path: Path, member: str, data: bytes) -> None:
    """Rewrite ``member`` inside an existing archive, keeping the manifest stale."""
    with zipfile.ZipFile(archive_path) as source:
        items = {info.filename: source.read(info.filename) for info in source.infolist()}
    items[member] = data
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as target:
        for name, payload in items.items():
            target.writestr(name, payload)


def test_backup_and_restore_preserve_run_store_data(tmp_path: Path) -> None:
    source = tmp_path / "runs"
    store = _run_store(source)
    store.create(RunRecord(run_id="run-1", started_at="2026-01-01T00:00:00Z"))
    store.finalize("run-1", {"status": "completed", "findings_summary": {"total": 3}})
    archive = backup_directory(source, tmp_path / "backup.zip")
    assert archive.is_file()

    # mutate the source after the backup: the backup must not follow it
    store.create(RunRecord(run_id="run-2", started_at="2026-01-02T00:00:00Z"))

    restored = tmp_path / "restored"
    restore_backup(archive, restored)
    reopened = _run_store(restored)
    assert reopened.get("run-1").status == "completed"
    assert reopened.get("run-1").findings_summary == {"total": 3}
    assert reopened.is_finalized("run-1")
    assert reopened.get("run-2") is None


def test_backup_manifest_records_hashes(tmp_path: Path) -> None:
    source = tmp_path / "data"
    (source / "nested").mkdir(parents=True)
    (source / "nested" / "record.json").write_text('{"a": 1}', encoding="utf-8")
    archive = backup_directory(source, tmp_path / "backup.zip")
    with zipfile.ZipFile(archive) as handle:
        manifest = json.loads(handle.read(BACKUP_MANIFEST))
    assert manifest["format"] == BACKUP_FORMAT
    assert manifest["schema_version"] == BACKUP_SCHEMA_VERSION
    entry = manifest["entries"][0]
    assert entry["path"] == "nested/record.json"
    assert len(entry["sha256"]) == 64


def test_backup_requires_a_directory(tmp_path: Path) -> None:
    with pytest.raises(BackupError, match="not a directory"):
        backup_directory(tmp_path / "missing", tmp_path / "backup.zip")


def test_restore_detects_tampering(tmp_path: Path) -> None:
    source = tmp_path / "data"
    source.mkdir()
    (source / "record.json").write_text("original", encoding="utf-8")
    archive = backup_directory(source, tmp_path / "backup.zip")
    _write_manifest_entry(archive, "record.json", b"tampered")
    with pytest.raises(BackupIntegrityError, match="manifest hash"):
        restore_backup(archive, tmp_path / "restored")
    assert not (tmp_path / "restored" / "record.json").exists()


def test_restore_rejects_path_traversal(tmp_path: Path) -> None:
    archive = tmp_path / "evil.zip"
    payload = b"owned"
    manifest = {
        "format": BACKUP_FORMAT,
        "schema_version": BACKUP_SCHEMA_VERSION,
        "entries": [{"path": "../escape.txt", "sha256": hashlib.sha256(payload).hexdigest()}],
    }
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("../escape.txt", payload)
        handle.writestr(BACKUP_MANIFEST, json.dumps(manifest))
    with pytest.raises(BackupError, match="traversal"):
        restore_backup(archive, tmp_path / "restored")
    assert not (tmp_path / "escape.txt").exists()


def test_restore_rejects_a_newer_backup_schema(tmp_path: Path) -> None:
    archive = tmp_path / "future.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr(
            BACKUP_MANIFEST,
            json.dumps({"format": BACKUP_FORMAT, "schema_version": 99, "entries": []}),
        )
    with pytest.raises(BackupError, match="newer"):
        restore_backup(archive, tmp_path / "restored")


def test_restore_rejects_a_missing_manifest(tmp_path: Path) -> None:
    archive = tmp_path / "plain.zip"
    with zipfile.ZipFile(archive, "w") as handle:
        handle.writestr("file.txt", "hello")
    with pytest.raises(BackupError, match="manifest is missing"):
        restore_backup(archive, tmp_path / "restored")
