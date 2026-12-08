"""Verified backup and restore for KamKatz data directories.

Engagement data (run journals, evidence stores, asset history, suppression
registries) is small but precious.  A backup is a ZIP archive with an embedded
manifest of ``relative path -> SHA-256``; restoring verifies every entry against
that manifest before a single byte is written, and refuses absolute paths,
``..`` segments and symlink-like entries so a hostile archive can never write
outside the destination.

The helpers work on any directory, so the same code protects the JSON run store
and the content-addressed evidence store.
"""

from __future__ import annotations

import hashlib
import json
import os
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from .io import is_safe_relative_path

__all__ = [
    "BACKUP_FORMAT",
    "BACKUP_MANIFEST",
    "BACKUP_SCHEMA_VERSION",
    "BackupError",
    "BackupIntegrityError",
    "backup_directory",
    "restore_backup",
]

BACKUP_FORMAT = "kamkatz-backup"
BACKUP_MANIFEST = "_backup_manifest.json"
#: Version of the backup archive layout implemented here.
BACKUP_SCHEMA_VERSION = 1
SUPPORTED_BACKUP_VERSIONS: frozenset[int] = frozenset({BACKUP_SCHEMA_VERSION})
_CHUNK = 1024 * 1024


class BackupError(ValueError):
    """A backup or restore request is invalid or the archive is malformed."""


class BackupIntegrityError(BackupError):
    """An archive entry does not match the digest recorded in its manifest."""


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _member_name(name: str) -> str:
    """Normalize and validate one archive member name."""
    text = name.replace("\\", "/")
    if not text or text.startswith("/") or not is_safe_relative_path(text):
        raise BackupError(f"unsafe archive entry {name!r}: path traversal is rejected")
    if text.split("/")[-1] in ("", ".", ".."):
        raise BackupError(f"unsafe archive entry {name!r}")
    return text


def backup_directory(source: str | Path, target: str | Path) -> Path:
    """Write a verified backup of ``source`` to ``target`` and return the path.

    Symlinks are skipped (following them could copy data from outside the
    store), and every regular file is hashed into the embedded manifest.
    """
    source_path = Path(source)
    if not source_path.is_dir():
        raise BackupError(f"{source_path}: not a directory")
    target_path = Path(target)
    target_path.parent.mkdir(parents=True, exist_ok=True)
    entries: list[dict[str, object]] = []
    with zipfile.ZipFile(target_path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(source_path.rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            relative = path.relative_to(source_path).as_posix()
            archive.write(path, relative)
            entries.append(
                {"path": relative, "sha256": _sha256_file(path), "size": path.stat().st_size}
            )
        manifest = {
            "format": BACKUP_FORMAT,
            "schema_version": BACKUP_SCHEMA_VERSION,
            "created_at": _utc_now(),
            "source": source_path.name,
            "entries": entries,
        }
        archive.writestr(
            BACKUP_MANIFEST,
            json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        )
    if os.name == "posix":
        os.chmod(target_path, 0o600)
    return target_path


def _load_manifest(archive: zipfile.ZipFile) -> dict[str, object]:
    try:
        raw = archive.read(BACKUP_MANIFEST)
    except KeyError as exc:
        raise BackupError("not a KamKatz backup: manifest is missing") from exc
    try:
        manifest = json.loads(raw)
    except ValueError as exc:
        raise BackupError(f"backup manifest is not valid JSON: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("format") != BACKUP_FORMAT:
        raise BackupError("not a KamKatz backup: wrong format marker")
    version = int(manifest.get("schema_version", 1))
    if version > BACKUP_SCHEMA_VERSION:
        raise BackupError(
            f"backup schema_version {version} is newer than this build supports "
            f"({BACKUP_SCHEMA_VERSION}); upgrade KamKatz to restore it"
        )
    if version not in SUPPORTED_BACKUP_VERSIONS:
        raise BackupError(f"unsupported backup schema_version {version}")
    return manifest


def restore_backup(archive_path: str | Path, target: str | Path) -> Path:
    """Restore a backup into ``target`` after verifying every entry.

    All member names and digests are checked *before* extraction, so a corrupt
    or tampered archive leaves the destination untouched.
    """
    archive_path = Path(archive_path)
    target_path = Path(target)
    if not zipfile.is_zipfile(archive_path):
        raise BackupError(f"{archive_path}: not a ZIP archive")
    with zipfile.ZipFile(archive_path) as archive:
        manifest = _load_manifest(archive)
        entries = manifest.get("entries")
        if not isinstance(entries, list):
            raise BackupError("backup manifest entries must be a list")
        expected: dict[str, dict[str, object]] = {}
        for entry in entries:
            if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
                raise BackupError("backup manifest entries must be mappings with a path")
            expected[_member_name(entry["path"])] = entry
        names = [info.filename for info in archive.infolist() if info.filename != BACKUP_MANIFEST]
        for name in names:
            normalized = _member_name(name)
            if normalized not in expected:
                raise BackupError(f"archive entry {name!r} is not listed in the manifest")
        # Verify content in memory before touching the destination.
        verified: dict[str, bytes] = {}
        for name in names:
            normalized = _member_name(name)
            data = archive.read(name)
            entry = expected[normalized]
            if hashlib.sha256(data).hexdigest() != str(entry.get("sha256") or ""):
                raise BackupIntegrityError(f"archive entry {name!r} does not match its manifest hash")
            verified[normalized] = data
    target_path.mkdir(parents=True, exist_ok=True)
    root = target_path.resolve()
    for relative, data in sorted(verified.items()):
        destination = (target_path / relative).resolve()
        if destination != root and root not in destination.parents:
            raise BackupError(f"archive entry {relative!r} escapes the restore directory")
        destination.parent.mkdir(parents=True, exist_ok=True)
        with open(destination, "wb") as handle:
            handle.write(data)
        if os.name == "posix":
            os.chmod(destination, 0o600)
    return target_path
