"""Offline data packs: versioned vendor/catalog/template bundles.

A data pack is a directory with a ``manifest.yaml`` plus zero or more of the
``vendors/``, ``vulnerability_catalog/`` and ``templates/`` directories.  Packs
are validated with the same schema validators used for the bundled data,
installed into a local store (keeping a backup of the previous version) and can
be rolled back.

Nothing in this module touches the network: an update always comes from a
local directory, and ``offline`` is recorded rather than used to switch a
network code path on or off.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from ..fingerprint.vendor import validate_profile_file
from ..storage.io import write_private_json
from ..templates.schema import validate_template_file
from ..vuln.knowledge_base import CatalogError, VulnerabilityKnowledgeBase
from .data_signing import SIGNATURE_NAME, verify_pack

__all__ = [
    "DEFAULT_PACK_STORE",
    "MANIFEST_NAME",
    "PACK_KINDS",
    "PACK_SCHEMA_VERSION",
    "SUPPORTED_PACK_SCHEMA_VERSIONS",
    "DataPackError",
    "DataPackManifest",
    "PackDiff",
    "PackFile",
    "UpdateResult",
    "ValidationReport",
    "diff_data_packs",
    "list_data_packs",
    "rollback_data_pack",
    "update_from_bundle",
    "validate_data_pack",
]

#: Current data pack manifest schema.
PACK_SCHEMA_VERSION = 1
SUPPORTED_PACK_SCHEMA_VERSIONS: frozenset[int] = frozenset({PACK_SCHEMA_VERSION})
#: Manifest file every pack must contain.
MANIFEST_NAME = "manifest.yaml"
#: Data kinds a pack may carry; the directory name is the kind.
PACK_KINDS: tuple[str, ...] = ("vendors", "vulnerability_catalog", "templates")
#: Default local store for installed packs, backups and install records.
DEFAULT_PACK_STORE = Path(".kamkatz-data")

_YAML_SUFFIXES = (".yaml", ".yml")
_PACK_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")


class DataPackError(ValueError):
    """A data pack is malformed, unsupported, or failed to install."""


# ------------------------------------------------------------------ primitives
def _utc_now() -> str:
    return datetime.now(tz=timezone.utc).isoformat(timespec="seconds")


def _timestamp() -> str:
    return datetime.now(tz=timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _check_pack_id(pack_id: str) -> str:
    value = (pack_id or "").strip()
    if not _PACK_ID_RE.match(value):
        raise DataPackError(f"invalid pack id {pack_id!r}")
    return value


# -------------------------------------------------------------------- manifest
@dataclass(frozen=True)
class DataPackManifest:
    """Declarative identity of one data pack."""

    pack_id: str
    version: str
    schema_version: int = PACK_SCHEMA_VERSION
    description: str = ""

    @classmethod
    def from_dict(cls, data: Any, *, origin: str = "") -> DataPackManifest:
        prefix = f"{origin}: " if origin else ""
        if not isinstance(data, Mapping):
            raise DataPackError(f"{prefix}manifest must be a mapping")
        raw_schema = data.get("schema_version", PACK_SCHEMA_VERSION)
        try:
            schema_version = int(raw_schema)
        except (TypeError, ValueError) as exc:
            raise DataPackError(f"{prefix}invalid schema_version {raw_schema!r}") from exc
        if schema_version not in SUPPORTED_PACK_SCHEMA_VERSIONS:
            supported = ", ".join(str(value) for value in sorted(SUPPORTED_PACK_SCHEMA_VERSIONS))
            raise DataPackError(
                f"{prefix}unsupported schema_version {schema_version} (supported: {supported})"
            )
        pack_id = str(data.get("pack_id") or "").strip()
        if not _PACK_ID_RE.match(pack_id):
            raise DataPackError(f"{prefix}invalid pack_id {pack_id!r}")
        version = str(data.get("version") or "").strip()
        if not _VERSION_RE.match(version):
            raise DataPackError(f"{prefix}invalid version {version!r}")
        return cls(
            pack_id=pack_id,
            version=version,
            schema_version=schema_version,
            description=str(data.get("description") or "").strip(),
        )

    @classmethod
    def load(cls, path: str | Path) -> DataPackManifest:
        file = Path(path)
        try:
            text = file.read_text(encoding="utf-8")
        except OSError as exc:
            raise DataPackError(f"{file}: cannot read manifest: {exc}") from exc
        try:
            data = yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise DataPackError(f"{file}: invalid YAML: {exc}") from exc
        return cls.from_dict(data, origin=str(file))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "pack_id": self.pack_id,
            "version": self.version,
            "description": self.description,
        }


# ----------------------------------------------------------------------- files
@dataclass(frozen=True)
class PackFile:
    """One data file inside a pack, identified by its content hash."""

    path: str
    kind: str
    sha256: str
    size: int

    def to_dict(self) -> dict[str, Any]:
        return {"path": self.path, "kind": self.kind, "sha256": self.sha256, "size": self.size}


def _scan_pack(root: Path) -> tuple[list[PackFile], list[str]]:
    """Inventory every file in a pack; symlinks are rejected, never followed."""
    files: list[PackFile] = []
    problems: list[str] = []
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root)
        if relative.as_posix() in (MANIFEST_NAME, SIGNATURE_NAME) or path.is_dir():
            continue
        if path.is_symlink():
            problems.append(f"{relative.as_posix()}: symbolic links are not allowed in a data pack")
            continue
        if not path.is_file():
            continue
        kind = relative.parts[0] if relative.parts[0] in PACK_KINDS else "other"
        files.append(
            PackFile(
                path=relative.as_posix(),
                kind=kind,
                sha256=_sha256_file(path),
                size=path.stat().st_size,
            )
        )
    return files, problems


# ------------------------------------------------------------------ validation
@dataclass
class ValidationReport:
    """Result of validating one pack directory."""

    path: Path
    manifest: DataPackManifest | None = None
    files: list[PackFile] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def valid(self) -> bool:
        return self.manifest is not None and not self.errors

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": str(self.path),
            "valid": self.valid,
            "manifest": self.manifest.to_dict() if self.manifest else None,
            "files": [item.to_dict() for item in self.files],
            "errors": list(self.errors),
            "warnings": list(self.warnings),
        }


def _validate_file(item: PackFile, full: Path, report: ValidationReport) -> None:
    suffix = full.suffix.lower()
    if item.kind == "other":
        report.warnings.append(
            f"{item.path}: not part of a known data kind ({', '.join(PACK_KINDS)})"
        )
        return
    if suffix not in _YAML_SUFFIXES:
        report.warnings.append(f"{item.path}: ignored, {item.kind} documents are YAML")
        return
    if item.kind == "vendors":
        report.errors.extend(f"{item.path}: {problem}" for problem in validate_profile_file(full))
    elif item.kind == "vulnerability_catalog":
        try:
            VulnerabilityKnowledgeBase().load_yaml(full)
        except CatalogError as exc:
            report.errors.append(str(exc))
    elif item.kind == "templates":
        report.errors.extend(f"{item.path}: {problem}" for problem in validate_template_file(full))


def validate_data_pack(path: str | Path, hmac_key: str | bytes | None = None) -> ValidationReport:
    """Validate a local pack directory without reading anything else.

    Checks the manifest schema version, that every data file is inside one of
    the known kinds, and runs the bundled-data validators for vendor profiles,
    the vulnerability catalog and the template grammar.  Symlinks are rejected.

    When ``hmac_key`` is supplied the pack's HMAC signature is verified too
    (a missing or invalid signature is an error); without a key a signed pack
    is only warned about, never silently trusted.
    """
    target = Path(path)
    report = ValidationReport(path=target)
    if not target.exists():
        report.errors.append(f"{target}: path does not exist")
        return report
    if not target.is_dir():
        report.errors.append(f"{target}: a data pack must be a directory")
        return report
    manifest_path = target / MANIFEST_NAME
    if manifest_path.is_symlink():
        report.errors.append(f"{manifest_path}: the manifest must be a regular file, not a symlink")
        return report
    if not manifest_path.is_file():
        report.errors.append(f"{manifest_path}: manifest is missing")
        return report
    try:
        report.manifest = DataPackManifest.load(manifest_path)
    except DataPackError as exc:
        report.errors.append(str(exc))
        return report
    files, problems = _scan_pack(target)
    report.files = files
    report.errors.extend(problems)
    for item in files:
        _validate_file(item, target / item.path, report)
    if not files:
        report.warnings.append("the pack contains no data files")
    signature_path = target / SIGNATURE_NAME
    if hmac_key is not None:
        if not signature_path.is_file():
            report.errors.append(f"{signature_path}: signature is missing (an HMAC key was supplied)")
        elif not verify_pack(target, hmac_key=hmac_key):
            report.errors.append(f"{target}: data pack signature verification failed")
    elif signature_path.is_file():
        report.warnings.append(
            "the pack is signed but no HMAC key was supplied; the signature was not verified"
        )
    return report


# ------------------------------------------------------------------------ diff
@dataclass(frozen=True)
class PackDiff:
    """File-level difference between an installed pack and an incoming one."""

    added: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()
    changed: tuple[str, ...] = ()
    unchanged: int = 0

    @property
    def has_changes(self) -> bool:
        return bool(self.added or self.removed or self.changed)

    def summary(self) -> str:
        return (
            f"+{len(self.added)} added, -{len(self.removed)} removed, "
            f"~{len(self.changed)} changed, {self.unchanged} unchanged"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "added": list(self.added),
            "removed": list(self.removed),
            "changed": list(self.changed),
            "unchanged": self.unchanged,
        }


def _file_hashes(root: Path | None) -> dict[str, str]:
    if root is None or not root.is_dir():
        return {}
    files, _problems = _scan_pack(root)
    return {item.path: item.sha256 for item in files}


def diff_data_packs(
    current: str | Path | None, incoming: str | Path
) -> PackDiff:
    """Compare an installed pack directory (or ``None``) with an incoming one."""
    before = _file_hashes(Path(current) if current is not None else None)
    after = _file_hashes(Path(incoming))
    common = set(before) & set(after)
    changed = tuple(sorted(name for name in common if before[name] != after[name]))
    return PackDiff(
        added=tuple(sorted(set(after) - set(before))),
        removed=tuple(sorted(set(before) - set(after))),
        changed=changed,
        unchanged=len(common) - len(changed),
    )


# -------------------------------------------------------------------- install
@dataclass(frozen=True)
class UpdateResult:
    """Outcome of installing one pack from a local bundle."""

    pack_id: str
    version: str
    previous_version: str
    changed: bool
    diff: PackDiff
    installed_path: Path
    backup_path: Path | None
    offline: bool
    installed_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "pack_id": self.pack_id,
            "version": self.version,
            "previous_version": self.previous_version,
            "changed": self.changed,
            "diff": self.diff.to_dict(),
            "installed_path": str(self.installed_path),
            "backup_path": None if self.backup_path is None else str(self.backup_path),
            "offline": self.offline,
            "installed_at": self.installed_at,
        }


def _record_path(store: Path, pack_id: str) -> Path:
    return store / "records" / f"{pack_id}.json"


def _read_record(store: Path, pack_id: str) -> dict[str, Any]:
    try:
        data = json.loads(_record_path(store, pack_id).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def update_from_bundle(
    bundle_path: str | Path,
    store: str | Path | None = None,
    *,
    offline: bool = True,
    require_signed: bool = False,
    hmac_key: str | bytes | None = None,
) -> UpdateResult:
    """Install or update one pack from a local bundle directory.

    The bundle is validated first, the change is diffed against the installed
    version, and the previous install is moved to a timestamped backup before
    the new one is swapped in.  A failure during the swap restores the backup.
    ``offline`` is recorded in the install record; there is no network code
    path for it to enable or disable.

    When ``hmac_key`` is supplied the bundle's HMAC signature must verify.
    ``require_signed`` additionally refuses a bundle that is not signed with
    the supplied key.
    """
    if require_signed and hmac_key is None:
        raise DataPackError(
            "require_signed needs an HMAC key: data packs are signed with a shared secret"
        )
    store_path = Path(store) if store is not None else DEFAULT_PACK_STORE
    bundle = Path(bundle_path)
    report = validate_data_pack(bundle, hmac_key=hmac_key)
    if report.manifest is None or not report.valid:
        problems = "; ".join(report.errors) or "unknown problem"
        raise DataPackError(f"{bundle}: invalid data pack: {problems}")
    if require_signed and not verify_pack(bundle, hmac_key=hmac_key):
        raise DataPackError(f"{bundle}: a signed data pack is required but the signature did not verify")
    manifest = report.manifest
    installed = store_path / "packs" / manifest.pack_id
    previous_version = str(_read_record(store_path, manifest.pack_id).get("version") or "")
    diff = diff_data_packs(installed if installed.is_dir() else None, bundle)
    installed_at = _utc_now()
    if installed.is_dir() and not diff.has_changes and previous_version == manifest.version:
        return UpdateResult(
            pack_id=manifest.pack_id,
            version=manifest.version,
            previous_version=previous_version,
            changed=False,
            diff=diff,
            installed_path=installed,
            backup_path=None,
            offline=offline,
            installed_at=installed_at,
        )

    staging = store_path / "staging" / manifest.pack_id
    backup: Path | None = None
    try:
        if staging.exists():
            shutil.rmtree(staging)
        staging.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(bundle, staging)
        if installed.exists():
            backups = store_path / "backups" / manifest.pack_id
            backups.mkdir(parents=True, exist_ok=True)
            backup = backups / f"{_timestamp()}-{previous_version or 'unknown'}"
            shutil.move(str(installed), str(backup))
        installed.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(staging), str(installed))
    except BaseException:
        # Restore the previous install before propagating the failure.
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
        if installed.exists():
            shutil.rmtree(installed, ignore_errors=True)
        if backup is not None and backup.exists():
            shutil.move(str(backup), str(installed))
        raise

    write_private_json(
        _record_path(store_path, manifest.pack_id),
        {
            "pack_id": manifest.pack_id,
            "version": manifest.version,
            "schema_version": manifest.schema_version,
            "description": manifest.description,
            "source": str(bundle.resolve()),
            "installed_at": installed_at,
            "offline": offline,
            "files": len(report.files),
            "diff": diff.to_dict(),
        },
    )
    return UpdateResult(
        pack_id=manifest.pack_id,
        version=manifest.version,
        previous_version=previous_version,
        changed=True,
        diff=diff,
        installed_path=installed,
        backup_path=backup,
        offline=offline,
        installed_at=installed_at,
    )


def rollback_data_pack(
    pack_id: str, store: str | Path | None = None
) -> Path:
    """Restore the most recent backup of ``pack_id`` and return the pack path."""
    store_path = Path(store) if store is not None else DEFAULT_PACK_STORE
    value = _check_pack_id(pack_id)
    backups_dir = store_path / "backups" / value
    backups = (
        sorted(path for path in backups_dir.iterdir() if path.is_dir())
        if backups_dir.is_dir()
        else []
    )
    if not backups:
        raise DataPackError(f"{value}: no backup to roll back to")
    latest = backups[-1]
    installed = store_path / "packs" / value
    if installed.exists():
        shutil.rmtree(installed)
    installed.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(latest), str(installed))
    try:
        manifest = DataPackManifest.load(installed / MANIFEST_NAME)
        version = manifest.version
    except DataPackError:
        version = "unknown"
    write_private_json(
        _record_path(store_path, value),
        {
            "pack_id": value,
            "version": version,
            "installed_at": _utc_now(),
            "source": "rollback",
            "offline": True,
            "rolled_back_from": str(latest),
        },
    )
    return installed


def list_data_packs(store: str | Path | None = None) -> list[dict[str, Any]]:
    """Summarize every pack installed in the local store, sorted by id."""
    store_path = Path(store) if store is not None else DEFAULT_PACK_STORE
    packs_dir = store_path / "packs"
    if not packs_dir.is_dir():
        return []
    result: list[dict[str, Any]] = []
    for directory in sorted(path for path in packs_dir.iterdir() if path.is_dir()):
        record = _read_record(store_path, directory.name)
        try:
            manifest = DataPackManifest.load(directory / MANIFEST_NAME)
        except DataPackError:
            manifest = None
        files, _problems = _scan_pack(directory)
        result.append(
            {
                "pack_id": directory.name,
                "version": manifest.version if manifest else str(record.get("version") or "unknown"),
                "schema_version": (
                    manifest.schema_version if manifest else record.get("schema_version")
                ),
                "installed_at": str(record.get("installed_at") or ""),
                "source": str(record.get("source") or ""),
                "path": str(directory),
                "files": len(files),
            }
        )
    return result
