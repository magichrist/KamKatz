"""Deterministic firmware-to-firmware comparison (v3 plan 06 §9).

Two :class:`FirmwareSnapshot` objects are compared field by field and the
result is a :class:`FirmwareDiff`: file additions/removals/changes, binary
hashes, component and SBOM version deltas, service/endpoint/configuration
changes, certificate and key changes, security findings that were introduced,
fixed or are still present, plus rootfs and kernel changes.

The comparison never touches the firmware files themselves - a snapshot is
read-only evidence - and both sides keep their original SHA-256 so the diff
stays linked to the artifacts it was derived from.  Output ordering is fully
deterministic (everything is sorted), and no timestamp is embedded, so two runs
over the same snapshots produce the same document.

A diff also says *how* the two sides relate.  Only a comparison between the
same model and the same hardware revision is treated as a proper revision
diff; a cross-model comparison is explicitly marked informational, because
file and component differences between different products do not mean a
vendor changed anything.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ._paths import read_head, walk_files
from .artifacts import FirmwareArtifact, inspect_artifact, sniff_file_type
from .filesystem import DEFAULT_MAX_FILES, analyze_rootfs
from .sbom import SBOMComponent, generate_sbom

__all__ = [
    "COMPARISON_CROSS_MODEL",
    "COMPARISON_SAME_MODEL",
    "COMPARISON_UNKNOWN_MODEL",
    "ComponentChange",
    "FileChange",
    "FindingRef",
    "FirmwareComponent",
    "FirmwareDiff",
    "FirmwareFile",
    "FirmwareIdentity",
    "FirmwareSnapshot",
    "compare_identities",
    "diff_firmware",
    "snapshot_from_firmware",
    "snapshot_from_rootfs",
]

#: Both sides name the same model and hardware revision.
COMPARISON_SAME_MODEL = "same-model"
#: The sides name different models (or different hardware revisions).
COMPARISON_CROSS_MODEL = "cross-model"
#: At least one side has no model identity, so no relationship can be proven.
COMPARISON_UNKNOWN_MODEL = "unknown-model"

_HASH_CHUNK = 1024 * 1024
_HEAD_BYTES = 4096


# --------------------------------------------------------------- value objects
@dataclass(frozen=True, slots=True)
class FirmwareIdentity:
    """Who a firmware snapshot claims to be, plus the hash it came from.

    ``vendor``/``model``/``hardware_revision`` are the fields used to decide
    whether a comparison is a same-model revision diff or an informational
    cross-model diff.  ``sha256`` is the original artifact hash and is carried
    through to every derived diff for lineage.
    """

    vendor: str = ""
    model: str = ""
    hardware_revision: str = ""
    version: str = ""
    sha256: str = ""
    artifact_id: str = ""

    @classmethod
    def from_artifact(cls, artifact: FirmwareArtifact) -> FirmwareIdentity:
        return cls(
            vendor=artifact.claimed_vendor or artifact.vendor_hint,
            model=artifact.claimed_model or artifact.model_hint,
            version=artifact.claimed_version or artifact.version_hint,
            sha256=artifact.sha256,
            artifact_id=artifact.artifact_id,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "vendor": self.vendor,
            "model": self.model,
            "hardware_revision": self.hardware_revision,
            "version": self.version,
            "sha256": self.sha256,
            "artifact_id": self.artifact_id,
        }


@dataclass(frozen=True, slots=True)
class FirmwareFile:
    """One file in a firmware tree with its content hash and metadata."""

    path: str
    sha256: str = ""
    size: int = 0
    file_type: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "sha256": self.sha256,
            "size": self.size,
            "file_type": self.file_type,
        }


@dataclass(frozen=True, slots=True)
class FirmwareComponent:
    """A named component and version, as claimed by SBOM or inventory evidence."""

    name: str
    version: str = ""
    source: str = ""
    evidence_path: str = ""

    @classmethod
    def from_sbom(cls, component: SBOMComponent) -> FirmwareComponent:
        return cls(
            name=component.name,
            version=component.version,
            source=component.detection_method or component.source,
            evidence_path=component.evidence_path,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "source": self.source,
            "evidence_path": self.evidence_path,
        }


@dataclass(frozen=True, slots=True)
class FindingRef:
    """A security finding summarised for diffing.

    The :attr:`signature` deliberately excludes the firmware hash: the same
    issue in two builds must match as "persisting" even though
    ``SecurityFinding.finding_id`` differs because it hashes the artifact too.
    """

    category: str
    path: str
    title: str = ""
    line: int = 0
    severity: str = ""
    finding_id: str = ""

    @property
    def signature(self) -> str:
        return "\x00".join((self.category, self.path, str(self.line), self.title))

    @classmethod
    def from_security_finding(cls, finding: Any) -> FindingRef:
        return cls(
            category=str(getattr(finding, "category", "")),
            path=str(getattr(finding, "path", "")),
            title=str(getattr(finding, "title", "")),
            line=int(getattr(finding, "line", 0) or 0),
            severity=str(getattr(finding, "confidence", "")),
            finding_id=str(getattr(finding, "finding_id", "")),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "signature": self.signature,
            "category": self.category,
            "path": self.path,
            "line": self.line,
            "title": self.title,
            "severity": self.severity,
        }


@dataclass(frozen=True, slots=True)
class FirmwareSnapshot:
    """Everything one side of a diff contributes, in a deterministic shape."""

    identity: FirmwareIdentity = field(default_factory=FirmwareIdentity)
    files: tuple[FirmwareFile, ...] = ()
    binaries: tuple[FirmwareFile, ...] = ()
    components: tuple[FirmwareComponent, ...] = ()
    sbom: tuple[FirmwareComponent, ...] = ()
    services: tuple[str, ...] = ()
    config_files: tuple[str, ...] = ()
    certificates: tuple[str, ...] = ()
    private_keys: tuple[str, ...] = ()
    endpoints: tuple[str, ...] = ()
    findings: tuple[FindingRef, ...] = ()
    rootfs_type: str = ""
    kernel_version: str = ""
    limitations: tuple[str, ...] = ()

    def file_map(self) -> dict[str, FirmwareFile]:
        return {entry.path: entry for entry in self.files}

    def binary_map(self) -> dict[str, FirmwareFile]:
        merged: dict[str, FirmwareFile] = {}
        for entry in self.files:
            if entry.file_type == "ELF binary":
                merged[entry.path] = entry
        for entry in self.binaries:
            merged[entry.path] = entry
        return merged


@dataclass(frozen=True, slots=True)
class FileChange:
    """A path present on both sides whose content hash changed."""

    path: str
    old_sha256: str
    new_sha256: str
    old_size: int = 0
    new_size: int = 0
    file_type: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "old_sha256": self.old_sha256,
            "new_sha256": self.new_sha256,
            "old_size": self.old_size,
            "new_size": self.new_size,
            "file_type": self.file_type,
        }


@dataclass(frozen=True, slots=True)
class ComponentChange:
    """A component whose known version set changed between the two sides."""

    name: str
    old_versions: tuple[str, ...] = ()
    new_versions: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "old_versions": list(self.old_versions),
            "new_versions": list(self.new_versions),
        }


# ---------------------------------------------------------------------- result
@dataclass(frozen=True, slots=True)
class FirmwareDiff:
    """Structured, deterministic delta between two firmware snapshots."""

    old: FirmwareIdentity = field(default_factory=FirmwareIdentity)
    new: FirmwareIdentity = field(default_factory=FirmwareIdentity)
    comparison: str = COMPARISON_UNKNOWN_MODEL
    informational: bool = True
    hardware_revision_verified: bool = False
    comparison_note: str = ""

    files_added: tuple[FirmwareFile, ...] = ()
    files_removed: tuple[FirmwareFile, ...] = ()
    files_changed: tuple[FileChange, ...] = ()

    binaries_added: tuple[FirmwareFile, ...] = ()
    binaries_removed: tuple[FirmwareFile, ...] = ()
    binaries_changed: tuple[FileChange, ...] = ()

    components_added: tuple[FirmwareComponent, ...] = ()
    components_removed: tuple[FirmwareComponent, ...] = ()
    components_changed: tuple[ComponentChange, ...] = ()

    sbom_added: tuple[FirmwareComponent, ...] = ()
    sbom_removed: tuple[FirmwareComponent, ...] = ()
    sbom_changed: tuple[ComponentChange, ...] = ()

    services_added: tuple[str, ...] = ()
    services_removed: tuple[str, ...] = ()
    endpoints_added: tuple[str, ...] = ()
    endpoints_removed: tuple[str, ...] = ()

    config_added: tuple[str, ...] = ()
    config_removed: tuple[str, ...] = ()
    config_changed: tuple[FileChange, ...] = ()
    certificates_added: tuple[str, ...] = ()
    certificates_removed: tuple[str, ...] = ()
    private_keys_added: tuple[str, ...] = ()
    private_keys_removed: tuple[str, ...] = ()

    findings_introduced: tuple[FindingRef, ...] = ()
    findings_fixed: tuple[FindingRef, ...] = ()
    findings_persisting: tuple[FindingRef, ...] = ()

    rootfs_change: str = ""
    kernel_change: str = ""
    limitations: tuple[str, ...] = ()

    def summary(self) -> dict[str, int]:
        return {
            "files_added": len(self.files_added),
            "files_removed": len(self.files_removed),
            "files_changed": len(self.files_changed),
            "binaries_added": len(self.binaries_added),
            "binaries_removed": len(self.binaries_removed),
            "binaries_changed": len(self.binaries_changed),
            "components_added": len(self.components_added),
            "components_removed": len(self.components_removed),
            "components_changed": len(self.components_changed),
            "sbom_added": len(self.sbom_added),
            "sbom_removed": len(self.sbom_removed),
            "sbom_changed": len(self.sbom_changed),
            "services_added": len(self.services_added),
            "services_removed": len(self.services_removed),
            "endpoints_added": len(self.endpoints_added),
            "endpoints_removed": len(self.endpoints_removed),
            "config_added": len(self.config_added),
            "config_removed": len(self.config_removed),
            "config_changed": len(self.config_changed),
            "certificates_added": len(self.certificates_added),
            "certificates_removed": len(self.certificates_removed),
            "private_keys_added": len(self.private_keys_added),
            "private_keys_removed": len(self.private_keys_removed),
            "findings_introduced": len(self.findings_introduced),
            "findings_fixed": len(self.findings_fixed),
            "findings_persisting": len(self.findings_persisting),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "old": self.old.to_dict(),
            "new": self.new.to_dict(),
            "comparison": self.comparison,
            "informational": self.informational,
            "hardware_revision_verified": self.hardware_revision_verified,
            "comparison_note": self.comparison_note,
            "files": {
                "added": [item.to_dict() for item in self.files_added],
                "removed": [item.to_dict() for item in self.files_removed],
                "changed": [item.to_dict() for item in self.files_changed],
            },
            "binaries": {
                "added": [item.to_dict() for item in self.binaries_added],
                "removed": [item.to_dict() for item in self.binaries_removed],
                "changed": [item.to_dict() for item in self.binaries_changed],
            },
            "components": {
                "added": [item.to_dict() for item in self.components_added],
                "removed": [item.to_dict() for item in self.components_removed],
                "changed": [item.to_dict() for item in self.components_changed],
            },
            "sbom": {
                "added": [item.to_dict() for item in self.sbom_added],
                "removed": [item.to_dict() for item in self.sbom_removed],
                "changed": [item.to_dict() for item in self.sbom_changed],
            },
            "services": {
                "added": list(self.services_added),
                "removed": list(self.services_removed),
            },
            "endpoints": {
                "added": list(self.endpoints_added),
                "removed": list(self.endpoints_removed),
            },
            "config": {
                "added": list(self.config_added),
                "removed": list(self.config_removed),
                "changed": [item.to_dict() for item in self.config_changed],
            },
            "certificates": {
                "added": list(self.certificates_added),
                "removed": list(self.certificates_removed),
            },
            "private_keys": {
                "added": list(self.private_keys_added),
                "removed": list(self.private_keys_removed),
            },
            "findings": {
                "introduced": [item.to_dict() for item in self.findings_introduced],
                "fixed": [item.to_dict() for item in self.findings_fixed],
                "persisting": [item.to_dict() for item in self.findings_persisting],
            },
            "rootfs_change": self.rootfs_change,
            "kernel_change": self.kernel_change,
            "summary": self.summary(),
            "limitations": list(self.limitations),
        }


# ------------------------------------------------------------------ comparison
def _norm(value: str) -> str:
    return " ".join(str(value or "").split()).casefold()


def compare_identities(
    old: FirmwareIdentity, new: FirmwareIdentity
) -> tuple[str, bool, bool, str]:
    """Classify the relationship between two firmware identities.

    Returns ``(comparison, informational, hardware_revision_verified, note)``.
    A cross-model diff (different model, or same model with a different
    hardware revision) is informational: differences across products do not
    describe a vendor revision.  When a model is missing the relationship is
    unknown and equally informational.
    """
    old_model, new_model = _norm(old.model), _norm(new.model)
    old_vendor, new_vendor = _norm(old.vendor), _norm(new.vendor)
    old_hw, new_hw = _norm(old.hardware_revision), _norm(new.hardware_revision)

    if not old_model or not new_model:
        return (
            COMPARISON_UNKNOWN_MODEL,
            True,
            False,
            "model identity is missing on at least one side; treat this diff as informational",
        )
    if old_model != new_model:
        return (
            COMPARISON_CROSS_MODEL,
            True,
            False,
            "the two sides are different models; a cross-model comparison is informational only",
        )
    if old_vendor and new_vendor and old_vendor != new_vendor:
        return (
            COMPARISON_CROSS_MODEL,
            True,
            False,
            "the model name matches but the vendors differ; treat this diff as informational",
        )
    if old_hw and new_hw and old_hw != new_hw:
        return (
            COMPARISON_CROSS_MODEL,
            True,
            False,
            "the model matches but the hardware revisions differ; treat this diff as informational",
        )
    if old_hw and new_hw:
        return (COMPARISON_SAME_MODEL, False, True, "same model and hardware revision")
    return (
        COMPARISON_SAME_MODEL,
        False,
        False,
        "same model, but the hardware revision is not known on both sides; "
        "revision identity is not proven",
    )


def _sorted_unique(values: Any) -> tuple[str, ...]:
    return tuple(sorted({str(value) for value in values if str(value)}))


def _component_versions(entries: tuple[FirmwareComponent, ...]) -> dict[str, tuple[str, ...]]:
    grouped: dict[str, set[str]] = {}
    for entry in entries:
        name = entry.name.strip()
        if not name:
            continue
        grouped.setdefault(name, set())
        if entry.version:
            grouped[name].add(entry.version)
    return {name: tuple(sorted(versions)) for name, versions in grouped.items()}


def _component_delta(
    old_entries: tuple[FirmwareComponent, ...], new_entries: tuple[FirmwareComponent, ...]
) -> tuple[tuple[FirmwareComponent, ...], tuple[FirmwareComponent, ...], tuple[ComponentChange, ...]]:
    old_map = _component_versions(old_entries)
    new_map = _component_versions(new_entries)
    old_names, new_names = set(old_map), set(new_map)
    added = tuple(
        sorted((entry for entry in new_entries if entry.name in new_names - old_names),
               key=lambda item: (item.name, item.version, item.source, item.evidence_path))
    )
    removed = tuple(
        sorted((entry for entry in old_entries if entry.name in old_names - new_names),
               key=lambda item: (item.name, item.version, item.source, item.evidence_path))
    )
    changed = tuple(
        ComponentChange(name, old_map[name], new_map[name])
        for name in sorted(old_names & new_names)
        if old_map[name] != new_map[name]
    )
    return added, removed, changed


def _file_delta(
    old_files: dict[str, FirmwareFile], new_files: dict[str, FirmwareFile]
) -> tuple[tuple[FirmwareFile, ...], tuple[FirmwareFile, ...], tuple[FileChange, ...]]:
    old_paths, new_paths = set(old_files), set(new_files)
    added = tuple(new_files[path] for path in sorted(new_paths - old_paths))
    removed = tuple(old_files[path] for path in sorted(old_paths - new_paths))
    changed = tuple(
        FileChange(
            path=path,
            old_sha256=old_files[path].sha256,
            new_sha256=new_files[path].sha256,
            old_size=old_files[path].size,
            new_size=new_files[path].size,
            file_type=new_files[path].file_type or old_files[path].file_type,
        )
        for path in sorted(old_paths & new_paths)
        if old_files[path].sha256 != new_files[path].sha256
    )
    return added, removed, changed


def _config_delta(
    old: FirmwareSnapshot, new: FirmwareSnapshot
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[FileChange, ...]]:
    old_files, new_files = old.file_map(), new.file_map()
    old_paths, new_paths = set(old.config_files), set(new.config_files)
    added = _sorted_unique(new_paths - old_paths)
    removed = _sorted_unique(old_paths - new_paths)
    changed: list[FileChange] = []
    for path in sorted(old_paths & new_paths):
        if path in old_files and path in new_files and old_files[path].sha256 != new_files[path].sha256:
            changed.append(
                FileChange(
                    path=path,
                    old_sha256=old_files[path].sha256,
                    new_sha256=new_files[path].sha256,
                    old_size=old_files[path].size,
                    new_size=new_files[path].size,
                    file_type=new_files[path].file_type or old_files[path].file_type,
                )
            )
    return added, removed, tuple(changed)


def _finding_delta(
    old: tuple[FindingRef, ...], new: tuple[FindingRef, ...]
) -> tuple[tuple[FindingRef, ...], tuple[FindingRef, ...], tuple[FindingRef, ...]]:
    old_map = {item.signature: item for item in old}
    new_map = {item.signature: item for item in new}
    old_keys, new_keys = set(old_map), set(new_map)
    introduced = tuple(new_map[key] for key in sorted(new_keys - old_keys))
    fixed = tuple(old_map[key] for key in sorted(old_keys - new_keys))
    persisting = tuple(new_map[key] for key in sorted(old_keys & new_keys))
    return introduced, fixed, persisting


def _describe_change(label: str, old_value: str, new_value: str) -> str:
    old_text = old_value or "unknown"
    new_text = new_value or "unknown"
    if old_text == new_text:
        return f"unchanged ({old_text})"
    return f"{label}: {old_text} -> {new_text}"


def diff_firmware(old: FirmwareSnapshot, new: FirmwareSnapshot) -> FirmwareDiff:
    """Compare two snapshots and return a deterministic, lineage-linked diff."""
    comparison, informational, hardware_verified, note = compare_identities(
        old.identity, new.identity
    )

    files_added, files_removed, files_changed = _file_delta(old.file_map(), new.file_map())
    binaries_added, binaries_removed, binaries_changed = _file_delta(
        old.binary_map(), new.binary_map()
    )
    components_added, components_removed, components_changed = _component_delta(
        old.components, new.components
    )
    sbom_added, sbom_removed, sbom_changed = _component_delta(old.sbom, new.sbom)
    config_added, config_removed, config_changed = _config_delta(old, new)
    findings_introduced, findings_fixed, findings_persisting = _finding_delta(
        old.findings, new.findings
    )

    old_services, new_services = set(old.services), set(new.services)
    old_endpoints, new_endpoints = set(old.endpoints), set(new.endpoints)
    old_certs, new_certs = set(old.certificates), set(new.certificates)
    old_keys, new_keys = set(old.private_keys), set(new.private_keys)

    limitations = list(old.limitations) + list(new.limitations)
    if informational:
        limitations.append("informational comparison: do not treat differences as a revision")
    if not hardware_verified:
        limitations.append("hardware revision identity is not verified")

    return FirmwareDiff(
        old=old.identity,
        new=new.identity,
        comparison=comparison,
        informational=informational,
        hardware_revision_verified=hardware_verified,
        comparison_note=note,
        files_added=files_added,
        files_removed=files_removed,
        files_changed=files_changed,
        binaries_added=binaries_added,
        binaries_removed=binaries_removed,
        binaries_changed=binaries_changed,
        components_added=components_added,
        components_removed=components_removed,
        components_changed=components_changed,
        sbom_added=sbom_added,
        sbom_removed=sbom_removed,
        sbom_changed=sbom_changed,
        services_added=_sorted_unique(new_services - old_services),
        services_removed=_sorted_unique(old_services - new_services),
        endpoints_added=_sorted_unique(new_endpoints - old_endpoints),
        endpoints_removed=_sorted_unique(old_endpoints - new_endpoints),
        config_added=config_added,
        config_removed=config_removed,
        config_changed=config_changed,
        certificates_added=_sorted_unique(new_certs - old_certs),
        certificates_removed=_sorted_unique(old_certs - new_certs),
        private_keys_added=_sorted_unique(new_keys - old_keys),
        private_keys_removed=_sorted_unique(old_keys - new_keys),
        findings_introduced=findings_introduced,
        findings_fixed=findings_fixed,
        findings_persisting=findings_persisting,
        rootfs_change=_describe_change("rootfs", old.rootfs_type, new.rootfs_type),
        kernel_change=_describe_change("kernel", old.kernel_version, new.kernel_version),
        limitations=tuple(limitations),
    )


# ------------------------------------------------------------------- snapshots
def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(_HASH_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot_from_rootfs(
    root: str | Path,
    *,
    identity: FirmwareIdentity | None = None,
    components: tuple[FirmwareComponent, ...] | None = None,
    sbom: tuple[FirmwareComponent, ...] | None = None,
    findings: tuple[FindingRef, ...] = (),
    endpoints: tuple[str, ...] = (),
    services: tuple[str, ...] | None = None,
    config_files: tuple[str, ...] | None = None,
    certificates: tuple[str, ...] | None = None,
    private_keys: tuple[str, ...] | None = None,
    rootfs_type: str = "",
    kernel_version: str = "",
    max_files: int = DEFAULT_MAX_FILES,
    max_bytes: int = 4 * 1024**3,
) -> FirmwareSnapshot:
    """Build a snapshot from an extracted root filesystem, read-only.

    Files are walked without following symlinks and hashed within the same
    caps as the rest of the firmware workspace.  Category lists come from
    :func:`~kamkatz.firmware.filesystem.analyze_rootfs` unless supplied; SBOM
    components come from :func:`~kamkatz.firmware.sbom.generate_sbom` when the
    caller does not pass them.  Nothing is executed.
    """
    root = Path(root)
    if not root.is_dir():
        raise NotADirectoryError(f"rootfs is not a directory: {root}")
    walk = walk_files(root, max_files=max_files, max_bytes=max_bytes)
    files: list[FirmwareFile] = []
    binaries: list[FirmwareFile] = []
    for path in walk.files:
        relative = path.relative_to(root).as_posix()
        file_type = sniff_file_type(read_head(path, _HEAD_BYTES))
        entry = FirmwareFile(
            path=relative,
            sha256=_sha256_file(path),
            size=path.stat().st_size,
            file_type=file_type,
        )
        files.append(entry)
        if file_type == "ELF binary":
            binaries.append(entry)

    inventory = analyze_rootfs(root, max_files=max_files, max_bytes=max_bytes)
    if components is None:
        components = tuple(
            FirmwareComponent.from_sbom(component) for component in generate_sbom(root)
        )
    if sbom is None:
        sbom = components
    limitations: list[str] = []
    if walk.truncated:
        limitations.append("the rootfs walk hit a file or byte cap; the file list is incomplete")
    limitations.extend(inventory.warnings)

    return FirmwareSnapshot(
        identity=identity or FirmwareIdentity(),
        files=tuple(sorted(files, key=lambda item: item.path)),
        binaries=tuple(sorted(binaries, key=lambda item: item.path)),
        components=components,
        sbom=sbom,
        services=_sorted_unique(services if services is not None else inventory.services),
        config_files=_sorted_unique(
            config_files if config_files is not None else inventory.config_files
        ),
        certificates=_sorted_unique(
            certificates if certificates is not None else inventory.certificates
        ),
        private_keys=_sorted_unique(
            private_keys if private_keys is not None else inventory.private_keys
        ),
        endpoints=_sorted_unique(endpoints),
        findings=findings,
        rootfs_type=rootfs_type,
        kernel_version=kernel_version,
        limitations=tuple(limitations),
    )


def snapshot_from_firmware(
    path: str | Path,
    *,
    rootfs: str | Path | None = None,
    **rootfs_options: Any,
) -> FirmwareSnapshot:
    """Snapshot an artifact (and optionally its extracted rootfs).

    The artifact is inspected (hashed, never modified) so the snapshot identity
    carries the original SHA-256.  With no ``rootfs`` only the raw image is
    represented as a single file entry, which still detects that two images
    differ but cannot say which files changed inside them.
    """
    artifact = inspect_artifact(path)
    identity = FirmwareIdentity.from_artifact(artifact)
    if rootfs is not None:
        return snapshot_from_rootfs(rootfs, identity=identity, **rootfs_options)
    return FirmwareSnapshot(
        identity=identity,
        files=(
            FirmwareFile(
                path=artifact.original_filename or Path(path).name,
                sha256=artifact.sha256,
                size=artifact.size,
                file_type=artifact.file_type,
            ),
        ),
        limitations=(
            "only the raw firmware image was compared; extract it first to diff its rootfs",
        ),
    )
