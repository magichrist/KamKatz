"""Versioned export/import with schema migration for KAMKATZ documents.

Run records, reports, inventory entries and suppression registries are all
plain JSON documents that may outlive the tool version that produced them.
Every document carries (or implicitly starts at) a ``schema_version``; the
migration table upgrades old documents step by step, and a bundle wraps a whole
engagement in one verifiable file with a manifest of per-document hashes.

Nothing here talks to a network or a target: it is pure JSON transformation
plus private file I/O.
"""

from __future__ import annotations

import copy
import hashlib
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .io import iter_unsafe_paths, read_json_document, write_private_json

#: Current document schema.  Version 1 documents predate explicit versioning.
CURRENT_SCHEMA_VERSION = 2
SUPPORTED_SCHEMA_VERSIONS: frozenset[int] = frozenset({1, 2})
#: Marker for a KAMKATZ engagement bundle.
BUNDLE_FORMAT = "kamkatz-bundle"
DEFAULT_BUNDLE_VERSION = CURRENT_SCHEMA_VERSION


class SchemaVersionError(ValueError):
    """A document version is unsupported, or no migration path exists."""


class BundleError(ValueError):
    """An export bundle is malformed, truncated or fails its manifest check."""


Migration = Callable[[dict[str, Any], str], dict[str, Any]]


def _utc_now() -> str:
    return datetime.now(tz=timezone.utc).isoformat(timespec="seconds")


def _document_version(document: Mapping[str, Any]) -> int:
    raw = document.get("schema_version", 1)
    if raw is None:
        return 1
    try:
        return int(raw)
    except (TypeError, ValueError) as exc:
        raise SchemaVersionError(f"invalid schema_version {raw!r}") from exc


def _migrate_1_to_2(document: dict[str, Any], kind: str) -> dict[str, Any]:
    """Upgrade a v1 document: explicit version, stable ids and safe defaults.

    The transformation is additive only: no existing field is renamed or
    dropped, so a v2 reader can still consume v1-era reports.
    """
    migrated = copy.deepcopy(document)
    migrated["schema_version"] = 2
    kind_default = "asset" if kind == "inventory" else kind
    if kind_default:
        migrated.setdefault("kind", kind_default)
    if kind == "run":
        migrated.setdefault("operator", "")
        migrated.setdefault("targets", [])
        if not migrated.get("run_id"):
            seed = json.dumps(
                {
                    "operator": migrated.get("operator", ""),
                    "targets": migrated.get("targets") or [],
                    "started_at": migrated.get("started_at"),
                },
                sort_keys=True,
                default=str,
            )
            migrated["run_id"] = "run-" + hashlib.sha256(seed.encode()).hexdigest()[:12]
    elif kind == "report":
        migrated.setdefault("tool", "kamkatz")
        migrated.setdefault("devices", [])
    elif kind == "inventory":
        migrated.setdefault("kind", "asset")
    elif kind == "suppression":
        entries = migrated.get("suppressions")
        if isinstance(entries, list):
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                entry.setdefault("scope_id", "")
                entry.setdefault("accepted_risk", True)
                entry.setdefault("expires_at", None)
        else:
            # A single suppression entry, as carried inside an export bundle.
            migrated.setdefault("scope_id", "")
            migrated.setdefault("accepted_risk", True)
            migrated.setdefault("expires_at", None)
    return migrated


#: ``(from_version, to_version) -> migration``.  Migrations upgrade exactly one
#: version and must never lose data.
SCHEMA_MIGRATIONS: dict[tuple[int, int], Migration] = {
    (1, 2): _migrate_1_to_2,
}


def migrate_document(
    document: Mapping[str, Any],
    target_version: int = CURRENT_SCHEMA_VERSION,
    *,
    kind: str | None = None,
) -> dict[str, Any]:
    """Return ``document`` upgraded to ``target_version`` (never mutated).

    ``kind`` (``run``, ``report``, ``inventory``, ``suppression``, ``evidence``)
    lets a migration apply document-specific defaults.  Downgrades are refused
    because they would silently drop fields a newer reader relies on.
    """
    if not isinstance(document, Mapping):
        raise TypeError("document must be a mapping")
    target = int(target_version)
    if target not in SUPPORTED_SCHEMA_VERSIONS:
        supported = ", ".join(str(item) for item in sorted(SUPPORTED_SCHEMA_VERSIONS))
        raise SchemaVersionError(f"unsupported target schema_version {target} (supported: {supported})")
    current = _document_version(document)
    if current == target:
        return copy.deepcopy(dict(document))
    if current not in SUPPORTED_SCHEMA_VERSIONS:
        supported = ", ".join(str(item) for item in sorted(SUPPORTED_SCHEMA_VERSIONS))
        direction = " (newer than this build supports)" if current > max(SUPPORTED_SCHEMA_VERSIONS) else ""
        raise SchemaVersionError(
            f"unsupported schema_version {current}{direction} (supported: {supported})"
        )
    if current > target:
        raise SchemaVersionError(
            f"cannot downgrade schema_version {current} to {target}: fields may be lost"
        )
    working = copy.deepcopy(dict(document))
    while current < target:
        migration = SCHEMA_MIGRATIONS.get((current, current + 1))
        if migration is None:
            raise SchemaVersionError(f"no migration registered for {current} -> {current + 1}")
        working = migration(working, kind or str(working.get("kind") or ""))
        working["schema_version"] = current + 1
        current += 1
    return working


def validate_document(
    document: Any,
    *,
    kind: str | None = None,
    target_version: int | None = None,
) -> list[str]:
    """Return human-readable problems with one document (empty list = valid)."""
    if not isinstance(document, Mapping):
        return ["document is not a mapping"]
    problems: list[str] = []
    try:
        version = _document_version(document)
    except SchemaVersionError as exc:
        return [str(exc)]
    if version not in SUPPORTED_SCHEMA_VERSIONS:
        problems.append(f"unsupported schema_version {version}")
    if target_version is not None and version != int(target_version):
        problems.append(f"expected schema_version {target_version}, got {version}")
    if kind == "report":
        devices = document.get("devices", [])
        if not isinstance(devices, list):
            problems.append("devices must be a list")
    elif kind == "run":
        targets = document.get("targets", [])
        if not isinstance(targets, list):
            problems.append("targets must be a list")
    elif kind == "suppression":
        entries = document.get("suppressions")
        if entries is not None and not isinstance(entries, list):
            problems.append("suppressions must be a list")
        elif isinstance(entries, list):
            for index, entry in enumerate(entries):
                if not isinstance(entry, Mapping):
                    problems.append(f"suppressions[{index}] is not a mapping")
                    continue
                for name in ("suppression_id", "finding_key", "reason", "operator"):
                    if not str(entry.get(name) or "").strip():
                        problems.append(f"suppressions[{index}].{name} is required")
    return problems


# ---------------------------------------------------------------------- bundles
@dataclass(slots=True)
class Bundle:
    """One imported engagement bundle: runs, assets, evidence manifest, suppressions."""

    schema_version: int = CURRENT_SCHEMA_VERSION
    created_at: str = ""
    tool_version: str = ""
    runs: list[dict[str, Any]] = field(default_factory=list)
    assets: list[dict[str, Any]] = field(default_factory=list)
    evidence_manifest: Any = field(default_factory=list)
    suppressions: list[dict[str, Any]] = field(default_factory=list)
    manifest: dict[str, Any] = field(default_factory=dict)
    source_path: str = ""

    def counts(self) -> dict[str, int]:
        if isinstance(self.evidence_manifest, list):
            evidence = len(self.evidence_manifest)
        else:
            evidence = 1 if self.evidence_manifest else 0
        return {
            "runs": len(self.runs),
            "assets": len(self.assets),
            "evidence": evidence,
            "suppressions": len(self.suppressions),
        }

    def migrate_to(self, target_version: int = CURRENT_SCHEMA_VERSION) -> Bundle:
        """Return a new bundle whose documents are all at ``target_version``."""
        target = int(target_version)
        if target not in SUPPORTED_SCHEMA_VERSIONS:
            raise SchemaVersionError(f"unsupported bundle schema_version {target}")
        migrated = Bundle(
            schema_version=target,
            created_at=self.created_at,
            tool_version=self.tool_version,
            source_path=self.source_path,
        )
        migrated.runs = [migrate_document(doc, target, kind="run") for doc in self.runs]
        migrated.assets = [migrate_document(doc, target, kind="inventory") for doc in self.assets]
        migrated.suppressions = [
            migrate_document(doc, target, kind="suppression") for doc in self.suppressions
        ]
        if isinstance(self.evidence_manifest, list):
            migrated.evidence_manifest = [
                migrate_document(doc, target, kind="evidence")
                if isinstance(doc, Mapping)
                else copy.deepcopy(doc)
                for doc in self.evidence_manifest
            ]
        else:
            migrated.evidence_manifest = copy.deepcopy(self.evidence_manifest)
        migrated.manifest = {
            **copy.deepcopy(self.manifest),
            "schema_version": target,
            "migrated_from": self.schema_version,
        }
        return migrated

    def validate(self) -> list[str]:
        """Return every problem found across the bundle's documents."""
        problems: list[str] = []
        if self.schema_version not in SUPPORTED_SCHEMA_VERSIONS:
            problems.append(f"unsupported bundle schema_version {self.schema_version}")
        expected = self.schema_version if self.schema_version >= 2 else None
        for section, kind in (
            ("runs", "run"),
            ("assets", "inventory"),
            ("suppressions", "suppression"),
        ):
            for index, document in enumerate(getattr(self, section)):
                for problem in validate_document(document, kind=kind, target_version=expected):
                    problems.append(f"{section}[{index}]: {problem}")
        return problems


def _as_items(values: Any, *, section: str) -> list[Any]:
    if values is None:
        return []
    if isinstance(values, Mapping):
        return [values]
    if isinstance(values, (str, bytes)):
        raise BundleError(f"{section} must be a document or a sequence of documents")
    try:
        return list(values)
    except TypeError as exc:
        raise BundleError(f"{section} must be a document or a sequence of documents") from exc


def _prepare_documents(values: Any, *, kind: str, schema_version: int, section: str) -> list[Any]:
    prepared: list[Any] = []
    for item in _as_items(values, section=section):
        data = item.to_dict() if hasattr(item, "to_dict") else item
        if not isinstance(data, Mapping):
            raise BundleError(
                f"{section} document must be a mapping, got {type(data).__name__}"
            )
        document = copy.deepcopy(dict(data))
        current = _document_version(document)
        if current > schema_version:
            raise SchemaVersionError(
                f"cannot export a v{current} {kind} document inside a v{schema_version} bundle"
            )
        if current < schema_version:
            document = migrate_document(document, schema_version, kind=kind)
        prepared.append(document)
    return prepared


def _document_digest(document: Any) -> str:
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


def _build_manifest(
    *,
    schema_version: int,
    created_at: str,
    tool_version: str,
    sections: dict[str, Any],
) -> dict[str, Any]:
    documents: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    for section in ("runs", "assets", "evidence_manifest", "suppressions"):
        values = sections.get(section) or []
        if not isinstance(values, list):
            values = [values]
        counts[section] = len(values)
        for index, item in enumerate(values):
            documents.append(
                {"section": section, "index": index, "sha256": _document_digest(item)}
            )
    return {
        "format": BUNDLE_FORMAT,
        "schema_version": schema_version,
        "created_at": created_at,
        "tool_version": tool_version,
        "counts": counts,
        "documents": documents,
    }


def export_bundle(
    runs: Any,
    assets: Any,
    evidence_manifest: Any,
    suppressions: Any,
    path: str | Path,
    *,
    schema_version: int = DEFAULT_BUNDLE_VERSION,
    tool_version: str = "",
    created_at: str | None = None,
) -> Path:
    """Write one private, manifest-verified engagement bundle and return its path."""
    version = int(schema_version)
    if version not in SUPPORTED_SCHEMA_VERSIONS:
        supported = ", ".join(str(item) for item in sorted(SUPPORTED_SCHEMA_VERSIONS))
        raise SchemaVersionError(f"unsupported bundle schema_version {version} (supported: {supported})")
    sections = {
        "runs": _prepare_documents(runs, kind="run", schema_version=version, section="runs"),
        "assets": _prepare_documents(
            assets, kind="inventory", schema_version=version, section="assets"
        ),
        "evidence_manifest": (
            _prepare_documents(
                [evidence_manifest],
                kind="evidence",
                schema_version=version,
                section="evidence_manifest",
            )[0]
            if isinstance(evidence_manifest, Mapping)
            else _prepare_documents(
                evidence_manifest,
                kind="evidence",
                schema_version=version,
                section="evidence_manifest",
            )
        ),
        "suppressions": _prepare_documents(
            suppressions, kind="suppression", schema_version=version, section="suppressions"
        ),
    }
    stamp = created_at or _utc_now()
    document = {
        "format": BUNDLE_FORMAT,
        "schema_version": version,
        "created_at": stamp,
        "tool_version": tool_version,
        "manifest": _build_manifest(
            schema_version=version,
            created_at=stamp,
            tool_version=tool_version,
            sections=sections,
        ),
        **sections,
    }
    return write_private_json(Path(path), document)


def _verify_manifest(document: Mapping[str, Any]) -> None:
    manifest = document.get("manifest")
    if not isinstance(manifest, Mapping):
        return
    entries = manifest.get("documents")
    if not isinstance(entries, list):
        return
    for entry in entries:
        if not isinstance(entry, Mapping):
            raise BundleError("bundle manifest entries must be mappings")
        section = entry.get("section")
        index = entry.get("index")
        expected = entry.get("sha256")
        values = document.get(section)
        if isinstance(values, Mapping):
            values = [values]
        if not isinstance(values, list) or not isinstance(index, int) or not 0 <= index < len(values):
            raise BundleError(f"bundle manifest references missing document {section}[{index}]")
        actual = _document_digest(values[index])
        if expected and actual != expected:
            raise BundleError(
                f"bundle manifest mismatch for {section}[{index}]: document was modified after export"
            )


def _bundle_documents(data: Mapping[str, Any], section: str) -> list[dict[str, Any]]:
    values = data.get(section) or []
    if not isinstance(values, list):
        raise BundleError(f"{section} must be a list")
    documents: list[dict[str, Any]] = []
    for index, item in enumerate(values):
        if not isinstance(item, Mapping):
            raise BundleError(f"{section}[{index}] must be a mapping")
        documents.append(dict(item))
    return documents


def import_bundle(path: str | Path) -> Bundle:
    """Read and verify one bundle; documents are returned at their stored version.

    Call :meth:`Bundle.migrate_to` to upgrade them to the current schema.
    """
    source = Path(path)
    document = read_json_document(source)
    if not isinstance(document, Mapping):
        raise BundleError(f"{source}: bundle must be a JSON object")
    if document.get("format") != BUNDLE_FORMAT:
        raise BundleError(f"{source}: not a KAMKATZ bundle (missing format marker)")
    version = _document_version(document)
    if version not in SUPPORTED_SCHEMA_VERSIONS:
        supported = ", ".join(str(item) for item in sorted(SUPPORTED_SCHEMA_VERSIONS))
        raise SchemaVersionError(
            f"{source}: unsupported bundle schema_version {version} (supported: {supported})"
        )
    _verify_manifest(document)
    evidence = document.get("evidence_manifest", [])
    if not isinstance(evidence, (list, dict)):
        raise BundleError("evidence_manifest must be a list or a mapping")
    for section in ("runs", "assets", "evidence_manifest", "suppressions"):
        unsafe = iter_unsafe_paths(document.get(section))
        if unsafe:
            raise BundleError(
                f"{source}: {section} contains an unsafe path {unsafe[0]!r}; "
                "path traversal is rejected"
            )
    return Bundle(
        schema_version=version,
        created_at=str(document.get("created_at") or ""),
        tool_version=str(document.get("tool_version") or ""),
        runs=_bundle_documents(document, "runs"),
        assets=_bundle_documents(document, "assets"),
        evidence_manifest=copy.deepcopy(evidence),
        suppressions=_bundle_documents(document, "suppressions"),
        manifest=dict(document.get("manifest") or {}),
        source_path=str(source),
    )
