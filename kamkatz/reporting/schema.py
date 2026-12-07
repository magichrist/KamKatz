"""Versioned, machine-readable report document and schema migration hooks.

``REPORT_SCHEMA_VERSION`` is the contract between a KAMKATZ run and anything
that consumes its output.  The document wraps one immutable run record plus the
assets, findings and evidence references observed during that run; writers in
this package serialize it deterministically and every export is redacted.

Migration is an explicit hook: :func:`migrate_report` chains registered
transforms from one schema version to another and refuses to guess when no path
is registered.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any

from kamkatz.evidence.redaction import Redactor
from kamkatz.storage.database import RUN_STATUSES, RunRecord

__all__ = [
    "REPORT_SCHEMA_VERSION",
    "SUPPORTED_REPORT_SCHEMA_VERSIONS",
    "ReportDocument",
    "ReportError",
    "ReportMigrationError",
    "ReportValidationError",
    "asset_sort_key",
    "finding_sort_key",
    "migrate_report",
    "register_migration",
    "validate_report",
]

#: Current report schema version. Machine consumers key off this string.
REPORT_SCHEMA_VERSION = "2.0"
#: Versions this build can validate directly or reach through migration.
SUPPORTED_REPORT_SCHEMA_VERSIONS: tuple[str, ...] = ("1.0", "2.0")

_VERSION_RE = re.compile(r"^\d+\.\d+$")
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


class ReportError(ValueError):
    """Base error for invalid report data."""


class ReportValidationError(ReportError):
    """A report document cannot be constructed from the supplied values."""


class ReportMigrationError(ReportError):
    """No migration path exists between two schema versions."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _stable_key(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str, ensure_ascii=True)


def _severity_rank(value: Any) -> int:
    return _SEVERITY_RANK.get(str(value or "").strip().lower(), 0)


def finding_sort_key(finding: Mapping[str, Any]) -> tuple[Any, ...]:
    """Total, deterministic order for findings: worst severity first."""
    return (
        -_severity_rank(finding.get("severity")),
        str(finding.get("finding_id") or ""),
        str(finding.get("title") or ""),
        str(finding.get("asset_id") or finding.get("host") or ""),
        _stable_key(finding),
    )


def asset_sort_key(asset: Mapping[str, Any]) -> tuple[str, str]:
    """Total, deterministic order for assets."""
    return (str(asset.get("asset_id") or asset.get("host") or ""), _stable_key(asset))


def _freeze_mapping(value: Any, label: str) -> Mapping[str, Any]:
    if value is None:
        return MappingProxyType({})
    if not isinstance(value, Mapping):
        raise ReportValidationError(f"{label} must be a mapping")
    return MappingProxyType(dict(value))


def _freeze_records(value: Any, label: str) -> tuple[Mapping[str, Any], ...]:
    if value is None:
        return ()
    if isinstance(value, (Mapping, str)):
        raise ReportValidationError(f"{label} must be a sequence of mappings")
    records: list[Mapping[str, Any]] = []
    try:
        items = list(value)
    except TypeError as exc:
        raise ReportValidationError(f"{label} must be a sequence of mappings") from exc
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            raise ReportValidationError(f"{label}[{index}] must be a mapping")
        records.append(MappingProxyType(dict(item)))
    return tuple(records)


@dataclass(frozen=True, slots=True, kw_only=True)
class ReportDocument:
    """One report: an immutable run plus everything observed during it.

    ``assets`` and ``findings`` are plain JSON-like mappings so the reporting
    layer stays decoupled from the scan models.  ``evidence_refs`` are evidence
    ids from :mod:`kamkatz.evidence`; findings may link to them through an
    ``evidence_ids`` field, which :func:`validate_report` cross-checks.
    """

    schema_version: str = REPORT_SCHEMA_VERSION
    run: RunRecord
    assets: tuple[Mapping[str, Any], ...] = ()
    findings: tuple[Mapping[str, Any], ...] = ()
    evidence_refs: tuple[str, ...] = ()
    stats: Mapping[str, Any] = field(default_factory=dict)
    limitations: tuple[str, ...] = ()
    generated_at: str = field(default_factory=_utc_now)

    def __post_init__(self) -> None:
        if not isinstance(self.schema_version, str) or not _VERSION_RE.fullmatch(
            self.schema_version
        ):
            raise ReportValidationError(
                f"schema_version must look like 'major.minor', got {self.schema_version!r}"
            )
        if not isinstance(self.run, RunRecord):
            raise ReportValidationError("run must be a RunRecord")
        if not isinstance(self.generated_at, str) or not self.generated_at.strip():
            raise ReportValidationError("generated_at must be a non-empty string")
        object.__setattr__(self, "assets", _freeze_records(self.assets, "assets"))
        object.__setattr__(self, "findings", _freeze_records(self.findings, "findings"))
        refs: dict[str, None] = {}
        for ref in self.evidence_refs or ():
            if not isinstance(ref, str) or not ref:
                raise ReportValidationError("evidence_refs entries must be non-empty strings")
            refs.setdefault(ref, None)
        object.__setattr__(self, "evidence_refs", tuple(refs))
        object.__setattr__(self, "stats", _freeze_mapping(self.stats, "stats"))
        limitations: list[str] = []
        for item in self.limitations or ():
            if not isinstance(item, str):
                raise ReportValidationError("limitations entries must be strings")
            limitations.append(item)
        object.__setattr__(self, "limitations", tuple(limitations))

    def to_dict(self, redactor: Redactor | None = None) -> dict[str, Any]:
        """Return a JSON-ready copy, redacted by default and stably ordered."""
        red = redactor if redactor is not None else Redactor()
        return {
            "schema_version": self.schema_version,
            "generated_at": red.redact_text(self.generated_at),
            "run": red.redact_value(self.run.to_dict()),
            "assets": [
                red.redact_value(dict(asset)) for asset in sorted(self.assets, key=asset_sort_key)
            ],
            "findings": [
                red.redact_value(dict(finding))
                for finding in sorted(self.findings, key=finding_sort_key)
            ],
            "evidence_refs": [red.redact_text(ref) for ref in self.evidence_refs],
            "stats": red.redact_value(dict(self.stats)),
            "limitations": [red.redact_text(item) for item in self.limitations],
        }

    def raw_dict(self) -> dict[str, Any]:
        """Return the unredacted payload; used for validation only."""
        return {
            "schema_version": self.schema_version,
            "generated_at": self.generated_at,
            "run": self.run.to_dict(),
            "assets": [dict(asset) for asset in self.assets],
            "findings": [dict(finding) for finding in self.findings],
            "evidence_refs": list(self.evidence_refs),
            "stats": dict(self.stats),
            "limitations": list(self.limitations),
        }


def _document_payload(doc: ReportDocument | Mapping[str, Any]) -> dict[str, Any] | None:
    if isinstance(doc, ReportDocument):
        return doc.raw_dict()
    if isinstance(doc, Mapping):
        return dict(doc)
    return None


def validate_report(doc: ReportDocument | Mapping[str, Any]) -> list[str]:
    """Return a list of schema errors; an empty list means the report is valid."""
    payload = _document_payload(doc)
    if payload is None:
        return ["report must be a ReportDocument or a mapping"]
    errors: list[str] = []

    version = payload.get("schema_version")
    if not isinstance(version, str) or not version:
        errors.append("schema_version is required")
    elif not _VERSION_RE.fullmatch(version):
        errors.append(f"schema_version {version!r} must look like 'major.minor'")
    elif version != REPORT_SCHEMA_VERSION:
        errors.append(
            f"unsupported schema_version {version!r}; "
            f"expected {REPORT_SCHEMA_VERSION!r} (migrate the report first)"
        )

    run = payload.get("run")
    if not isinstance(run, Mapping):
        errors.append("run is required and must be a mapping")
    else:
        if not isinstance(run.get("run_id"), str) or not run.get("run_id"):
            errors.append("run.run_id is required")
        if run.get("status") not in RUN_STATUSES:
            errors.append(f"run.status must be one of {list(RUN_STATUSES)}")

    generated_at = payload.get("generated_at")
    if not isinstance(generated_at, str) or not generated_at.strip():
        errors.append("generated_at is required")

    assets = payload.get("assets", [])
    if not isinstance(assets, (list, tuple)):
        errors.append("assets must be a list")
    else:
        for index, asset in enumerate(assets):
            if not isinstance(asset, Mapping):
                errors.append(f"assets[{index}] must be a mapping")

    evidence_refs = payload.get("evidence_refs", [])
    known_refs: set[str] = set()
    if not isinstance(evidence_refs, (list, tuple)):
        errors.append("evidence_refs must be a list")
    else:
        for index, ref in enumerate(evidence_refs):
            if not isinstance(ref, str) or not ref:
                errors.append(f"evidence_refs[{index}] must be a non-empty string")
            elif ref in known_refs:
                errors.append(f"evidence_refs[{index}] duplicates {ref!r}")
            else:
                known_refs.add(ref)

    findings = payload.get("findings", [])
    if not isinstance(findings, (list, tuple)):
        errors.append("findings must be a list")
    else:
        for index, finding in enumerate(findings):
            if not isinstance(finding, Mapping):
                errors.append(f"findings[{index}] must be a mapping")
                continue
            linked = finding.get("evidence_ids")
            if linked is None:
                continue
            if not isinstance(linked, (list, tuple)):
                errors.append(f"findings[{index}].evidence_ids must be a list")
                continue
            for ref in linked:
                if not isinstance(ref, str) or ref not in known_refs:
                    errors.append(f"findings[{index}] references unknown evidence {ref!r}")

    if not isinstance(payload.get("stats", {}), Mapping):
        errors.append("stats must be a mapping")

    limitations = payload.get("limitations", [])
    if not isinstance(limitations, (list, tuple)):
        errors.append("limitations must be a list")
    else:
        for index, item in enumerate(limitations):
            if not isinstance(item, str):
                errors.append(f"limitations[{index}] must be a string")

    return errors


# ---------------------------------------------------------------- migrations
Migration = Callable[[dict[str, Any]], dict[str, Any]]
_MIGRATIONS: dict[tuple[str, str], Migration] = {}


def register_migration(from_version: str, to_version: str) -> Callable[[Migration], Migration]:
    """Register a one-step schema migration ``from_version -> to_version``."""
    for version in (from_version, to_version):
        if not _VERSION_RE.fullmatch(version):
            raise ReportMigrationError(f"invalid schema version {version!r}")

    def decorator(function: Migration) -> Migration:
        _MIGRATIONS[(from_version, to_version)] = function
        return function

    return decorator


@register_migration("1.0", "2.0")
def _migrate_1_0_to_2_0(doc: dict[str, Any]) -> dict[str, Any]:
    """Wrap the legacy flat report in the versioned document shape."""
    migrated = dict(doc)
    migrated["schema_version"] = "2.0"
    if "devices" in migrated and "assets" not in migrated:
        migrated["assets"] = migrated.pop("devices")
    migrated.setdefault("findings", [])
    migrated.setdefault("evidence_refs", [])
    migrated.setdefault("stats", {})
    migrated.setdefault("limitations", [])
    migrated.setdefault("generated_at", _utc_now())
    return migrated


def migrate_report(
    doc: Mapping[str, Any], from_version: str, to_version: str
) -> dict[str, Any]:
    """Migrate a report payload between schema versions.

    The migration chain is explicit: every hop must be registered with
    :func:`register_migration`, otherwise :class:`ReportMigrationError` is
    raised rather than returning a half-converted document.
    """
    if not isinstance(doc, Mapping):
        raise ReportMigrationError("report to migrate must be a mapping")
    for version in (from_version, to_version):
        if not _VERSION_RE.fullmatch(str(version)):
            raise ReportMigrationError(f"invalid schema version {version!r}")
    current = copy.deepcopy(dict(doc))
    version = from_version
    visited = {version}
    while version != to_version:
        if (version, to_version) in _MIGRATIONS:
            current = _MIGRATIONS[(version, to_version)](current)
            version = to_version
        else:
            hops = sorted(target for (source, target) in _MIGRATIONS if source == version)
            if not hops:
                raise ReportMigrationError(
                    f"no migration path from {from_version!r} to {to_version!r}"
                )
            next_version = hops[0]
            current = _MIGRATIONS[(version, next_version)](current)
            version = next_version
        if version in visited:
            raise ReportMigrationError(f"migration loop detected at {version!r}")
        visited.add(version)
    current["schema_version"] = to_version
    return current
