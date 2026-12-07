"""Versioned metadata for imported PoC artifacts.

An imported artifact is *described*, never trusted. The record keeps where it
came from, what it appears to target, what it would do if it were ever executed,
and how far the review of those claims has progressed.

The shape follows the PoC metadata schema in the builder plan (spec 05 §4.4).
:class:`FileMetadata` and ``ExecutionMetadata.dependencies`` are KAMKATZ
extensions for import bookkeeping; every other field is the documented schema.

Deserialization fails closed: an unknown ``kind`` becomes ``poc`` and an unknown
``trust.status`` becomes ``untrusted-executable`` rather than being guessed to be
safe.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

#: Version of the PoC artifact format implemented by this module.
SCHEMA_VERSION = 1

#: Schema versions this build accepts. Unknown versions are rejected, never guessed.
SUPPORTED_SCHEMA_VERSIONS: frozenset[int] = frozenset({SCHEMA_VERSION})

#: Allowed values for ``execution.state_change``.
STATE_CHANGE_VALUES: tuple[str, ...] = ("unknown", "none", "read-only", "likely", "confirmed")

#: Allowed values for ``execution.privilege_required``.
PRIVILEGE_VALUES: tuple[str, ...] = ("unknown", "none", "user", "elevated", "root")

#: Review states for ``trust.static_analysis``.
STATIC_ANALYSIS_VALUES: tuple[str, ...] = ("pending", "automated", "passed", "failed", "not-applicable")

#: Review states for ``trust.lab_test``.
LAB_TEST_VALUES: tuple[str, ...] = ("pending", "not-run", "passed", "failed", "not-applicable")


class ArtifactKind(str, Enum):
    """What kind of external knowledge the artifact carries."""

    POC = "poc"
    NUCLEI_TEMPLATE = "nuclei_template"
    NMAP_NSE = "nmap_nse"
    METASPLOIT_MODULE = "metasploit_module"
    KAMKATZ_TEMPLATE = "kamkatz_template"


class TrustStatus(str, Enum):
    """How far an artifact is from ever being usable.

    Only :attr:`DECLARATIVE_SAFE_CANDIDATE` says the artifact is data that a
    declarative engine could read. Even then it is a *candidate*: eligibility for
    execution additionally requires review, a lab test and an approved sandbox.
    """

    DECLARATIVE_SAFE_CANDIDATE = "declarative-safe-candidate"
    REVIEW_REQUIRED = "review-required"
    UNTRUSTED_EXECUTABLE = "untrusted-executable"
    BLOCKED = "blocked"
    DEPRECATED = "deprecated"

    @property
    def rank(self) -> int:
        """Ordering from most usable (0) to least (4), for sorting listings."""
        return _TRUST_RANK[self.value]


_TRUST_RANK = {
    "declarative-safe-candidate": 0,
    "review-required": 1,
    "untrusted-executable": 2,
    "blocked": 3,
    "deprecated": 4,
}


# --------------------------------------------------------------------- helpers
def _as_str_list(value: Any) -> list[str]:
    """Normalize a YAML scalar/list into ``list[str]`` without inventing data."""
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value else []
    if isinstance(value, Mapping):
        return [str(key) for key in value]
    return [str(item) for item in value if item is not None]


def _optional_str(value: Any) -> str | None:
    if value is None or value == "":
        return None
    return str(value)


def _enum_or(value: Any, enum_type: type[Enum], fallback: Enum) -> Any:
    """Parse an enum value, falling back safely instead of raising."""
    try:
        return enum_type(str(value))
    except ValueError:
        return fallback


# ----------------------------------------------------------------------- parts
@dataclass(slots=True)
class SourceMetadata:
    """Provenance of the artifact: where it came from and what it hashed to."""

    uri: str = ""
    revision: str = ""
    sha256: str = ""
    license: str = ""
    author: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "uri": self.uri,
            "revision": self.revision,
            "sha256": self.sha256,
            "license": self.license,
            "author": self.author,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> SourceMetadata:
        if not isinstance(data, Mapping):
            return cls()
        return cls(
            uri=str(data.get("uri") or ""),
            revision=str(data.get("revision") or ""),
            sha256=str(data.get("sha256") or ""),
            license=str(data.get("license") or ""),
            author=str(data.get("author") or ""),
        )


@dataclass(slots=True)
class FileMetadata:
    """Local file facts recorded at import time (KAMKATZ extension)."""

    path: str = ""
    size_bytes: int = 0
    mtime: str = ""
    file_type: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "size_bytes": self.size_bytes,
            "mtime": self.mtime,
            "file_type": self.file_type,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> FileMetadata:
        if not isinstance(data, Mapping):
            return cls()
        try:
            size = int(data.get("size_bytes") or 0)
        except (TypeError, ValueError):
            size = 0
        return cls(
            path=str(data.get("path") or ""),
            size_bytes=max(0, size),
            mtime=str(data.get("mtime") or ""),
            file_type=str(data.get("file_type") or ""),
        )


@dataclass(slots=True)
class Applicability:
    """What the artifact claims to apply to. These are claims, not proof."""

    vendors: list[str] = field(default_factory=list)
    brands: list[str] = field(default_factory=list)
    models: list[str] = field(default_factory=list)
    firmware_ranges: list[str] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "vendors": list(self.vendors),
            "brands": list(self.brands),
            "models": list(self.models),
            "firmware_ranges": list(self.firmware_ranges),
            "cves": list(self.cves),
            "services": list(self.services),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> Applicability:
        if not isinstance(data, Mapping):
            return cls()
        return cls(
            vendors=_as_str_list(data.get("vendors")),
            brands=_as_str_list(data.get("brands")),
            models=_as_str_list(data.get("models")),
            firmware_ranges=_as_str_list(data.get("firmware_ranges")),
            cves=_as_str_list(data.get("cves")),
            services=_as_str_list(data.get("services")),
        )


@dataclass(slots=True)
class ExecutionMetadata:
    """What running the artifact would entail, as far as static inspection can tell."""

    language: str = ""
    requires_network: bool = False
    destinations: list[str] = field(default_factory=list)
    state_change: str = "unknown"
    privilege_required: str = "unknown"
    side_effects: list[str] = field(default_factory=list)
    check_only: bool = False
    #: runtime dependencies declared by the artifact or its README (extension)
    dependencies: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "language": self.language,
            "requires_network": self.requires_network,
            "destinations": list(self.destinations),
            "state_change": self.state_change,
            "privilege_required": self.privilege_required,
            "side_effects": list(self.side_effects),
            "check_only": self.check_only,
            "dependencies": list(self.dependencies),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> ExecutionMetadata:
        if not isinstance(data, Mapping):
            return cls()
        state_change = str(data.get("state_change") or "unknown").lower()
        privilege = str(data.get("privilege_required") or "unknown").lower()
        return cls(
            language=str(data.get("language") or ""),
            requires_network=bool(data.get("requires_network", False)),
            destinations=_as_str_list(data.get("destinations")),
            state_change=state_change if state_change in STATE_CHANGE_VALUES else "unknown",
            privilege_required=privilege if privilege in PRIVILEGE_VALUES else "unknown",
            side_effects=_as_str_list(data.get("side_effects")),
            check_only=bool(data.get("check_only", False)),
            dependencies=_as_str_list(data.get("dependencies")),
        )


@dataclass(slots=True)
class TrustMetadata:
    """Review state. Defaults are the conservative ones: untrusted, sandboxed, pending."""

    status: TrustStatus = TrustStatus.UNTRUSTED_EXECUTABLE
    reviewed_by: str | None = None
    reviewed_at: str | None = None
    static_analysis: str = "pending"
    lab_test: str = "pending"
    sandbox_required: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status.value,
            "reviewed_by": self.reviewed_by,
            "reviewed_at": self.reviewed_at,
            "static_analysis": self.static_analysis,
            "lab_test": self.lab_test,
            "sandbox_required": self.sandbox_required,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any] | None) -> TrustMetadata:
        if not isinstance(data, Mapping):
            return cls()
        status = _enum_or(
            data.get("status"),
            TrustStatus,
            TrustStatus.UNTRUSTED_EXECUTABLE,
        )
        static_analysis = str(data.get("static_analysis") or "pending").lower()
        lab_test = str(data.get("lab_test") or "pending").lower()
        return cls(
            status=status,
            reviewed_by=_optional_str(data.get("reviewed_by")),
            reviewed_at=_optional_str(data.get("reviewed_at")),
            static_analysis=(
                static_analysis if static_analysis in STATIC_ANALYSIS_VALUES else "pending"
            ),
            lab_test=lab_test if lab_test in LAB_TEST_VALUES else "pending",
            sandbox_required=bool(data.get("sandbox_required", True)),
        )


# --------------------------------------------------------------------- artifact
@dataclass(slots=True)
class PoCArtifact:
    """One imported external artifact and everything known about it so far."""

    artifact_id: str = ""
    kind: ArtifactKind = ArtifactKind.POC
    schema_version: int = SCHEMA_VERSION
    source: SourceMetadata = field(default_factory=SourceMetadata)
    applicability: Applicability = field(default_factory=Applicability)
    execution: ExecutionMetadata = field(default_factory=ExecutionMetadata)
    trust: TrustMetadata = field(default_factory=TrustMetadata)
    file: FileMetadata = field(default_factory=FileMetadata)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "artifact_id": self.artifact_id,
            "kind": self.kind.value,
            "source": self.source.to_dict(),
            "applicability": self.applicability.to_dict(),
            "execution": self.execution.to_dict(),
            "trust": self.trust.to_dict(),
            "file": self.file.to_dict(),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> PoCArtifact:
        """Build an artifact from stored data.

        Raises ``ValueError`` for an unsupported schema version; every other
        malformed value falls back to the safest interpretation.
        """
        if not isinstance(data, Mapping):
            raise TypeError(f"artifact must be a mapping, got {type(data).__name__}")
        raw_version = data.get("schema_version", SCHEMA_VERSION)
        try:
            version = int(raw_version)
        except (TypeError, ValueError):
            version = SCHEMA_VERSION
        if version not in SUPPORTED_SCHEMA_VERSIONS:
            supported = ", ".join(str(v) for v in sorted(SUPPORTED_SCHEMA_VERSIONS))
            raise ValueError(f"unsupported artifact schema_version {raw_version!r} (supported: {supported})")
        return cls(
            artifact_id=str(data.get("artifact_id") or ""),
            kind=_enum_or(data.get("kind"), ArtifactKind, ArtifactKind.POC),
            schema_version=version,
            source=SourceMetadata.from_dict(data.get("source")),
            applicability=Applicability.from_dict(data.get("applicability")),
            execution=ExecutionMetadata.from_dict(data.get("execution")),
            trust=TrustMetadata.from_dict(data.get("trust")),
            file=FileMetadata.from_dict(data.get("file")),
        )


def build_manifest(artifacts: list[PoCArtifact]) -> dict[str, Any]:
    """Bundle artifacts into a single versioned manifest document."""
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "artifact_count": len(artifacts),
        "artifacts": [artifact.to_dict() for artifact in artifacts],
    }


_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def validate_artifact(artifact: PoCArtifact) -> list[str]:
    """Schema-level checks on one artifact record. Empty list means valid."""
    errors: list[str] = []
    if artifact.schema_version not in SUPPORTED_SCHEMA_VERSIONS:
        errors.append(f"unsupported schema_version {artifact.schema_version!r}")
    if not artifact.artifact_id.strip():
        errors.append("artifact_id must not be empty")
    if not isinstance(artifact.kind, ArtifactKind):
        errors.append(f"kind must be an ArtifactKind, got {type(artifact.kind).__name__}")
    sha256 = artifact.source.sha256
    if sha256 and not _SHA256_RE.match(sha256):
        errors.append("source.sha256 must be a 64-character hex digest")
    if artifact.execution.state_change not in STATE_CHANGE_VALUES:
        errors.append(
            "execution.state_change must be one of: " + ", ".join(STATE_CHANGE_VALUES)
        )
    if artifact.execution.privilege_required not in PRIVILEGE_VALUES:
        errors.append(
            "execution.privilege_required must be one of: " + ", ".join(PRIVILEGE_VALUES)
        )
    if artifact.trust.static_analysis not in STATIC_ANALYSIS_VALUES:
        errors.append(
            "trust.static_analysis must be one of: " + ", ".join(STATIC_ANALYSIS_VALUES)
        )
    if artifact.trust.lab_test not in LAB_TEST_VALUES:
        errors.append("trust.lab_test must be one of: " + ", ".join(LAB_TEST_VALUES))
    if artifact.trust.reviewed_by and not artifact.trust.reviewed_at:
        errors.append("trust.reviewed_at is required when reviewed_by is set")
    if artifact.trust.reviewed_at and not artifact.trust.reviewed_by:
        errors.append("trust.reviewed_by is required when reviewed_at is set")
    if not artifact.trust.sandbox_required and artifact.trust.status not in (
        TrustStatus.DECLARATIVE_SAFE_CANDIDATE,
    ):
        errors.append("untrusted artifacts must require a sandbox")
    return errors
