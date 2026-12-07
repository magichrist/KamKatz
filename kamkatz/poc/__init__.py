"""PoC ingestion, trust classification and sandbox policy.

External PoCs are knowledge, not commands. Everything in this package treats an
imported file as hostile input: it is hashed, parsed as text, statically
inspected and classified, and it is never imported or executed by KAMKATZ.

Execution stays disabled. :mod:`kamkatz.poc.sandbox_policy` only builds and
validates the invocation that a future, explicitly approved executor would use.
"""

from .importer import PoCImporter, PoCImportError, ReadmeMetadata, extract_readme_metadata
from .metadata import (
    SCHEMA_VERSION,
    SUPPORTED_SCHEMA_VERSIONS,
    Applicability,
    ArtifactKind,
    ExecutionMetadata,
    FileMetadata,
    PoCArtifact,
    SourceMetadata,
    TrustMetadata,
    TrustStatus,
    build_manifest,
    validate_artifact,
)
from .sandbox_policy import SandboxPolicy, SandboxPolicyError, build_command, validate_policy
from .static_inspection import InspectionReport, inspect_file, inspect_source, language_for_path
from .store import PoCStore
from .trust import classify_trust, eligible_for_execution, is_quarantined, quarantine

__all__ = [
    "SCHEMA_VERSION",
    "SUPPORTED_SCHEMA_VERSIONS",
    "Applicability",
    "ArtifactKind",
    "ExecutionMetadata",
    "FileMetadata",
    "InspectionReport",
    "PoCArtifact",
    "PoCImportError",
    "PoCImporter",
    "PoCStore",
    "ReadmeMetadata",
    "SandboxPolicy",
    "SandboxPolicyError",
    "SourceMetadata",
    "TrustMetadata",
    "TrustStatus",
    "build_command",
    "build_manifest",
    "classify_trust",
    "eligible_for_execution",
    "extract_readme_metadata",
    "inspect_file",
    "inspect_source",
    "is_quarantined",
    "language_for_path",
    "quarantine",
    "validate_artifact",
    "validate_policy",
]
