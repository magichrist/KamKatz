"""Evidence primitives: redaction, hashing and an immutable artifact store.

This package is import-safe and has no web, network or rendering dependency.
"""

from __future__ import annotations

from .hashing import build_manifest, hash_artifact, hash_file, verify_artifact
from .models import (
    EVIDENCE_SCHEMA_VERSION,
    EvidenceArtifact,
    EvidenceConflictError,
    EvidenceCorrection,
    EvidenceError,
    EvidenceIntegrityError,
    EvidenceValidationError,
    RedactionState,
)
from .redaction import MAX_INPUT_CHARS, REDACTED, RedactionError, Redactor
from .storage import DEFAULT_EVIDENCE_ROOT, EvidenceStore

__all__ = [
    "DEFAULT_EVIDENCE_ROOT",
    "EVIDENCE_SCHEMA_VERSION",
    "MAX_INPUT_CHARS",
    "REDACTED",
    "EvidenceArtifact",
    "EvidenceConflictError",
    "EvidenceCorrection",
    "EvidenceError",
    "EvidenceIntegrityError",
    "EvidenceStore",
    "EvidenceValidationError",
    "RedactionError",
    "RedactionState",
    "Redactor",
    "build_manifest",
    "hash_artifact",
    "hash_file",
    "verify_artifact",
]
