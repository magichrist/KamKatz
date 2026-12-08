"""Evidence primitives: redaction, hashing, storage, signing and audit.

This package is import-safe and has no web, network or rendering dependency.
"""

from __future__ import annotations

from .export import (
    EXPORT_FORMAT,
    EXPORT_SCHEMA_VERSION,
    EvidenceExportError,
    ImportResult,
    export_engagement,
    import_engagement,
    verify_engagement,
)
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
from .reveal import (
    EvidenceConfirmationRequired,
    export_evidence,
    reveal_evidence,
)
from .secretstore import (
    KeychainSecretStore,
    MemorySecretStore,
    SecretStore,
    SecretStoreError,
    SecretStoreUnavailable,
    default_secret_store,
)
from .signing import (
    EvidenceSignature,
    EvidenceSignatureError,
    load_signing_key,
    sign_document,
    verify_document,
)
from .storage import DEFAULT_EVIDENCE_ROOT, EvidenceStore

__all__ = [
    "DEFAULT_EVIDENCE_ROOT",
    "EVIDENCE_SCHEMA_VERSION",
    "EXPORT_FORMAT",
    "EXPORT_SCHEMA_VERSION",
    "MAX_INPUT_CHARS",
    "REDACTED",
    "EvidenceArtifact",
    "EvidenceConfirmationRequired",
    "EvidenceConflictError",
    "EvidenceCorrection",
    "EvidenceError",
    "EvidenceExportError",
    "EvidenceIntegrityError",
    "EvidenceSignature",
    "EvidenceSignatureError",
    "EvidenceStore",
    "EvidenceValidationError",
    "ImportResult",
    "KeychainSecretStore",
    "MemorySecretStore",
    "RedactionError",
    "RedactionState",
    "Redactor",
    "SecretStore",
    "SecretStoreError",
    "SecretStoreUnavailable",
    "build_manifest",
    "default_secret_store",
    "export_engagement",
    "export_evidence",
    "hash_artifact",
    "hash_file",
    "import_engagement",
    "load_signing_key",
    "reveal_evidence",
    "sign_document",
    "verify_artifact",
    "verify_document",
    "verify_engagement",
]
