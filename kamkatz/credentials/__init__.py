"""Credential references and secret vaults for KAMKATZ.

Secret values themselves never travel through the scope model; only references
to them do.  This package is import-safe and performs no I/O unless a concrete
vault (e.g. :class:`~kamkatz.credentials.references.KeychainVault`) is used.
"""

from __future__ import annotations

from .references import (
    CredentialReference,
    EphemeralInput,
    KeychainVault,
    SecretVault,
    redact_secret,
)

__all__ = [
    "CredentialReference",
    "EphemeralInput",
    "KeychainVault",
    "SecretVault",
    "redact_secret",
]
