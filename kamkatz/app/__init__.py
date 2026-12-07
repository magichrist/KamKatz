"""Shared application layer for the CLI and TUI.

Importing this package is side-effect free: it performs no I/O and opens no
sockets.  It exposes the conservative operational profiles and the append-only
audit trail used by both front ends.
"""

from __future__ import annotations

from .audit import (
    GENESIS_HASH,
    AuditChainError,
    AuditDecision,
    AuditError,
    AuditEvent,
    AuditLog,
    AuditValidationError,
)
from .profiles import (
    DEFAULT_SCAN_PROFILE,
    EXPLICIT_ONLY_PROFILES,
    GENERAL_SCAN_PROFILES,
    PROFILES,
    Profile,
    ProfileError,
    ProfileName,
    ProfileSelectionError,
    ProfileValidationError,
    custom_profile,
    default_scan_profile,
    get_profile,
    is_explicit_only,
    list_profiles,
    scan_profile,
    validate_profile,
)

__all__ = [
    "DEFAULT_SCAN_PROFILE",
    "EXPLICIT_ONLY_PROFILES",
    "GENERAL_SCAN_PROFILES",
    "GENESIS_HASH",
    "PROFILES",
    "AuditChainError",
    "AuditDecision",
    "AuditError",
    "AuditEvent",
    "AuditLog",
    "AuditValidationError",
    "Profile",
    "ProfileError",
    "ProfileName",
    "ProfileSelectionError",
    "ProfileValidationError",
    "custom_profile",
    "default_scan_profile",
    "get_profile",
    "is_explicit_only",
    "list_profiles",
    "scan_profile",
    "validate_profile",
]
