"""Standalone, network-free scope authorization foundation for KAMKATZ.

Public entry points:

* :func:`load_scope` / :func:`parse_scope` for strict YAML validation;
* :func:`expand_targets` for deterministic, exclusion-aware expansion;
* :class:`ScopePolicy` as the shared authorization gateway.

Importing this package has no side effects and performs no I/O.
"""

from __future__ import annotations

from .enforcement import (
    canonical_host,
    expand_targets,
    is_authorized,
    is_excluded,
    normalize_target,
)
from .models import (
    APPROVAL_REQUIRED_CLASSES,
    CONFIRMATION_REQUIRED_CLASSES,
    ActionClass,
    Approval,
    CredentialRef,
    PolicyOutcome,
    Scope,
    ScopeError,
    ScopeExpiredError,
    ScopeValidationError,
    TargetRef,
    TimeWindow,
)
from .parser import load_scope, parse_scope, save_scope
from .policy import Decision, ScopePolicy

__all__ = [
    "APPROVAL_REQUIRED_CLASSES",
    "CONFIRMATION_REQUIRED_CLASSES",
    "ActionClass",
    "Approval",
    "CredentialRef",
    "Decision",
    "PolicyOutcome",
    "Scope",
    "ScopeError",
    "ScopeExpiredError",
    "ScopePolicy",
    "ScopeValidationError",
    "TargetRef",
    "TimeWindow",
    "canonical_host",
    "expand_targets",
    "is_authorized",
    "is_excluded",
    "load_scope",
    "normalize_target",
    "parse_scope",
    "save_scope",
]
