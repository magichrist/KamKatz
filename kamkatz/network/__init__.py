"""Shared, fail-closed network policy gateway for KAMKATZ.

Every outbound action must pass through :class:`NetworkPolicy` and, for DNS and
HTTP, through :func:`resolve_in_scope`, :func:`connect_validated` and
:class:`GuardedClient`.  Importing this package has no side effects and performs
no I/O.
"""

from __future__ import annotations

from .dns_guard import (
    GuardedConnection,
    ResolvedTarget,
    connect_validated,
    resolve_in_scope,
)
from .http import GuardedClient, SafeResponse
from .limits import ConcurrencyGate, RateLimiter
from .policy import (
    DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_MAX_REDIRECTS,
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_TIMEOUT,
    GuardToken,
    NetworkLimit,
    NetworkPolicy,
    NetworkPolicyError,
    PolicyClasses,
    PolicyClassPreset,
    PolicyDenied,
    RedirectLimit,
    ResponseTooLarge,
    coerce_action_class,
    validate_request,
)
from .workers import (
    CancellationToken,
    FairScheduler,
    WorkerPool,
    WorkerPoolError,
    WorkerStats,
)

__all__ = [
    "DEFAULT_CONNECT_TIMEOUT",
    "DEFAULT_MAX_REDIRECTS",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "DEFAULT_TIMEOUT",
    "CancellationToken",
    "ConcurrencyGate",
    "FairScheduler",
    "GuardToken",
    "GuardedClient",
    "GuardedConnection",
    "NetworkLimit",
    "NetworkPolicy",
    "NetworkPolicyError",
    "PolicyClassPreset",
    "PolicyClasses",
    "PolicyDenied",
    "RateLimiter",
    "RedirectLimit",
    "ResolvedTarget",
    "ResponseTooLarge",
    "SafeResponse",
    "WorkerPool",
    "WorkerPoolError",
    "WorkerStats",
    "coerce_action_class",
    "connect_validated",
    "resolve_in_scope",
    "validate_request",
]
