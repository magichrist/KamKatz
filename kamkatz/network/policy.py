"""Central, fail-closed policy gateway for every outbound network action.

:class:`NetworkPolicy` wraps the existing :class:`kamkatz.scope.ScopePolicy`
and adds the shared request controls: explicit budget consumption, an async
rate limiter, a concurrency gate, timeout/size defaults, cancellation-safe
cleanup and a latched stop condition.  It never opens a socket or resolves a
name itself.

With no :class:`~kamkatz.scope.ScopePolicy` supplied every decision is a
denial.  Unexpected errors anywhere in the decision path also produce a denial.
"""

from __future__ import annotations

import asyncio
import contextlib
import math
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

from kamkatz.scope import ActionClass, Decision, ScopePolicy, TargetRef

from .limits import ConcurrencyGate, RateLimiter
from .workers import CancellationToken

DEFAULT_RATE = 5.0
DEFAULT_CONCURRENCY = 4
DEFAULT_TIMEOUT = 5.0
DEFAULT_CONNECT_TIMEOUT = 2.0
DEFAULT_MAX_RESPONSE_BYTES = 262144
DEFAULT_MAX_REDIRECTS = 3

Clock = Callable[[], float]
Delay = Callable[[float], Awaitable[None]]


class NetworkPolicyError(RuntimeError):
    """Base class for gateway failures; never carries a request body."""


class PolicyDenied(NetworkPolicyError):
    """A request was refused by the shared policy."""

    def __init__(self, reason: str, decision: Decision | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.decision = decision


class NetworkLimit(NetworkPolicyError):
    """A configured operational limit was reached."""


class RedirectLimit(NetworkLimit):
    """The redirect chain exceeded its bound."""


class ResponseTooLarge(NetworkLimit):
    """The response body exceeded the configured byte cap."""


def coerce_action_class(value: str | ActionClass) -> ActionClass | None:
    """Return a known :class:`ActionClass`, or ``None`` for anything else."""
    try:
        if isinstance(value, ActionClass):
            return value
        return ActionClass(str(value).strip().lower())
    except (ValueError, TypeError, AttributeError):
        return None


@dataclass(frozen=True, slots=True)
class PolicyClassPreset:
    """One policy class: the action classes it may use and its operational intent."""

    action_classes: frozenset[ActionClass]
    description: str


class PolicyClasses:
    """Named policy-class presets.

    Each preset is a fail-closed statement of intent: under :attr:`PASSIVE` no
    packet may be sent at all, while :attr:`EXTERNAL_NETWORK` is the only class
    that may reach services outside the engagement scope.  A preset defines the
    *ceiling* for what a scan running under it may do; the wrapped scope policy
    can still deny individual targets, protocols, ports or budgets.
    """

    PASSIVE = PolicyClassPreset(
        frozenset({ActionClass.PASSIVE}),
        "no network activity; parse supplied data only",
    )
    SAFE_READ_ONLY = PolicyClassPreset(
        frozenset({ActionClass.PASSIVE, ActionClass.SAFE_READ_ONLY}),
        "bounded read-only protocol probes; no credentials",
    )
    AUTHENTICATED_READ_ONLY = PolicyClassPreset(
        frozenset(
            {
                ActionClass.PASSIVE,
                ActionClass.SAFE_READ_ONLY,
                ActionClass.AUTHENTICATED_READ_ONLY,
            }
        ),
        "read-only probes with operator-supplied credentials",
    )
    INTRUSIVE_STATE_CHANGE = PolicyClassPreset(
        frozenset(ActionClass),
        "individually approved state-affecting tests",
    )
    EXTERNAL_NETWORK = PolicyClassPreset(
        frozenset(ActionClass),
        "external lookups (NVD, GeoIP, etc.)",
    )

    _NAMES = (
        "PASSIVE",
        "SAFE_READ_ONLY",
        "AUTHENTICATED_READ_ONLY",
        "INTRUSIVE_STATE_CHANGE",
        "EXTERNAL_NETWORK",
    )

    @classmethod
    def names(cls) -> tuple[str, ...]:
        """All preset names, in declaration order."""
        return cls._NAMES

    @classmethod
    def preset(cls, name: str) -> PolicyClassPreset | None:
        """Return the preset for ``name`` (case-insensitive), or ``None``."""
        try:
            candidate = getattr(cls, name.strip().upper())
        except AttributeError:
            return None
        return candidate if isinstance(candidate, PolicyClassPreset) else None

    @classmethod
    def allowed(cls, name: str) -> frozenset[ActionClass] | None:
        """The action classes permitted by ``name``, or ``None`` when unknown."""
        preset = cls.preset(name)
        return None if preset is None else preset.action_classes


def validate_request(
    policy_class: str,
    host: str,
    port: int,
    protocol: str | None = None,
    action_class: str | ActionClass = ActionClass.SAFE_READ_ONLY,
    *,
    policy: NetworkPolicy | None = None,
) -> tuple[bool, str]:
    """Central validation for one prospective network action.

    Returns ``(ok, reason)``.  The request is permitted only when every check
    below passes; a single failure fails closed:

    1. ``policy_class`` is a known :class:`PolicyClasses` preset.
    2. ``action_class`` is within the preset's permitted ceiling.
    3. The wrapped :class:`NetworkPolicy` authorizes ``host``/``port``/``protocol``
       for ``action_class``.  With no policy supplied the instance denies
       everything, so an unspecified scope never implicitly grants access.

    ``PASSIVE`` is treated as "no network activity": it is still run through the
    policy gate so that a scope that does not allow the passive class denies it,
    but no packet is sent on the strength of this call alone - callers must not
    treat a successful validation as permission to open a socket under PASSIVE.

    Use :func:`authorize_request` when the structured :class:`Decision` is
    wanted instead of the ``(ok, reason)`` pair.
    """
    decision = authorize_request(
        policy_class,
        host,
        port,
        protocol,
        action_class,
        policy=policy,
    )
    return decision.allowed, decision.reason


def authorize_request(
    policy_class: str,
    host: str,
    port: int,
    protocol: str | None = None,
    action_class: str | ActionClass = ActionClass.SAFE_READ_ONLY,
    *,
    policy: NetworkPolicy | None = None,
) -> Decision:
    """Return the structured :class:`Decision` for one prospective request."""
    preset = PolicyClasses.preset(policy_class)
    if preset is None:
        return Decision.deny(
            f"unknown policy class: {policy_class!r}", rule="policy_class.unknown"
        )

    gateway = policy if policy is not None else NetworkPolicy()  # deny-all without a scope
    klass = coerce_action_class(action_class)
    if klass is None:
        return Decision.deny(
            f"unknown action class: {action_class!r}", rule="action_class.unknown"
        )
    if klass not in preset.action_classes:
        return Decision.deny(
            f"action class {klass.value} not permitted by policy class {policy_class}",
            rule="policy_class.action_not_permitted",
            target=host,
            action_class=klass.value,
        )
    return gateway.authorize(host, klass, protocol=protocol, port=port)


@dataclass(frozen=True, slots=True)
class GuardToken:
    """The non-secret context yielded by :meth:`NetworkPolicy.guard`."""

    target: str | TargetRef
    action_class: ActionClass
    protocol: str | None
    port: int | None
    timeout: float
    connect_timeout: float
    max_response_bytes: int


def _positive_number(value: Any, name: str) -> str | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return f"{name} must be a positive number"
    if not math.isfinite(value) or value <= 0:
        return f"{name} must be a positive number"
    return None


def _positive_int(value: Any, name: str) -> str | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        return f"{name} must be a positive integer"
    return None


class NetworkPolicy:
    """The single admission point for outbound requests.

    Construction is offline.  ``scope_policy`` is the already-validated
    authorization gateway from ``kamkatz.scope`` and is *reused*, never
    reimplemented.  When omitted (or invalid) the instance denies everything.
    """

    def __init__(
        self,
        scope_policy: ScopePolicy | None = None,
        *,
        rate: float | None = None,
        concurrency: int | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        connect_timeout: float | None = None,
        max_response_bytes: int | None = None,
        max_redirects: int = DEFAULT_MAX_REDIRECTS,
        clock: Clock = time.monotonic,
        delay: Delay = asyncio.sleep,
        cancel_token: CancellationToken | None = None,
    ) -> None:
        self.scope_policy = scope_policy
        self.cancel_token = cancel_token
        scope = getattr(scope_policy, "scope", None)

        effective_rate = rate if rate is not None else getattr(scope, "rate_limit", DEFAULT_RATE)
        effective_concurrency = (
            concurrency if concurrency is not None else getattr(scope, "concurrency", DEFAULT_CONCURRENCY)
        )
        effective_bytes = (
            max_response_bytes
            if max_response_bytes is not None
            else getattr(scope, "max_response_bytes", DEFAULT_MAX_RESPONSE_BYTES)
        )
        effective_connect = connect_timeout if connect_timeout is not None else min(
            float(timeout), float(DEFAULT_CONNECT_TIMEOUT)
        )

        errors: list[str] = []
        for check in (
            _positive_number(effective_rate, "rate"),
            _positive_number(timeout, "timeout"),
            _positive_number(effective_connect, "connect_timeout"),
            _positive_number(effective_bytes, "max_response_bytes"),
            _positive_int(effective_concurrency, "concurrency"),
            _positive_int(max_redirects, "max_redirects"),
        ):
            if check is not None:
                errors.append(check)

        # Even a misconfigured policy gets usable (but unusable-for-requests)
        # primitives, so ``guard`` still fails closed instead of exploding.
        self._rate_limiter = RateLimiter(
            effective_rate if _positive_number(effective_rate, "rate") is None else DEFAULT_RATE,
            clock=clock,
            delay=delay,
        )
        self._gate = ConcurrencyGate(
            effective_concurrency
            if _positive_int(effective_concurrency, "concurrency") is None
            else DEFAULT_CONCURRENCY
        )
        self._config_error = "; ".join(errors) if errors else None

        self.timeout = float(timeout)
        self.connect_timeout = float(effective_connect)
        self.max_response_bytes = int(effective_bytes)
        self.max_redirects = int(max_redirects)
        self._stop_reason: str | None = None

    # -- observable state ----------------------------------------------------

    @property
    def rate(self) -> float:
        return self._rate_limiter.rate

    @property
    def concurrency(self) -> int:
        return self._gate.limit

    @property
    def active_requests(self) -> int:
        return self._gate.active

    @property
    def remaining_requests(self) -> int:
        if self.scope_policy is None:
            return 0
        try:
            return max(0, int(self.scope_policy.remaining_requests))
        except Exception:
            return 0

    @property
    def stopped(self) -> bool:
        if self._stop_reason is not None:
            return True
        if self.scope_policy is None:
            return False
        try:
            return bool(self.scope_policy.stopped)
        except Exception:
            return True  # an unreadable stop flag must fail closed

    @property
    def stop_reason(self) -> str | None:
        if self._stop_reason is not None:
            return self._stop_reason
        if self.scope_policy is None:
            return None
        try:
            return self.scope_policy.stop_reason
        except Exception:
            return "unknown stop condition"

    def stop(self, reason: str) -> None:
        """Latch a stop condition locally and on the wrapped scope policy."""
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("stop reason must be a non-empty string")
        clean = reason.strip()
        if self._stop_reason is None:
            self._stop_reason = clean
        if self.scope_policy is not None:
            # The local latch is enough to deny further work if the scope rejects it.
            with contextlib.suppress(Exception):
                self.scope_policy.stop(clean)

    # -- decision and admission ----------------------------------------------

    def _check_cancelled(self) -> None:
        """Propagate cancellation; never converted into a denial."""
        if self.cancel_token is not None:
            self.cancel_token.raise_if_cancelled()

    @property
    def cancelled(self) -> bool:
        return self.cancel_token is not None and self.cancel_token.cancelled

    @property
    def policy_version(self) -> str:
        scope = getattr(self.scope_policy, "scope", None)
        return str(getattr(scope, "policy_version", ""))

    def authorize(
        self,
        target: str | TargetRef,
        action_class: str | ActionClass,
        *,
        protocol: str | None = None,
        port: int | None = None,
    ) -> Decision:
        """Return the wrapped scope decision, or a denial without side effects."""
        if self._config_error is not None:
            return Decision.deny(
                self._config_error,
                rule="network.config_invalid",
                policy_version=self.policy_version,
            )
        if self.cancelled:
            return Decision.deny(
                f"cancelled: {self.cancel_token.reason}",
                rule="network.cancelled",
                policy_version=self.policy_version,
            )
        if self.scope_policy is None:
            return Decision.deny(
                "no scope policy supplied",
                rule="network.no_scope_policy",
                policy_version=self.policy_version,
            )
        if self.stopped:
            return Decision.deny(
                f"stopped: {self.stop_reason}",
                rule="network.stopped",
                policy_version=self.policy_version,
            )
        try:
            decision = self.scope_policy.authorize(
                target, action_class, protocol=protocol, port=port
            )
        except Exception:
            return Decision.deny(
                "authorization error",
                rule="network.authorization_error",
                policy_version=self.policy_version,
            )
        if not isinstance(decision, Decision):
            return Decision.deny(
                "authorization error",
                rule="network.authorization_error",
                policy_version=self.policy_version,
            )
        if not decision.allowed:
            return decision
        if self.stopped:  # a stop may have fired during authorization
            return Decision.deny(
                f"stopped: {self.stop_reason}",
                rule="network.stopped",
                policy_version=self.policy_version,
            )
        if self.cancelled:  # a cancel may have fired during authorization
            return Decision.deny(
                f"cancelled: {self.cancel_token.reason}",
                rule="network.cancelled",
                policy_version=self.policy_version,
            )
        return decision

    def consume(self, count: int = 1) -> bool:
        """Explicitly spend ``count`` requests from the shared budget."""
        if (
            self._config_error is not None
            or self.cancelled
            or self.stopped
            or self.scope_policy is None
        ):
            return False
        try:
            return bool(self.scope_policy.consume(count))
        except Exception:
            return False

    @asynccontextmanager
    async def guard(
        self,
        target: str | TargetRef,
        action_class: str | ActionClass,
        *,
        protocol: str | None = None,
        port: int | None = None,
    ) -> AsyncIterator[GuardToken]:
        """Authorize, consume, wait for rate/concurrency permission, then yield.

        The concurrency slot is always returned on exit, including cancellation
        and exceptions.  Budget is consumed once per entry and is not refunded:
        a failed or cancelled request still counts as an attempted request.
        A cancelled token raises :class:`asyncio.CancelledError` before any
        request is admitted and again after the rate/concurrency wait.
        """
        self._check_cancelled()
        decision = self.authorize(target, action_class, protocol=protocol, port=port)
        if not decision.allowed:
            raise PolicyDenied(decision.reason, decision)
        if not self.consume():
            raise PolicyDenied("request budget exhausted")

        acquired = False
        try:
            await self._rate_limiter.acquire()
            await self._gate.acquire()
            acquired = True
            self._check_cancelled()
            klass = coerce_action_class(action_class) or ActionClass.PASSIVE
            yield GuardToken(
                target=target,
                action_class=klass,
                protocol=protocol,
                port=port,
                timeout=self.timeout,
                connect_timeout=self.connect_timeout,
                max_response_bytes=self.max_response_bytes,
            )
        finally:
            if acquired:
                self._gate.release()
