"""Central authorization gateway for every prospective network action.

Pure decision logic: no sockets, no DNS, no subprocesses.  ``authorize`` only
reads state; request consumption is explicit via :meth:`ScopePolicy.consume`.

Every decision is structured: it carries the outcome (allow / deny / require
confirmation / require additional approval), a human reason, the rule that
matched, the target, the action class, remaining budget and the policy version.
The legacy ``allowed``/``reason`` pair is preserved for existing callers.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .enforcement import expand_targets, is_excluded, normalize_target
from .models import (
    APPROVAL_REQUIRED_CLASSES,
    CONFIRMATION_REQUIRED_CLASSES,
    ActionClass,
    PolicyOutcome,
    Scope,
    ScopeError,
    TargetRef,
)


@dataclass(frozen=True, slots=True)
class Decision:
    """The result of one authorization check.

    ``allowed`` is true only for an :attr:`PolicyOutcome.ALLOW` outcome; the
    three non-allow outcomes are always reported as not allowed so a caller
    that only checks the boolean fails closed.
    """

    allowed: bool
    reason: str
    outcome: PolicyOutcome | None = None
    rule: str = ""
    target: str | None = None
    action_class: str | None = None
    budget_remaining: int | None = None
    policy_version: str = ""

    def __post_init__(self) -> None:
        if self.outcome is None:
            object.__setattr__(
                self,
                "outcome",
                PolicyOutcome.ALLOW if self.allowed else PolicyOutcome.DENY,
            )
        elif self.outcome is PolicyOutcome.ALLOW and not self.allowed:
            object.__setattr__(self, "outcome", PolicyOutcome.DENY)
        elif self.outcome is not PolicyOutcome.ALLOW and self.allowed:
            # Never let ``allowed`` disagree with a restrictive outcome.
            object.__setattr__(self, "allowed", False)

    @property
    def requires_confirmation(self) -> bool:
        return self.outcome is PolicyOutcome.REQUIRE_CONFIRMATION

    @property
    def requires_additional_approval(self) -> bool:
        return self.outcome is PolicyOutcome.REQUIRE_ADDITIONAL_APPROVAL

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-ready, non-secret representation of the decision."""
        return {
            "allowed": self.allowed,
            "outcome": self.outcome.value if self.outcome is not None else None,
            "reason": self.reason,
            "rule": self.rule,
            "target": self.target,
            "action_class": self.action_class,
            "budget_remaining": self.budget_remaining,
            "policy_version": self.policy_version,
        }

    # -- constructors --------------------------------------------------------
    @classmethod
    def allow(cls, reason: str = "allowed", **fields: Any) -> Decision:
        return cls(True, reason, PolicyOutcome.ALLOW, **fields)

    @classmethod
    def deny(cls, reason: str, **fields: Any) -> Decision:
        return cls(False, reason, PolicyOutcome.DENY, **fields)

    @classmethod
    def require_confirmation(cls, reason: str, **fields: Any) -> Decision:
        return cls(False, reason, PolicyOutcome.REQUIRE_CONFIRMATION, **fields)

    @classmethod
    def require_additional_approval(cls, reason: str, **fields: Any) -> Decision:
        return cls(False, reason, PolicyOutcome.REQUIRE_ADDITIONAL_APPROVAL, **fields)


def _to_utc(value: datetime) -> datetime:
    if not isinstance(value, datetime):
        return datetime.now(timezone.utc)
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


class ScopePolicy:
    """Fail-closed gateway bound to one validated :class:`Scope`."""

    def __init__(self, scope: Scope) -> None:
        self.scope = scope
        self._authorized_hosts = frozenset(expand_targets(scope))
        self._remaining_requests = scope.max_requests
        self._stop_reason: str | None = None

    @property
    def policy_version(self) -> str:
        return self.scope.policy_version

    @property
    def remaining_requests(self) -> int:
        return self._remaining_requests

    @property
    def stopped(self) -> bool:
        return self._stop_reason is not None

    @property
    def stop_reason(self) -> str | None:
        return self._stop_reason

    def stop(self, reason: str) -> None:
        """Latch a stop condition; the first reason wins and cannot be cleared."""
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("stop reason must be a non-empty string")
        if self._stop_reason is None:
            self._stop_reason = reason.strip()

    def consume(self, count: int = 1) -> bool:
        """Spend ``count`` requests from the global budget.

        Returns ``False`` without partial spending when stopped or when the
        budget cannot cover the whole request.
        """
        if isinstance(count, bool) or not isinstance(count, int) or count < 1:
            raise ValueError("count must be a positive integer")
        if self.stopped or count > self._remaining_requests:
            return False
        self._remaining_requests -= count
        return True

    # -- decision construction ----------------------------------------------
    def _decision(
        self,
        factory: Any,
        rule: str,
        reason: str,
        *,
        target: str | None = None,
        klass: ActionClass | None = None,
    ) -> Decision:
        return factory(
            reason,
            rule=rule,
            target=target,
            action_class=klass.value if klass is not None else None,
            budget_remaining=self._remaining_requests,
            policy_version=self.scope.policy_version,
        )

    def _deny(self, rule: str, reason: str, **kwargs: Any) -> Decision:
        return self._decision(Decision.deny, rule, reason, **kwargs)

    def authorize(
        self,
        target: str | TargetRef,
        action_class: str | ActionClass,
        protocol: str | None = None,
        port: int | None = None,
        now: datetime | None = None,
        *,
        confirmed: bool = False,
    ) -> Decision:
        """Decide whether one action against one target may proceed.

        Checks run in a fixed order: stop condition, time window, action
        class, approval, confirmation, target/exclusions, protocol, port, then
        budget.  An unknown target or action class is always a denial.
        """
        if self._stop_reason is not None:
            return self._deny("policy.stopped", f"stopped: {self._stop_reason}")

        window = self.scope.time_window
        if window is not None:
            moment = _to_utc(datetime.now(timezone.utc) if now is None else now)
            if window.not_after is not None and moment > window.not_after:
                return self._deny("time_window.expired", "scope has expired")
            if window.not_before is not None and moment < window.not_before:
                return self._deny("time_window.not_yet_valid", "scope is not yet valid")

        try:
            requested = (
                action_class
                if isinstance(action_class, ActionClass)
                else ActionClass(str(action_class).strip().lower())
            )
        except ValueError:
            return self._deny(
                "action_class.unknown", f"unknown action class: {action_class!r}"
            )
        if requested not in self.scope.allowed_action_classes:
            return self._deny(
                "action_class.not_allowed",
                f"action class not allowed by scope: {requested.value}",
                klass=requested,
            )

        if requested in APPROVAL_REQUIRED_CLASSES:
            explicitly_approved = any(
                approval.decision in {"approved", "conditional"}
                and (
                    not approval.approved_action_classes
                    or requested in approval.approved_action_classes
                )
                for approval in self.scope.approvals
            )
            if not explicitly_approved:
                return self._decision(
                    Decision.require_additional_approval,
                    "action_class.approval_required",
                    f"action class requires explicit approval: {requested.value}",
                    klass=requested,
                )

        if requested in CONFIRMATION_REQUIRED_CLASSES and not confirmed:
            return self._decision(
                Decision.require_confirmation,
                "action_class.confirmation_required",
                f"action class requires operator confirmation: {requested.value}",
                klass=requested,
            )

        try:
            reference = normalize_target(target)
        except ScopeError as exc:
            return self._deny("target.invalid", f"invalid target: {exc}", klass=requested)
        host = reference.host
        try:
            excluded = is_excluded(host, self.scope)
        except ScopeError as exc:
            return self._deny(
                "target.invalid", f"invalid target: {exc}", target=host, klass=requested
            )
        if excluded:
            return self._deny(
                "target.excluded",
                f"target is explicitly excluded: {host}",
                target=host,
                klass=requested,
            )
        if host not in self._authorized_hosts:
            return self._deny(
                "target.out_of_scope",
                f"target is out of scope: {host}",
                target=host,
                klass=requested,
            )

        effective_protocol = protocol if protocol is not None else reference.protocol
        if effective_protocol is not None:
            if not isinstance(effective_protocol, str):
                return self._deny(
                    "protocol.invalid",
                    f"invalid protocol: {effective_protocol!r}",
                    target=host,
                    klass=requested,
                )
            normalized = effective_protocol.strip().lower()
            if normalized not in self.scope.allowed_protocols:
                return self._deny(
                    "protocol.not_allowed",
                    f"protocol not allowed by scope: {normalized}",
                    target=host,
                    klass=requested,
                )

        effective_port = port if port is not None else reference.port
        if effective_port is not None:
            if (
                isinstance(effective_port, bool)
                or not isinstance(effective_port, int)
                or not 1 <= effective_port <= 65535
            ):
                return self._deny(
                    "port.invalid",
                    f"invalid port: {effective_port!r}",
                    target=host,
                    klass=requested,
                )
            if effective_port not in self.scope.allowed_ports:
                return self._deny(
                    "port.not_allowed",
                    f"port not allowed by scope: {effective_port}",
                    target=host,
                    klass=requested,
                )

        if self._remaining_requests <= 0:
            return self._deny(
                "budget.exhausted", "request budget exhausted", target=host, klass=requested
            )
        return self._decision(
            Decision.allow, "allow", "allowed", target=host, klass=requested
        )
