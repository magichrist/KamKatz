"""Central authorization gateway for every prospective network action.

Pure decision logic: no sockets, no DNS, no subprocesses.  ``authorize`` only
reads state; request consumption is explicit via :meth:`ScopePolicy.consume`.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from .enforcement import expand_targets, is_excluded, normalize_target
from .models import (
    APPROVAL_REQUIRED_CLASSES,
    ActionClass,
    Scope,
    ScopeError,
    TargetRef,
)


@dataclass(frozen=True, slots=True)
class Decision:
    """The result of one authorization check."""

    allowed: bool
    reason: str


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

    def authorize(
        self,
        target: str | TargetRef,
        action_class: str | ActionClass,
        protocol: str | None = None,
        port: int | None = None,
        now: datetime | None = None,
    ) -> Decision:
        """Decide whether one action against one target may proceed.

        Checks run in a fixed order: stop condition, time window, action
        class, approval, target/exclusions, protocol, port, then budget.
        """
        if self._stop_reason is not None:
            return Decision(False, f"stopped: {self._stop_reason}")

        window = self.scope.time_window
        if window is not None:
            moment = _to_utc(datetime.now(timezone.utc) if now is None else now)
            if window.not_after is not None and moment > window.not_after:
                return Decision(False, "scope has expired")
            if window.not_before is not None and moment < window.not_before:
                return Decision(False, "scope is not yet valid")

        try:
            requested = (
                action_class
                if isinstance(action_class, ActionClass)
                else ActionClass(str(action_class).strip().lower())
            )
        except ValueError:
            return Decision(False, f"unknown action class: {action_class!r}")
        if requested not in self.scope.allowed_action_classes:
            return Decision(False, f"action class not allowed by scope: {requested.value}")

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
                return Decision(
                    False, f"action class requires explicit approval: {requested.value}"
                )

        try:
            reference = normalize_target(target)
        except ScopeError as exc:
            return Decision(False, f"invalid target: {exc}")
        host = reference.host
        try:
            excluded = is_excluded(host, self.scope)
        except ScopeError as exc:
            return Decision(False, f"invalid target: {exc}")
        if excluded:
            return Decision(False, f"target is explicitly excluded: {host}")
        if host not in self._authorized_hosts:
            return Decision(False, f"target is out of scope: {host}")

        effective_protocol = protocol if protocol is not None else reference.protocol
        if effective_protocol is not None:
            if not isinstance(effective_protocol, str):
                return Decision(False, f"invalid protocol: {effective_protocol!r}")
            normalized = effective_protocol.strip().lower()
            if normalized not in self.scope.allowed_protocols:
                return Decision(False, f"protocol not allowed by scope: {normalized}")

        effective_port = port if port is not None else reference.port
        if effective_port is not None:
            if (
                isinstance(effective_port, bool)
                or not isinstance(effective_port, int)
                or not 1 <= effective_port <= 65535
            ):
                return Decision(False, f"invalid port: {effective_port!r}")
            if effective_port not in self.scope.allowed_ports:
                return Decision(False, f"port not allowed by scope: {effective_port}")

        if self._remaining_requests <= 0:
            return Decision(False, "request budget exhausted")
        return Decision(True, "allowed")
