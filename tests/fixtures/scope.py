"""Reusable scope policies for tests that exercise authorized operations.

A state-changing camera operation fails closed without a scope policy, so
tests focused on the operation lifecycle (PTZ, snapshots, readback) attach an
explicit permissive policy rather than silently bypassing the gate.
"""

from __future__ import annotations

from kamkatz.scope.models import ActionClass, Approval, Scope
from kamkatz.scope.policy import ScopePolicy

__all__ = ["permissive_policy", "read_only_policy"]


def _scope(
    asset: str,
    action_classes: frozenset[ActionClass],
    approvals: tuple[Approval, ...],
) -> Scope:
    return Scope(
        schema_version=1,
        scope_id="test-scope",
        operator="tester",
        engagement="unit-test",
        authorized=(asset,),
        exclusions=(),
        allowed_interfaces=("test0",),
        discovery_methods=("manual",),
        allowed_action_classes=action_classes,
        allowed_ports=frozenset({80, 443, 554}),
        allowed_protocols=frozenset({"http", "https", "rtsp"}),
        credentials=(),
        external_services=(),
        time_window=None,
        max_hosts=16,
        max_requests=100,
        rate_limit=10.0,
        concurrency=1,
        max_response_bytes=1024,
        max_duration_seconds=60.0,
        approvals=approvals,
    )


def permissive_policy(asset: str) -> ScopePolicy:
    """Authorize read-only and intrusive operations for one asset."""
    return ScopePolicy(
        _scope(
            asset,
            frozenset({ActionClass.SAFE_READ_ONLY, ActionClass.INTRUSIVE_STATE_CHANGE}),
            (Approval(approver="tester"),),
        )
    )


def read_only_policy(asset: str) -> ScopePolicy:
    """Authorize read-only operations only."""
    return ScopePolicy(
        _scope(asset, frozenset({ActionClass.SAFE_READ_ONLY}), (Approval(approver="tester"),))
    )
