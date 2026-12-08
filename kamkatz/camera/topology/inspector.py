"""Read-only recorder/VMS inspection with policy-gated state changes.

``inspect()`` is read-only: it gathers versions, management endpoints, exposed
services, channels, storage configuration, auth/TLS posture, update lifecycle
and external destinations, and never calls
:meth:`RecorderProvider.apply_state_change`.

``apply_state_change()`` is the only mutating entry point.  It refuses to run
without an attached :class:`~kamkatz.scope.policy.ScopePolicy`, asks that policy
for a ``STATE_CHANGING`` decision (which requires an explicit scope approval and
operator confirmation), and only then calls the provider.
"""

from __future__ import annotations

from typing import Any

from kamkatz.app.audit import AuditDecision, AuditLog
from kamkatz.scope.models import ActionClass
from kamkatz.scope.policy import ScopePolicy

from .errors import PolicyRequiredError, ScopeDeniedError
from .inventory import RecorderInventory, StateChangeResult
from .products import ProductKind, ProductProfile, ProductProfileRegistry
from .provider import RecorderProvider
from .roles import AssetRole

__all__ = ["RecorderInspector"]


_PRODUCT_ROLE: dict[ProductKind, AssetRole] = {
    ProductKind.NVR: AssetRole.NVR,
    ProductKind.DVR: AssetRole.DVR_XVR,
    ProductKind.VMS: AssetRole.VMS_SERVER,
    ProductKind.STORAGE_APPLIANCE: AssetRole.STORAGE_APPLIANCE,
    ProductKind.VIDEO_GATEWAY: AssetRole.VIDEO_GATEWAY,
}


class RecorderInspector:
    """Inspect one recorder through a provider, read-only by default."""

    def __init__(
        self,
        provider: RecorderProvider,
        *,
        policy: ScopePolicy | None = None,
        registry: ProductProfileRegistry | None = None,
        audit: AuditLog | None = None,
        run_id: str = "recorder-inspect",
        operator: str = "",
        scope_id: str = "",
    ) -> None:
        self._provider = provider
        self._policy = policy
        self._registry = registry if registry is not None else ProductProfileRegistry()
        self._audit = audit
        self._run_id = run_id
        self._operator = operator
        self._scope_id = scope_id

    @property
    def provider(self) -> RecorderProvider:
        return self._provider

    # ------------------------------------------------------------------ reads
    def inspect(self) -> RecorderInventory:
        """Collect a read-only inventory; raises if the product is unsupported."""
        info = self._provider.product_info()
        profile = self._registry.require(info.product, info.version)
        host = self._provider.host

        if self._policy is not None:
            decision = self._policy.authorize(host, ActionClass.READ_ONLY_NETWORK)
            if not decision.allowed:
                self._record(ActionClass.READ_ONLY_NETWORK, host, False, decision.reason)
                raise ScopeDeniedError(f"scope denied: {decision.reason}")

        inventory = RecorderInventory(
            asset_id=self._provider.asset_id,
            host=host,
            role=_PRODUCT_ROLE[profile.kind],
            product_profile=profile,
            management_endpoints=tuple(self._provider.management_endpoints()),
            exposed_services=tuple(self._provider.exposed_services()),
            channels=tuple(self._provider.channels()),
            storage=self._provider.storage_config(),
            auth_posture=self._provider.auth_posture(),
            tls_posture=self._provider.tls_posture(),
            update_lifecycle=self._provider.update_lifecycle(),
            external_destinations=tuple(self._provider.external_destinations()),
            read_only=True,
        )
        self._record(
            ActionClass.READ_ONLY_NETWORK,
            host,
            True,
            "read-only recorder inventory",
            {"product": info.product, "version": info.version},
        )
        return inventory

    # ------------------------------------------------------------ state change
    def apply_state_change(
        self,
        action: str,
        value: Any = None,
        *,
        confirm: bool = False,
    ) -> StateChangeResult:
        """Apply one approved change; never bypasses the scope policy."""
        if self._policy is None:
            raise PolicyRequiredError(
                "state-changing recorder operations require an attached scope policy"
            )
        info = self._provider.product_info()
        profile: ProductProfile = self._registry.require(info.product, info.version)
        host = self._provider.host
        decision = self._policy.authorize(
            host, ActionClass.STATE_CHANGING, confirmed=confirm
        )
        if not decision.allowed:
            self._record(
                ActionClass.STATE_CHANGING,
                host,
                False,
                decision.reason,
                {"action": action, "profile": profile.product_id},
            )
            raise ScopeDeniedError(f"scope denied: {decision.reason}")

        result = self._provider.apply_state_change(action, value)
        self._record(
            ActionClass.STATE_CHANGING,
            host,
            True,
            f"state change {action!r} applied",
            {"action": action, "profile": profile.product_id, "applied": result.applied},
        )
        return result

    # ------------------------------------------------------------------ audit
    def _record(
        self,
        action_class: ActionClass,
        target: str,
        allowed: bool,
        reason: str,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        if self._audit is None:
            return
        self._audit.record(
            run_id=self._run_id,
            operator=self._operator,
            scope_id=self._scope_id,
            profile="recorder-topology",
            action_class=action_class,
            target=target,
            decision=AuditDecision.ALLOW if allowed else AuditDecision.DENY,
            reason=reason,
            metadata=metadata or {},
        )
