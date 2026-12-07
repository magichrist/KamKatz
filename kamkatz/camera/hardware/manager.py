"""CameraHardwareManager: the one object the CLI/TUI talks to.

It composes the capability registry, providers, the audited operation executor,
emergency stop and snapshot/restore.  Discovery never moves anything: it only
asks providers what they expose and reads state where a read is safe.
"""

from __future__ import annotations

import asyncio
from typing import Any

from kamkatz.app.audit import AuditLog
from kamkatz.scope.policy import ScopePolicy

from .capabilities import Capability, CapabilityRegistry
from .models import (
    DEFAULT_OPERATION_TIMEOUT,
    CapabilityNotFoundError,
    ControlState,
    OperationRequest,
    OperationResult,
    ProviderError,
    StateSnapshot,
    UnsupportedOperationError,
    utc_now,
)
from .operations import EmergencyStopManager, OperationAudit, OperationExecutor
from .providers.base import CameraControlProvider, RestrictedDiagnostics
from .snapshots import DEFAULT_RESTORE_TIMEOUT, SnapshotRestorer

__all__ = ["CameraHardwareManager"]

#: Bound on stopping a provider during an emergency stop.
STOP_TIMEOUT = 5.0


class CameraHardwareManager:
    """Discover, read, snapshot, change, restore and stop camera hardware."""

    def __init__(
        self,
        *,
        asset_id: str,
        policy: ScopePolicy | None = None,
        audit: AuditLog | None = None,
        registry: CapabilityRegistry | None = None,
        diagnostics: RestrictedDiagnostics | None = None,
        operator: str = "",
        run_id: str = "camera-hardware",
    ) -> None:
        self._asset_id = asset_id
        self._registry = registry if registry is not None else CapabilityRegistry()
        self._diagnostics = (
            diagnostics if diagnostics is not None else RestrictedDiagnostics()
        )
        self._providers: dict[str, CameraControlProvider] = {}
        self._snapshots: list[StateSnapshot] = []
        self._executor = OperationExecutor(
            self._registry,
            policy=policy,
            audit=OperationAudit(audit, run_id=run_id, operator=operator),
            snapshot_sink=self._snapshots,
        )
        self._operator = operator

    # -- composition ---------------------------------------------------------
    @property
    def asset_id(self) -> str:
        return self._asset_id

    @property
    def registry(self) -> CapabilityRegistry:
        return self._registry

    @property
    def diagnostics(self) -> RestrictedDiagnostics:
        return self._diagnostics

    @property
    def emergency(self) -> EmergencyStopManager:
        return self._executor.emergency

    @property
    def executor(self) -> OperationExecutor:
        return self._executor

    @property
    def snapshots_taken(self) -> tuple[StateSnapshot, ...]:
        return tuple(self._snapshots)

    def register_provider(self, provider: CameraControlProvider) -> CameraControlProvider:
        """Add one provider; duplicate ids are rejected, never overwritten."""
        provider_id = provider.provider_id
        if provider_id in self._providers:
            raise ValueError(f"provider {provider_id!r} is already registered")
        self._providers[provider_id] = provider
        return provider

    def providers(self) -> list[CameraControlProvider]:
        return [self._providers[key] for key in sorted(self._providers)]

    def provider(self, provider_id: str) -> CameraControlProvider | None:
        return self._providers.get(provider_id)

    def _provider_for(self, capability_id: str) -> CameraControlProvider | None:
        capability = self._registry.get(capability_id)
        if capability is None:
            return None
        return self._providers.get(capability.provider)

    # -- discovery / reads ---------------------------------------------------
    async def discover(self) -> list[Capability]:
        """Ask every provider what it exposes and merge the answers.

        A provider failure is contained: the remaining providers still run and
        the failed one simply contributes nothing.
        """
        for provider in self.providers():
            try:
                capabilities = await provider.discover_controls()
            except (ProviderError, UnsupportedOperationError):
                continue
            for capability in capabilities:
                self._registry.register(capability)
        return self._registry.all()

    async def read(self, capability_id: str | None = None) -> dict[str, ControlState]:
        """Read one capability, or every readable one, from its provider."""
        targets = (
            [self._registry.require(capability_id)]
            if capability_id is not None
            else self._registry.readable()
        )
        states: dict[str, ControlState] = {}
        for capability in targets:
            provider = self._providers.get(capability.provider)
            if provider is None:
                states[capability.capability_id] = ControlState.unknown(
                    capability.capability_id, source=capability.provider
                )
                continue
            try:
                states[capability.capability_id] = await provider.read_state(
                    capability.capability_id
                )
            except (ProviderError, UnsupportedOperationError):
                states[capability.capability_id] = ControlState.unknown(
                    capability.capability_id, source=capability.provider
                )
        return states

    async def snapshot(self) -> StateSnapshot:
        """Capture every readable value into a versioned snapshot."""
        states = await self.read()
        values = {
            capability_id: state.value
            for capability_id, state in states.items()
            if state.readable
        }
        evidence: list[str] = []
        for capability in self._registry.all():
            if capability.capability_id in values:
                evidence.extend(capability.evidence_refs)
        return StateSnapshot(
            asset_id=self._asset_id,
            created_at=utc_now(),
            provider=",".join(sorted({cap.provider for cap in self._registry.all() if cap.provider})),
            values=values,
            evidence_refs=tuple(dict.fromkeys(evidence)),
        )

    # -- writes --------------------------------------------------------------
    async def set(
        self,
        capability_id: str,
        value: Any,
        *,
        confirm: bool = False,
        timeout: float = DEFAULT_OPERATION_TIMEOUT,
        reason: str = "",
    ) -> OperationResult:
        """Request one control write through the full audited lifecycle."""
        capability = self._registry.require(capability_id)
        provider = self._providers.get(capability.provider)
        if provider is None:
            raise CapabilityNotFoundError(
                f"no provider configured for capability {capability_id!r} "
                f"({capability.provider or 'unknown provider'})"
            )
        request = OperationRequest(
            capability_id=capability_id,
            value=value,
            confirm=confirm,
            timeout=timeout,
            operator=self._operator,
            reason=reason,
        )
        return await self._executor.execute(provider, request, asset_id=self._asset_id)

    async def restore(
        self,
        snapshot: StateSnapshot,
        *,
        confirm: bool = False,
        timeout: float = DEFAULT_RESTORE_TIMEOUT,
    ) -> list[OperationResult]:
        """Restore the writable controls present in ``snapshot``."""
        restorer = SnapshotRestorer(
            self._registry,
            self._executor,
            self._provider_for,
            asset_id=self._asset_id,
        )
        return await restorer.restore(
            snapshot, confirm=confirm, timeout=timeout, operator=self._operator
        )

    # -- stop ----------------------------------------------------------------
    async def stop(self, reason: str = "operator emergency stop") -> list[str]:
        """Latch the emergency stop and ask every provider to stop motion."""
        self._executor.emergency.latch(reason)
        stopped: list[str] = []
        for provider in self.providers():
            try:
                await asyncio.wait_for(provider.stop_operation(), timeout=STOP_TIMEOUT)
            except (asyncio.TimeoutError, ProviderError, UnsupportedOperationError):
                continue
            except Exception:
                continue
            stopped.append(provider.provider_id)
        return stopped

    def reset_stop(self) -> None:
        """Clear the emergency stop latch explicitly."""
        self._executor.emergency.reset()
