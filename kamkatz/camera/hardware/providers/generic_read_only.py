"""Read-only fallback provider.

Used when a device exposes a web surface but no documented control API, or as
the base of vendor providers whose SDK protocol KAMKATZ cannot speak.  Every
write is rejected explicitly; reads return only what was supplied at
construction.
"""

from __future__ import annotations

from collections.abc import Iterable

from ..capabilities import (
    Capability,
    CapabilityCategory,
    DiscoveryStatus,
)
from ..models import (
    CapabilityError,
    ControlState,
    OperationOutcome,
    OperationRequest,
    OperationResult,
)
from .base import BaseControlProvider, ProviderMetadata, RestrictedDiagnostics

__all__ = ["GenericReadOnlyProvider", "unknown_capability"]


def unknown_capability(
    capability_id: str,
    name: str,
    category: CapabilityCategory,
    *,
    provider: str,
    reason: str,
    protocol_version: str = "",
) -> Capability:
    """A capability KAMKATZ knows of but cannot confirm or control."""
    return Capability(
        capability_id=capability_id,
        name=name,
        category=category,
        provider=provider,
        protocol_version=protocol_version,
        discovery_status=DiscoveryStatus.UNKNOWN,
        readable=False,
        writable=False,
        evidence_refs=(reason,),
        confidence=0.0,
    )


class GenericReadOnlyProvider(BaseControlProvider):
    """Expose fixed read-only capabilities and reject every write."""

    METADATA = ProviderMetadata(
        provider_id="generic-read-only",
        vendor="Generic",
        protocol="http",
        writable=False,
        notes=("No documented control API: every write is rejected explicitly.",),
    )

    def __init__(
        self,
        capabilities: Iterable[Capability] = (),
        *,
        diagnostics: RestrictedDiagnostics | None = None,
    ) -> None:
        super().__init__(diagnostics=diagnostics)
        for capability in capabilities:
            if capability.writable:
                raise CapabilityError(
                    f"read-only provider cannot host writable control {capability.capability_id!r}"
                )
            self._store(capability)

    async def read_state(self, capability_id: str) -> ControlState:
        capability = self._capabilities.get(capability_id)
        if capability is None:
            return ControlState.unknown(capability_id, source=self.provider_id)
        if capability.current_value is None:
            return ControlState.unknown(capability_id, source=self.provider_id)
        return ControlState(
            capability_id=capability_id,
            value=capability.current_value,
            readable=True,
            observed_at=capability.current_value_at,
            source=self.provider_id,
        )

    async def execute_operation(self, request: OperationRequest) -> OperationResult:
        return OperationResult(
            outcome=OperationOutcome.REJECTED,
            capability_id=request.capability_id,
            provider=self.provider_id,
            requested_value=request.value,
            reason=f"{self.provider_id}: provider is read-only; no write is possible",
        )

    async def stop_operation(self, capability_id: str | None = None) -> None:
        return None
