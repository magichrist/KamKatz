"""Versioned state snapshots and confirmed restore.

A snapshot is plain JSON so an operator can review exactly what a restore
would change.  Restoration is deliberately conservative:

* it requires explicit confirmation;
* only writable controls present on the device are restored;
* every unsupported or read-only entry is rejected explicitly (and audited
  through the executor);
* each write is read back and classified, so a restore that the device ignored
  is reported as unverified rather than assumed successful.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .capabilities import CapabilityRegistry
from .models import (
    ControlState,
    OperationOutcome,
    OperationRequest,
    OperationResult,
    SnapshotError,
    StateSnapshot,
    ValidationResult,
)
from .operations import OperationExecutor
from .providers.base import CameraControlProvider, ProviderMetadata

__all__ = [
    "DEFAULT_RESTORE_TIMEOUT",
    "SnapshotRestorer",
    "load_snapshot",
    "save_snapshot",
]

DEFAULT_RESTORE_TIMEOUT = 10.0


def save_snapshot(snapshot: StateSnapshot, path: str | Path) -> Path:
    """Write ``snapshot`` as deterministic, versioned JSON; returns the path."""
    if not isinstance(snapshot, StateSnapshot):
        raise SnapshotError("only StateSnapshot values can be saved")
    destination = Path(path)
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(
            json.dumps(snapshot.to_dict(), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    except OSError as exc:
        raise SnapshotError(f"cannot write snapshot {destination}: {exc}") from exc
    return destination


def load_snapshot(path: str | Path) -> StateSnapshot:
    """Read and validate a snapshot document; unknown versions are rejected."""
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise SnapshotError(f"cannot read snapshot {source}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SnapshotError(f"snapshot {source} is not valid JSON: {exc}") from exc
    return StateSnapshot.from_dict(data)


class _MissingProvider:
    """Placeholder so restore rejections still flow through the executor audit."""

    def __init__(self, provider_id: str) -> None:
        self._metadata = ProviderMetadata(
            provider_id=provider_id or "unavailable",
            vendor="unavailable",
            protocol="none",
            notes="no configured provider serves this capability",
        )

    @property
    def metadata(self) -> ProviderMetadata:
        return self._metadata

    @property
    def provider_id(self) -> str:
        return self._metadata.provider_id

    async def discover_controls(self) -> list[Any]:
        return []

    async def read_state(self, capability_id: str) -> ControlState:
        return ControlState.unknown(capability_id, source=self.provider_id)

    async def get_supported_ranges(self, capability_id: str) -> None:
        return None

    async def validate_operation(self, request: OperationRequest) -> ValidationResult:
        return ValidationResult.reject(
            f"no configured provider serves capability {request.capability_id!r}"
        )

    async def execute_operation(self, request: OperationRequest) -> OperationResult:
        return OperationResult(
            outcome=OperationOutcome.REJECTED,
            capability_id=request.capability_id,
            provider=self.provider_id,
            requested_value=request.value,
            reason="provider is not configured",
        )

    async def stop_operation(self, capability_id: str | None = None) -> None:
        return None


class SnapshotRestorer:
    """Restore a snapshot control by control, through the audited executor."""

    def __init__(
        self,
        registry: CapabilityRegistry,
        executor: OperationExecutor,
        provider_for: Callable[[str], CameraControlProvider | None],
        *,
        asset_id: str = "",
    ) -> None:
        self._registry = registry
        self._executor = executor
        self._provider_for = provider_for
        self._asset_id = asset_id

    async def restore(
        self,
        snapshot: StateSnapshot,
        *,
        confirm: bool = False,
        timeout: float = DEFAULT_RESTORE_TIMEOUT,
        operator: str = "",
    ) -> list[OperationResult]:
        """Restore every restorable value; returns one result per entry.

        Without ``confirm=True`` nothing is attempted and
        :class:`SnapshotError` is raised.  A snapshot captured from another
        asset is refused rather than partially applied.
        """
        if not confirm:
            raise SnapshotError("restore requires explicit confirmation (confirm=True / --confirm)")
        if not isinstance(snapshot, StateSnapshot):
            raise SnapshotError("restore requires a StateSnapshot")
        if self._asset_id and snapshot.asset_id != self._asset_id:
            raise SnapshotError(
                f"snapshot belongs to asset {snapshot.asset_id!r}, "
                f"not {self._asset_id!r}"
            )
        results: list[OperationResult] = []
        for capability_id in sorted(snapshot.values):
            capability = self._registry.get(capability_id)
            provider = self._provider_for(capability_id) if capability is not None else None
            if provider is None:
                provider = _MissingProvider(
                    capability.provider if capability is not None else "unknown"
                )
            request = OperationRequest(
                capability_id=capability_id,
                value=snapshot.values[capability_id],
                confirm=True,
                timeout=timeout,
                operator=operator,
                reason=f"restore from snapshot {snapshot.created_at}",
            )
            results.append(
                await self._executor.execute(provider, request, asset_id=self._asset_id)
            )
        return results
