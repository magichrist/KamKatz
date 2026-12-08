"""Bounded PTZ controller on top of the audited hardware operation layer.

Every move:

* is refused when the device exposes no writable stop path - motion without a
  way to stop it is never issued;
* clamps speed to the device bounds and duration to the PTZ maximum;
* goes through :class:`~kamkatz.camera.hardware.manager.CameraHardwareManager`
  so scope, confirmation and audit apply exactly as for any other control;
* asks the provider to stop when the move fails or is interrupted.

Discovery never moves the camera: listing presets and status are read-only
operations, and no patrol/tour is started automatically.
"""

from __future__ import annotations

from typing import Any

from ..hardware.capabilities import Capability
from ..hardware.manager import CameraHardwareManager
from ..hardware.models import (
    HardwareError,
    OperationOutcome,
    OperationResult,
    ProviderError,
)
from ..hardware.providers.base import CameraControlProvider
from .models import (
    MAX_PTZ_DURATION,
    PtzBounds,
    PtzDirection,
    PtzMove,
    PtzPreset,
    PtzStatus,
)

__all__ = [
    "PtzController",
    "PtzError",
    "PtzMoveRejectedError",
    "PtzStopUnavailableError",
    "PtzUnsupportedError",
]

CAPABILITY_PTZ = "ptz"
CAPABILITY_PTZ_STOP = "ptz-stop"
CAPABILITY_PTZ_PRESETS = "ptz-presets"

#: Extra executor time granted on top of the move duration for the stop round trip.
MOVE_TIMEOUT_MARGIN = 5.0


class PtzError(HardwareError):
    """Base error for PTZ operations."""


class PtzUnsupportedError(PtzError):
    """The device or provider does not expose the requested PTZ capability."""


class PtzStopUnavailableError(PtzError):
    """Movement was refused because no reliable stop path exists."""


class PtzMoveRejectedError(PtzError):
    """The operation layer rejected the move request."""


class PtzController:
    """Issue only bounded, stoppable PTZ moves through the operation layer."""

    def __init__(
        self,
        manager: CameraHardwareManager,
        *,
        bounds: PtzBounds | None = None,
        stop_verified: bool = False,
    ) -> None:
        self._manager = manager
        self._bounds = bounds if bounds is not None else PtzBounds()
        self._stop_verified = stop_verified

    @property
    def bounds(self) -> PtzBounds:
        return self._bounds

    @property
    def stop_verified(self) -> bool:
        """Whether a stop was actually observed working (not just advertised)."""
        return self._stop_verified

    def _capability(self, capability_id: str) -> Capability | None:
        return self._manager.registry.get(capability_id)

    def _provider(self, capability_id: str) -> CameraControlProvider:
        capability = self._capability(capability_id)
        provider = (
            self._manager.provider(capability.provider) if capability is not None else None
        )
        if provider is None:
            raise PtzUnsupportedError(f"no provider serves PTZ capability {capability_id!r}")
        return provider

    @property
    def stop_available(self) -> bool:
        """Whether the device exposes a writable stop path at all."""
        capability = self._capability(CAPABILITY_PTZ_STOP)
        return bool(
            capability is not None
            and capability.writable
            and capability.supported
        )

    @property
    def can_move(self) -> bool:
        """Movement is allowed only with a stop path and a known PTZ control."""
        ptz = self._capability(CAPABILITY_PTZ)
        return bool(self.stop_available and ptz is not None and ptz.writable)

    # -- reads ---------------------------------------------------------------
    async def status(self) -> PtzStatus:
        """Read the current PTZ position; never initiates motion."""
        if self._capability(CAPABILITY_PTZ) is None:
            raise PtzUnsupportedError("PTZ is not exposed by this device")
        states = await self._manager.read(CAPABILITY_PTZ)
        state = states.get(CAPABILITY_PTZ)
        if state is None or not state.readable or not isinstance(state.value, dict):
            return PtzStatus()
        value = state.value
        return PtzStatus(
            pan=_as_float(value.get("pan")),
            tilt=_as_float(value.get("tilt")),
            zoom=_as_float(value.get("zoom")),
            observed_at=state.observed_at,
        )

    async def presets(self) -> list[PtzPreset]:
        """List stored presets; never moves to one."""
        if self._capability(CAPABILITY_PTZ_PRESETS) is None:
            return []
        states = await self._manager.read(CAPABILITY_PTZ_PRESETS)
        state = states.get(CAPABILITY_PTZ_PRESETS)
        if state is None or not state.readable:
            return []
        tokens = state.value if isinstance(state.value, (list, tuple)) else ()
        return [PtzPreset(token=str(token)) for token in tokens]

    # -- writes --------------------------------------------------------------
    async def move(
        self,
        move: PtzMove,
        *,
        confirm: bool = False,
        unattended: bool = False,
    ) -> OperationResult:
        """Execute one bounded move, refusing whenever stop is not available."""
        if not isinstance(move, PtzMove):
            raise PtzMoveRejectedError("move must be a PtzMove")
        if move.direction is PtzDirection.STOP:
            raise PtzMoveRejectedError("use stop() for a stop request")
        if not self.stop_available:
            raise PtzStopUnavailableError(
                "device exposes no writable stop path; refusing to move the camera"
            )
        if unattended and not self._stop_verified:
            raise PtzStopUnavailableError(
                "unattended movement requires a verified stop path"
            )
        if self._capability(CAPABILITY_PTZ) is None:
            raise PtzUnsupportedError("PTZ is not exposed by this device")
        value: dict[str, Any] = dict(move.components(self._bounds))
        value["duration"] = min(float(move.duration_seconds), MAX_PTZ_DURATION)
        timeout = min(value["duration"] + MOVE_TIMEOUT_MARGIN, 60.0)
        try:
            result = await self._manager.set(
                CAPABILITY_PTZ,
                value,
                confirm=confirm,
                timeout=timeout,
                reason=f"bounded PTZ move {move.direction.value}",
            )
        except HardwareError:
            await self._safety_stop()
            raise
        if result.outcome in (
            OperationOutcome.FAILED,
            OperationOutcome.STOPPED,
            OperationOutcome.UNVERIFIED,
        ):
            await self._safety_stop()
        return result

    async def goto_preset(self, token: str, *, confirm: bool = False) -> OperationResult:
        """Move to one preset through the audited operation layer.

        A preset move physically moves the camera, so it is a state-changing
        operation: without ``confirm=True`` the operation layer rejects it.
        """
        if not token or not token.strip():
            raise PtzMoveRejectedError("a preset token is required")
        if self._capability(CAPABILITY_PTZ_PRESETS) is None:
            raise PtzUnsupportedError("presets are not exposed by this device")
        return await self._manager.set(
            CAPABILITY_PTZ_PRESETS,
            token,
            confirm=confirm,
            reason=f"goto PTZ preset {token}",
        )

    async def stop(self) -> OperationResult:
        """Stop motion; the provider stop is attempted even if scope refuses."""
        if self._capability(CAPABILITY_PTZ_STOP) is None:
            raise PtzStopUnavailableError("device exposes no stop capability")
        result = await self._manager.set(
            CAPABILITY_PTZ_STOP,
            {},
            confirm=True,
            reason="operator PTZ stop",
        )
        if not result.ok:
            await self._safety_stop()
        return result

    async def emergency_stop(self, reason: str = "operator PTZ emergency stop") -> OperationResult:
        """Latch the emergency stop and command the provider to halt motion.

        This bypasses capability negotiation on purpose: an emergency stop must
        try to stop the camera even when a normal stop write would be refused.
        """
        self._manager.emergency.latch(reason)
        await self._safety_stop()
        return OperationResult(
            outcome=OperationOutcome.STOPPED,
            capability_id=CAPABILITY_PTZ,
            reason=f"emergency stop latched: {self._manager.emergency.reason}",
        )

    async def _safety_stop(self) -> None:
        try:
            provider = self._provider(CAPABILITY_PTZ)
            await provider.stop_operation(CAPABILITY_PTZ)
        except (PtzUnsupportedError, ProviderError):
            return


def _as_float(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)
