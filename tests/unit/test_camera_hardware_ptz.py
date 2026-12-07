"""Code-only tests for bounded PTZ movement, stop requirements and presets."""

from __future__ import annotations

from collections.abc import Mapping

import pytest

from kamkatz.camera.hardware.capabilities import (
    Capability,
    CapabilityCategory,
    DiscoveryStatus,
)
from kamkatz.camera.hardware.manager import CameraHardwareManager
from kamkatz.camera.hardware.models import (
    ControlState,
    OperationOutcome,
    OperationRequest,
    OperationResult,
    ValidationResult,
    utc_now,
)
from kamkatz.camera.hardware.providers.base import ProviderMetadata
from kamkatz.camera.ptz.controller import (
    PtzController,
    PtzMoveRejectedError,
    PtzStopUnavailableError,
)
from kamkatz.camera.ptz.models import PtzBounds, PtzDirection, PtzMove
from tests.fixtures.scope import permissive_policy

ASSET = "192.0.2.10"


class FakePtzProvider:
    """Normalized PTZ provider whose capabilities can be withheld on purpose."""

    def __init__(
        self,
        *,
        stop: bool = True,
        presets: tuple[str, ...] = ("1", "2"),
    ) -> None:
        self._metadata = ProviderMetadata(
            provider_id="fake-ptz", vendor="Fake", protocol="test", writable=True
        )
        self.stop = stop
        self.preset_tokens = presets
        self.position: dict[str, float] = {"pan": 0.0, "tilt": 0.0, "zoom": 0.0}
        self.writes: list[tuple[str, object]] = []
        self.stops: list[str | None] = []

    @property
    def metadata(self) -> ProviderMetadata:
        return self._metadata

    @property
    def provider_id(self) -> str:
        return self._metadata.provider_id

    async def discover_controls(self) -> list[Capability]:
        capabilities = [
            Capability(
                capability_id="ptz",
                name="PTZ",
                category=CapabilityCategory.PTZ,
                provider=self.provider_id,
                discovery_status=DiscoveryStatus.OBSERVED,
                readable=True,
                writable=True,
                current_value=dict(self.position),
                current_value_at=utc_now(),
            ),
            Capability(
                capability_id="ptz-presets",
                name="PTZ presets",
                category=CapabilityCategory.PRESET,
                provider=self.provider_id,
                discovery_status=DiscoveryStatus.OBSERVED,
                readable=True,
                writable=True,
                current_value=self.preset_tokens,
                current_value_at=utc_now(),
            ),
        ]
        if self.stop:
            capabilities.append(
                Capability(
                    capability_id="ptz-stop",
                    name="PTZ stop",
                    category=CapabilityCategory.PTZ,
                    provider=self.provider_id,
                    discovery_status=DiscoveryStatus.OBSERVED,
                    readable=False,
                    writable=True,
                )
            )
        return capabilities

    async def read_state(self, capability_id: str) -> ControlState:
        if capability_id == "ptz":
            return ControlState(
                capability_id,
                value=dict(self.position),
                readable=True,
                observed_at=utc_now(),
                source=self.provider_id,
            )
        if capability_id == "ptz-presets":
            return ControlState(
                capability_id,
                value=self.preset_tokens,
                readable=True,
                observed_at=utc_now(),
                source=self.provider_id,
            )
        return ControlState.unknown(capability_id, source=self.provider_id)

    async def get_supported_ranges(self, capability_id: str) -> None:
        return None

    async def validate_operation(self, request: OperationRequest) -> ValidationResult:
        if request.capability_id == "ptz":
            value = request.value
            if not isinstance(value, Mapping):
                return ValidationResult.reject("PTZ value must be a mapping")
            if float(value.get("duration", 0.0)) <= 0:
                return ValidationResult.reject("a bounded duration is required")
            return ValidationResult(allowed=True, reason="ok", normalized_value=dict(value))
        if request.capability_id == "ptz-stop":
            return ValidationResult(allowed=True, reason="stop", normalized_value={})
        if request.capability_id == "ptz-presets":
            if request.value not in self.preset_tokens:
                return ValidationResult.reject(f"unknown preset {request.value!r}")
            return ValidationResult(allowed=True, reason="ok", normalized_value=request.value)
        return ValidationResult.reject(f"unsupported control: {request.capability_id!r}")

    async def execute_operation(self, request: OperationRequest) -> OperationResult:
        self.writes.append((request.capability_id, request.value))
        if request.capability_id == "ptz":
            value = request.value
            self.position = {
                axis: float(value.get(axis, 0.0)) for axis in ("pan", "tilt", "zoom")
            }
            after = ControlState(
                "ptz",
                value=dict(self.position),
                readable=True,
                observed_at=utc_now(),
                source=self.provider_id,
            )
        else:
            after = ControlState.unknown(request.capability_id, source=self.provider_id)
        return OperationResult(
            outcome=OperationOutcome.ACCEPTED,
            capability_id=request.capability_id,
            provider=self.provider_id,
            requested_value=request.value,
            after=after,
        )

    async def stop_operation(self, capability_id: str | None = None) -> None:
        self.stops.append(capability_id)


async def _manager(provider: FakePtzProvider) -> CameraHardwareManager:
    manager = CameraHardwareManager(asset_id=ASSET, policy=permissive_policy(ASSET))
    manager.register_provider(provider)
    await manager.discover()
    return manager


# ------------------------------------------------------------------ models


def test_ptz_move_is_bounded_and_validated() -> None:
    with pytest.raises(ValueError):
        PtzMove(PtzDirection.LEFT, speed=0.0)
    with pytest.raises(ValueError):
        PtzMove(PtzDirection.LEFT, speed=1.5)
    with pytest.raises(ValueError):
        PtzMove(PtzDirection.LEFT, duration_seconds=0.0)
    with pytest.raises(ValueError):
        PtzMove(PtzDirection.LEFT, duration_seconds=31.0)
    move = PtzMove(PtzDirection.RIGHT, speed=0.5, duration_seconds=1.5)
    assert move.to_dict()["direction"] == "right"


def test_ptz_bounds_clamp_speed_and_position() -> None:
    bounds = PtzBounds(max_speed=0.5, pan_min=-0.2, pan_max=0.8)
    move = PtzMove(PtzDirection.RIGHT, speed=1.0)
    assert move.components(bounds) == {"pan": 0.5}
    left = PtzMove(PtzDirection.LEFT, speed=1.0)
    assert left.components(bounds) == {"pan": -0.2}
    assert bounds.clamp("tilt", 9.0) == 1.0
    with pytest.raises(ValueError):
        PtzBounds(pan_min=1.0, pan_max=-1.0)


# ------------------------------------------------------------------ stop requirements


async def test_movement_is_refused_without_a_stop_path() -> None:
    provider = FakePtzProvider(stop=False)
    controller = PtzController(await _manager(provider))
    assert controller.stop_available is False
    assert controller.can_move is False
    with pytest.raises(PtzStopUnavailableError):
        await controller.move(PtzMove(PtzDirection.LEFT), confirm=True)
    assert provider.writes == []


async def test_unattended_movement_requires_a_verified_stop() -> None:
    provider = FakePtzProvider()
    manager = await _manager(provider)
    unverified = PtzController(manager)
    with pytest.raises(PtzStopUnavailableError):
        await unverified.move(PtzMove(PtzDirection.UP), confirm=True, unattended=True)

    verified = PtzController(manager, stop_verified=True)
    result = await verified.move(
        PtzMove(PtzDirection.UP, speed=0.5, duration_seconds=0.5),
        confirm=True,
        unattended=True,
    )
    assert result.ok


async def test_discovery_never_moves_the_camera() -> None:
    provider = FakePtzProvider()
    await _manager(provider)
    assert provider.writes == []
    assert provider.stops == []


# ------------------------------------------------------------------ moves


async def test_move_is_duration_bounded_and_sent_through_the_operation_layer() -> None:
    provider = FakePtzProvider()
    controller = PtzController(await _manager(provider))
    result = await controller.move(
        PtzMove(PtzDirection.RIGHT, speed=0.5, duration_seconds=0.75), confirm=True
    )
    assert result.ok
    capability_id, value = provider.writes[-1]
    assert capability_id == "ptz"
    assert value["pan"] == pytest.approx(0.5)
    assert value["duration"] == pytest.approx(0.75)
    assert value["duration"] <= 30.0


async def test_move_without_confirm_is_rejected() -> None:
    provider = FakePtzProvider()
    controller = PtzController(await _manager(provider))
    result = await controller.move(PtzMove(PtzDirection.LEFT, duration_seconds=0.5))
    assert result.outcome is OperationOutcome.REJECTED
    assert "confirmation" in result.reason
    assert provider.writes == []


async def test_stop_direction_must_use_stop() -> None:
    provider = FakePtzProvider()
    controller = PtzController(await _manager(provider))
    with pytest.raises(PtzMoveRejectedError):
        await controller.move(PtzMove(PtzDirection.STOP), confirm=True)


# ------------------------------------------------------------------ presets and stop


async def test_presets_are_listed_and_goto_is_audited() -> None:
    provider = FakePtzProvider(presets=("1", "2", "3"))
    controller = PtzController(await _manager(provider))
    presets = await controller.presets()
    assert [preset.token for preset in presets] == ["1", "2", "3"]

    result = await controller.goto_preset("2", confirm=True)
    assert result.ok
    assert provider.writes[-1] == ("ptz-presets", "2")

    rejected = await controller.goto_preset("99", confirm=True)
    assert rejected.outcome is OperationOutcome.REJECTED
    assert "unknown preset" in rejected.reason


async def test_stop_sends_a_stop_and_falls_back_to_the_provider() -> None:
    provider = FakePtzProvider()
    controller = PtzController(await _manager(provider))
    result = await controller.stop()
    assert result.ok
    assert provider.writes[-1][0] == "ptz-stop"


async def test_status_reads_position_without_moving() -> None:
    provider = FakePtzProvider()
    provider.position = {"pan": 0.25, "tilt": -0.5, "zoom": 1.0}
    controller = PtzController(await _manager(provider))
    status = await controller.status()
    assert status.pan == pytest.approx(0.25)
    assert status.tilt == pytest.approx(-0.5)
    assert status.zoom == pytest.approx(1.0)
    assert provider.writes == []
