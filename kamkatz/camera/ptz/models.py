"""PTZ value objects: directions, bounds, status, presets and bounded moves.

A :class:`PtzMove` cannot express an unbounded movement: duration and speed are
validated here, then clamped to the device's own ranges by the controller.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

__all__ = [
    "MAX_PTZ_DURATION",
    "PtzBounds",
    "PtzDirection",
    "PtzMove",
    "PtzPreset",
    "PtzStatus",
    "utc_now",
]

#: Longest single movement the PTZ layer will issue (seconds).
MAX_PTZ_DURATION = 30.0


def utc_now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class PtzDirection(str, Enum):
    """Direction of one PTZ move."""

    LEFT = "left"
    RIGHT = "right"
    UP = "up"
    DOWN = "down"
    ZOOM_IN = "zoom-in"
    ZOOM_OUT = "zoom-out"
    STOP = "stop"


@dataclass(frozen=True, slots=True)
class PtzBounds:
    """Device-reported PTZ ranges, normalized or in device units.

    Defaults are the ONVIF normalized space (``-1..1``).  Missing device data
    keeps the conservative default rather than assuming a wider range.
    """

    pan_min: float = -1.0
    pan_max: float = 1.0
    tilt_min: float = -1.0
    tilt_max: float = 1.0
    zoom_min: float = -1.0
    zoom_max: float = 1.0
    max_speed: float = 1.0
    space_uri: str = ""
    units: str = "normalized"

    def __post_init__(self) -> None:
        for axis in ("pan", "tilt", "zoom"):
            low = getattr(self, f"{axis}_min")
            high = getattr(self, f"{axis}_max")
            if low > high:
                raise ValueError(f"{axis}_min must not exceed {axis}_max")
        if not 0 < self.max_speed <= 1.0:
            raise ValueError("max_speed must be within (0, 1]")

    def clamp_speed(self, value: float) -> float:
        """Clamp a normalized speed magnitude to the device maximum."""
        return max(0.0, min(abs(float(value)), self.max_speed))

    def clamp(self, axis: str, value: float) -> float:
        """Clamp a position/speed component to the device range for ``axis``."""
        if axis not in ("pan", "tilt", "zoom"):
            raise ValueError(f"unknown PTZ axis: {axis!r}")
        low = getattr(self, f"{axis}_min")
        high = getattr(self, f"{axis}_max")
        return max(low, min(high, float(value)))

    def axis_range(self, axis: str) -> dict[str, float]:
        """Machine-readable range for one axis."""
        if axis not in ("pan", "tilt", "zoom"):
            raise ValueError(f"unknown PTZ axis: {axis!r}")
        return {
            "min": getattr(self, f"{axis}_min"),
            "max": getattr(self, f"{axis}_max"),
            "units": self.units,
        }


@dataclass(frozen=True, slots=True)
class PtzStatus:
    """Point-in-time PTZ position and motion state."""

    pan: float | None = None
    tilt: float | None = None
    zoom: float | None = None
    moving: bool | None = None
    move_status: str = ""
    fault: str | None = None
    observed_at: str = field(default_factory=utc_now)

    @property
    def position_known(self) -> bool:
        return self.pan is not None or self.tilt is not None or self.zoom is not None

    def to_dict(self) -> dict[str, Any]:
        return {
            "pan": self.pan,
            "tilt": self.tilt,
            "zoom": self.zoom,
            "moving": self.moving,
            "move_status": self.move_status,
            "fault": self.fault,
            "observed_at": self.observed_at,
        }


@dataclass(frozen=True, slots=True)
class PtzPreset:
    """One stored PTZ preset."""

    token: str
    name: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.token, str) or not self.token.strip():
            raise ValueError("preset token must be a non-empty string")

    def to_dict(self) -> dict[str, str]:
        return {"token": self.token, "name": self.name}


@dataclass(frozen=True, slots=True)
class PtzMove:
    """One bounded PTZ move: direction, normalized speed and duration.

    There is deliberately no "continuous" variant - an unattended infinite move
    is not representable.
    """

    direction: PtzDirection
    speed: float = 0.5
    duration_seconds: float = 1.0

    def __post_init__(self) -> None:
        if not isinstance(self.direction, PtzDirection):
            object.__setattr__(self, "direction", PtzDirection(self.direction))
        if isinstance(self.speed, bool) or not isinstance(self.speed, (int, float)):
            raise ValueError("speed must be a number")
        if not 0 < float(self.speed) <= 1.0:
            raise ValueError("speed must be within (0, 1]")
        if isinstance(self.duration_seconds, bool) or not isinstance(
            self.duration_seconds, (int, float)
        ):
            raise ValueError("duration_seconds must be a number")
        if not 0 < float(self.duration_seconds) <= MAX_PTZ_DURATION:
            raise ValueError(f"duration_seconds must be within (0, {MAX_PTZ_DURATION:g}]")

    def components(self, bounds: PtzBounds) -> dict[str, float]:
        """Pan/tilt/zoom velocity components for this move, clamped to bounds."""
        speed = bounds.clamp_speed(self.speed)
        axes = {
            PtzDirection.LEFT: {"pan": -speed},
            PtzDirection.RIGHT: {"pan": speed},
            PtzDirection.UP: {"tilt": speed},
            PtzDirection.DOWN: {"tilt": -speed},
            PtzDirection.ZOOM_IN: {"zoom": speed},
            PtzDirection.ZOOM_OUT: {"zoom": -speed},
        }
        chosen = axes.get(self.direction, {})
        return {axis: bounds.clamp(axis, value) for axis, value in chosen.items()}

    def to_dict(self) -> dict[str, Any]:
        return {
            "direction": self.direction.value,
            "speed": self.speed,
            "duration_seconds": self.duration_seconds,
        }
