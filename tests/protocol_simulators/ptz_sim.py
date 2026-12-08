"""Deterministic PTZ device simulator focused on safety behaviour.

Models the parts of a PTZ head that matter for safety: position integration,
hard clamping to the device bounds, a required stop path and post-stop inertia
that must never carry the head outside its bounds.

It deliberately reuses the real value objects
(:class:`kamkatz.camera.ptz.models.PtzBounds` / ``PtzMove``), so a test proves
the clamping logic the controller relies on, not a private reimplementation.
No socket is opened and no wall clock is read.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from kamkatz.camera.ptz.models import PtzBounds, PtzDirection, PtzMove, PtzStatus

__all__ = ["PTZSimulator"]

AXES = ("pan", "tilt", "zoom")


@dataclass
class PTZSimulator:
    """One simulated PTZ head.

    ``move`` integrates a bounded :class:`PtzMove` over discrete
    ``step_seconds`` ticks and clamps every axis.  ``stop_supported=False``
    models a head with no reliable stop path: movement is refused instead of
    issued.
    """

    bounds: PtzBounds = field(default_factory=PtzBounds)
    stop_supported: bool = True
    step_seconds: float = 0.5
    inertia_ticks: int = 0
    pan: float = 0.0
    tilt: float = 0.0
    zoom: float = 0.0
    moving: bool = False
    latched: bool = False
    stop_count: int = 0
    refused_moves: int = 0
    max_steps: int = 4096
    _velocity: dict[str, float] = field(default_factory=dict, repr=False)
    positions: list[tuple[float, float, float]] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        if self.step_seconds <= 0:
            raise ValueError("step_seconds must be positive")
        self._clamp()

    # ------------------------------------------------------------------ helpers
    def _get(self, axis: str) -> float:
        return getattr(self, axis)

    def _set(self, axis: str, value: float) -> None:
        setattr(self, axis, self.bounds.clamp(axis, value))

    def _clamp(self) -> None:
        for axis in AXES:
            self._set(axis, self._get(axis))

    def _record(self) -> None:
        self.positions.append((self.pan, self.tilt, self.zoom))

    def within_bounds(self) -> bool:
        """True when every axis sits inside its configured range."""
        return all(
            self.bounds.axis_range(axis)["min"]
            <= self._get(axis)
            <= self.bounds.axis_range(axis)["max"]
            for axis in AXES
        )

    # ------------------------------------------------------------------ motion
    def move(self, move: PtzMove, *, ticks: int | None = None) -> bool:
        """Integrate one bounded move; returns False when it was refused."""
        if not isinstance(move, PtzMove):
            raise TypeError("move must be a PtzMove")
        if move.direction is PtzDirection.STOP:
            raise ValueError("a STOP move must be issued through stop()")
        if not self.stop_supported:
            self.refused_moves += 1
            return False
        if self.latched:
            self.refused_moves += 1
            return False
        components = move.components(self.bounds)
        if ticks is None:
            ticks = max(1, round(move.duration_seconds / self.step_seconds))
        ticks = max(0, min(int(ticks), self.max_steps))
        self._velocity = dict(components)
        for _ in range(ticks):
            for axis, velocity in components.items():
                self._set(axis, self._get(axis) + velocity * self.step_seconds)
        self.moving = bool(components)
        self._record()
        return True

    def stop(self) -> None:
        """Stop motion, applying inertia but never leaving the bounds."""
        self.stop_count += 1
        velocity = dict(self._velocity)
        self._velocity = {}
        for _ in range(max(0, self.inertia_ticks)):
            for axis, value in velocity.items():
                self._set(axis, self._get(axis) + value * self.step_seconds)
        self.moving = False
        self._record()

    def emergency_stop(self) -> None:
        """Latch the head and halt motion regardless of capability state."""
        self.latched = True
        self.moving = False
        self._velocity = {}
        self._record()

    # ------------------------------------------------------------------ reads
    def status(self) -> PtzStatus:
        return PtzStatus(
            pan=self.pan,
            tilt=self.tilt,
            zoom=self.zoom,
            moving=self.moving,
            move_status="MOVING" if self.moving else "IDLE",
        )

    def snapshot(self) -> dict[str, float]:
        return {"pan": self.pan, "tilt": self.tilt, "zoom": self.zoom}
