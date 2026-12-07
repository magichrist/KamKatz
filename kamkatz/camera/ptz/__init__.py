"""Bounded PTZ control: movement, presets and stop paths.

* :mod:`~.models` - directions, device bounds, status, presets and bounded moves
* :mod:`~.controller` - issues only stoppable, duration-bounded moves through
  the audited hardware operation layer
"""

from __future__ import annotations

from .controller import (
    PtzController,
    PtzError,
    PtzMoveRejectedError,
    PtzStopUnavailableError,
    PtzUnsupportedError,
)
from .models import (
    MAX_PTZ_DURATION,
    PtzBounds,
    PtzDirection,
    PtzMove,
    PtzPreset,
    PtzStatus,
)

__all__ = [
    "MAX_PTZ_DURATION",
    "PtzBounds",
    "PtzController",
    "PtzDirection",
    "PtzError",
    "PtzMove",
    "PtzMoveRejectedError",
    "PtzPreset",
    "PtzStatus",
    "PtzStopUnavailableError",
    "PtzUnsupportedError",
]
