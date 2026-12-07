"""Registration of the core screens on a duck-typed TUI application.

``register_core_screens`` only relies on the app exposing
``register_screen(name, screen)``; it never imports ``kamkatz.tui.app``, so
the shell can wire the screens in without a circular dependency.
"""

from __future__ import annotations

from typing import Any

from .assets import AssetsScreen
from .base import Screen
from .device_detail import DeviceDetailScreen
from .findings import FindingsScreen
from .protocol_inspector import ProtocolInspectorScreen

__all__ = ["register_core_screens"]

#: Screen name -> factory used when the caller does not pass an instance.
SCREEN_NAMES: tuple[str, ...] = ("assets", "device-detail", "findings", "protocol-inspector")


def register_core_screens(
    app: Any,
    *,
    assets: Screen | None = None,
    device_detail: Screen | None = None,
    findings: Screen | None = None,
    protocol_inspector: Screen | None = None,
) -> None:
    """Register the Phase 12a screens on ``app``.

    ``app`` must expose ``register_screen(name, screen)``.  Callers may pass
    pre-configured screen instances (for example a findings screen wired to the
    engagement's suppression service); otherwise fresh, empty screens are
    registered.
    """
    screens: dict[str, Screen] = {
        "assets": assets if assets is not None else AssetsScreen(),
        "device-detail": device_detail if device_detail is not None else DeviceDetailScreen(),
        "findings": findings if findings is not None else FindingsScreen(),
        "protocol-inspector": (
            protocol_inspector if protocol_inspector is not None else ProtocolInspectorScreen()
        ),
    }
    for name, screen in screens.items():
        app.register_screen(name, screen)
