"""Registration of the Phase 12b workspace screens and narrow-terminal helper.

``register_workspace_screens`` relies only on ``app.register_screen(name,
screen)`` - the same duck-typed contract the core screens use - so the shell
can wire the screens in without importing ``kamkatz.tui.app``.
"""

from __future__ import annotations

from typing import Any

from .base import NARROW_WIDTH, Action, Screen
from .capture import CaptureScreen
from .catalogue import CatalogueScreen
from .dashboard import DashboardScreen
from .firmware import FirmwareScreen
from .hardware import HardwareScreen
from .integrations import IntegrationsScreen
from .live_view import LiveViewScreen
from .replay_lab import ReplayLabScreen
from .reports import ReportsScreen
from .run_monitor import RunMonitorScreen
from .scope_editor import ScopeEditorScreen
from .traffic import TrafficScreen
from .vendor_intel import VendorIntelScreen

__all__ = [
    "SCREEN_NAMES",
    "SinglePaneAdapter",
    "narrow_fallback",
    "register_workspace_screens",
]

#: Screen names registered by :func:`register_workspace_screens`.
SCREEN_NAMES: tuple[str, ...] = (
    "catalogue",
    "firmware",
    "run-monitor",
    "scope-editor",
    "reports",
    "live-view",
    "hardware",
    "capture",
    "traffic",
    "replay-lab",
    "dashboard",
    "vendor-intel",
    "integrations",
)


class SinglePaneAdapter(Screen):
    """Focus-following single-pane view used on narrow terminals.

    The adapter keeps the wrapped screen's state and keys, but renders only
    the focused pane when the screen exposes ``render_pane(pane, width,
    height)``; otherwise it delegates to the screen's own narrow rendering.
    """

    def __init__(self, screen: Screen) -> None:
        super().__init__()
        self.inner = screen

    @property
    def title(self) -> str:  # type: ignore[override]
        base = getattr(self.inner, "title", type(self.inner).__name__)
        pane = getattr(self.inner, "focused", "")
        return f"{base} / {pane}" if pane else base

    def render(self, width: int, height: int) -> list[str]:
        render_pane = getattr(self.inner, "render_pane", None)
        pane = getattr(self.inner, "focused", None)
        if callable(render_pane) and pane:
            lines = render_pane(pane, width, height)
        else:
            lines = self.inner.render(width, height)
        return list(lines) if not isinstance(lines, str) else lines.splitlines()

    def handle_key(self, key: str) -> Action | None:
        return self.inner.handle_key(key)

    def status_line(self) -> str:
        status = ""
        getter = getattr(self.inner, "status_line", None)
        if callable(getter):
            try:
                status = str(getter())
            except Exception:
                status = ""
        return f"{status}  [narrow: single pane]".strip()


def narrow_fallback(screen: Screen, width: int) -> Screen:
    """Return a single-pane view of ``screen`` when ``width`` is narrow.

    On wide terminals the screen is returned untouched.  Below
    :data:`NARROW_WIDTH` the screen is wrapped in a :class:`SinglePaneAdapter`
    so list/detail navigation keeps working one pane at a time.
    """
    if width >= NARROW_WIDTH:
        return screen
    return SinglePaneAdapter(screen)


def register_workspace_screens(
    app: Any,
    *,
    catalogue: Screen | None = None,
    firmware: Screen | None = None,
    run_monitor: Screen | None = None,
    scope_editor: Screen | None = None,
    reports: Screen | None = None,
    live_view: Screen | None = None,
    hardware: Screen | None = None,
    capture: Screen | None = None,
    traffic: Screen | None = None,
    replay_lab: Screen | None = None,
    dashboard: Screen | None = None,
    vendor_intel: Screen | None = None,
    integrations: Screen | None = None,
    help_overlay: Screen | None = None,
) -> None:
    """Register the Phase 12b screens on ``app``.

    ``app`` must expose ``register_screen(name, screen)``.  Pre-configured
    instances may be passed (for example a run monitor attached to a live
    controller, or workspace screens wired to their services); otherwise fresh
    unconfigured screens are registered.
    """
    from ..help import HelpOverlay

    screens: dict[str, Screen] = {
        "catalogue": catalogue if catalogue is not None else CatalogueScreen(),
        "firmware": firmware if firmware is not None else FirmwareScreen(),
        "run-monitor": run_monitor if run_monitor is not None else RunMonitorScreen(),
        "scope-editor": scope_editor if scope_editor is not None else ScopeEditorScreen(),
        "reports": reports if reports is not None else ReportsScreen(),
        "live-view": live_view if live_view is not None else LiveViewScreen(),
        "hardware": hardware if hardware is not None else HardwareScreen(),
        "capture": capture if capture is not None else CaptureScreen(),
        "traffic": traffic if traffic is not None else TrafficScreen(),
        "replay-lab": replay_lab if replay_lab is not None else ReplayLabScreen(),
        "dashboard": dashboard if dashboard is not None else DashboardScreen(),
        "vendor-intel": vendor_intel if vendor_intel is not None else VendorIntelScreen(),
        "integrations": integrations if integrations is not None else IntegrationsScreen(),
        "help": help_overlay if help_overlay is not None else HelpOverlay(),
    }
    for name, screen in screens.items():
        app.register_screen(name, screen)
