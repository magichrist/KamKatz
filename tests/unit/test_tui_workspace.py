"""Headless unit tests for workspace registration and the narrow fallback."""

from __future__ import annotations

from kamkatz.tui.screens.base import Screen
from kamkatz.tui.screens.workspace import (
    SCREEN_NAMES,
    SinglePaneAdapter,
    narrow_fallback,
    register_workspace_screens,
)


class FakeApp:
    """Duck-typed shell: the only method the registration needs."""

    def __init__(self) -> None:
        self.screens: dict[str, Screen] = {}

    def register_screen(self, name: str, screen: Screen) -> None:
        self.screens[name] = screen


class PaneScreen(Screen):
    title = "Panes"

    def __init__(self) -> None:
        super().__init__()
        self.set_focus_targets(["list", "detail"])

    def render(self, width: int, height: int) -> list[str]:
        return [f"wide render {width}x{height}"]

    def render_pane(self, pane: str, width: int, height: int) -> list[str]:
        return [f"pane {pane} {width}x{height}"]

    def status_line(self) -> str:
        return "pane status"


def test_register_workspace_screens_registers_every_name() -> None:
    app = FakeApp()
    register_workspace_screens(app)
    assert set(app.screens) == {*SCREEN_NAMES, "help"}
    assert all(isinstance(screen, Screen) for screen in app.screens.values())


def test_register_workspace_screens_accepts_overrides() -> None:
    app = FakeApp()
    custom = PaneScreen()
    register_workspace_screens(app, catalogue=custom)
    assert app.screens["catalogue"] is custom


def test_wide_width_returns_the_screen_untouched() -> None:
    screen = PaneScreen()
    assert narrow_fallback(screen, 120) is screen


def test_narrow_wraps_and_renders_the_focused_pane() -> None:
    screen = PaneScreen()
    adapter = narrow_fallback(screen, 40)
    assert isinstance(adapter, SinglePaneAdapter)
    assert isinstance(adapter, Screen)
    assert "Panes" in adapter.title
    assert "list" in adapter.title
    assert adapter.render(40, 10) == ["pane list 40x10"]
    assert "single pane" in adapter.status_line()


def test_narrow_delegates_keys_to_the_wrapped_screen() -> None:
    screen = PaneScreen()
    adapter = narrow_fallback(screen, 40)
    adapter.handle_key("\t")
    assert screen.focused == "detail"
    assert adapter.render(40, 10) == ["pane detail 40x10"]


def test_narrow_falls_back_to_the_screen_render_without_pane_support() -> None:
    class Plain(Screen):
        title = "Plain"

        def render(self, width: int, height: int) -> list[str]:
            return [f"plain {width}x{height}"]

    adapter = narrow_fallback(Plain(), 20)
    assert adapter.render(20, 5) == ["plain 20x5"]
