"""The TUI stays usable at narrow terminal dimensions."""

from __future__ import annotations

import curses

import pytest

from kamkatz.tui.app import KAMKATZTUI
from kamkatz.tui.screens.core import register_core_screens
from kamkatz.tui.screens.workspace import register_workspace_screens

NARROW_SIZES = ((40, 12), (20, 8), (10, 5))


class FakeApp:
    def __init__(self) -> None:
        self.screens = {}

    def register_screen(self, name, screen) -> None:
        self.screens[name] = screen


def _registered_screens() -> dict[str, object]:
    app = FakeApp()
    register_core_screens(app)
    register_workspace_screens(app)
    return app.screens


@pytest.mark.parametrize("width,height", NARROW_SIZES)
def test_every_registered_screen_renders_without_crashing(width: int, height: int) -> None:
    for name, screen in _registered_screens().items():
        lines = screen.render(width, height)
        assert isinstance(lines, list), name
        assert all(isinstance(line, str) for line in lines), name


@pytest.mark.parametrize("width,height", NARROW_SIZES)
def test_new_workspace_screens_fit_the_requested_width(width: int, height: int) -> None:
    screens = _registered_screens()
    for name in ("dashboard", "vendor-intel", "integrations"):
        lines = screens[name].render(width, height)
        assert lines
        for line in lines:
            assert len(line) <= width, (name, line)


class FakeStdscr:
    """Minimal curses window that enforces the same bounds the real one does."""

    def __init__(self, height: int, width: int) -> None:
        self.height = height
        self.width = width

    def erase(self) -> None:
        return None

    def getmaxyx(self) -> tuple[int, int]:
        return self.height, self.width

    def addstr(self, row: int, col: int, text: str, attr: int = 0) -> None:
        if row < 0 or row >= self.height or col < 0 or col >= self.width:
            raise curses.error("out of bounds")
        if col + len(text) > self.width:
            raise curses.error("line too long")

    def refresh(self) -> None:
        return None


@pytest.mark.parametrize("width,height", NARROW_SIZES)
def test_shell_draws_home_palette_dashboard_and_integrations_at_narrow_size(
    width: int, height: int
) -> None:
    shell = KAMKATZTUI()
    shell.stdscr = FakeStdscr(height, width)

    shell.screen = "home"
    shell._draw()

    shell._handle_key(ord(":"))
    assert shell.palette is not None
    shell._draw()
    shell._handle_key(27)
    assert shell.palette is None

    for screen in ("dashboard", "vendor-intel", "integrations", "live-view", "traffic"):
        shell.screen = screen
        shell._draw()


@pytest.mark.parametrize("width,height", NARROW_SIZES)
def test_shell_draws_the_confirmation_screen_at_narrow_size(width: int, height: int) -> None:
    from kamkatz.tui.screens.confirmation import ConfirmationRequest, ConfirmationScreen

    shell = KAMKATZTUI()
    shell.stdscr = FakeStdscr(height, width)
    shell.confirmation = ConfirmationScreen(
        ConfirmationRequest(
            target="cam-7",
            operation="reboot device",
            scope="engagement #3",
            impact="camera offline for ~60s",
        )
    )
    shell.screen = "confirmation"
    shell._draw()
