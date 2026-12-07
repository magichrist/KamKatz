"""Headless unit tests for the shared TUI screen base.

Everything renders to strings: no TTY, no curses and no network are involved.
"""

from __future__ import annotations

from kamkatz.tui.screens import Action, Screen, register_core_screens
from kamkatz.tui.screens.base import NARROW_WIDTH


class ListScreen(Screen):
    """Minimal concrete screen used to exercise the base behaviour."""

    title = "List"

    def __init__(self, items: list[str] | None = None) -> None:
        super().__init__()
        self.items = list(items or [])

    @property
    def item_count(self) -> int:
        return len(self.items)

    def render(self, width: int, height: int) -> list[str]:
        width, height = self.begin_render(width, height)
        lines = [self.title_line("List", width), self.separator(width)]
        for index, item in enumerate(self.items):
            marker = "▸ " if index == self.selected else "  "
            lines.append(marker + item)
        lines.append(self.prompt_line() or self.status_line())
        return self.fit(lines, width, height)


# ------------------------------------------------------------------ navigation
def test_j_and_k_move_and_clamp() -> None:
    screen = ListScreen(["a", "b", "c"])
    assert screen.handle_key("k") is Action.NONE
    assert screen.selected == 0
    screen.handle_key("j")
    assert screen.selected == 1
    screen.handle_key("j")
    screen.handle_key("j")
    assert screen.selected == 2
    screen.handle_key("k")
    assert screen.selected == 1


def test_g_and_G_jump_to_edges() -> None:
    screen = ListScreen(["a", "b", "c", "d"])
    screen.handle_key("G")
    assert screen.selected == 3
    screen.handle_key("g")
    assert screen.selected == 0


def test_arrow_escape_sequences_are_normalised() -> None:
    screen = ListScreen(["a", "b", "c"])
    screen.handle_key("\x1b[B")
    assert screen.selected == 1
    screen.handle_key("\x1b[A")
    assert screen.selected == 0
    assert Screen.normalize_key("\n") == "\r"
    assert Screen.normalize_key("\x08") == "\x7f"
    assert Screen.normalize_key("\x1b[C") == "l"
    assert Screen.normalize_key("\x1b[D") == "h"


def test_unknown_key_returns_none() -> None:
    assert ListScreen().handle_key("z") is None


# ------------------------------------------------------------------ focus
def test_tab_and_shift_tab_cycle_focus() -> None:
    screen = ListScreen()
    screen.set_focus_targets(["table", "detail", "footer"])
    assert screen.focused == "table"
    screen.handle_key("\t")
    assert screen.focused == "detail"
    screen.handle_key("\t")
    assert screen.focused == "footer"
    screen.handle_key("\t")
    assert screen.focused == "table"
    screen.handle_key("\x1b[Z")
    assert screen.focused == "footer"


def test_h_and_l_move_between_panes() -> None:
    screen = ListScreen()
    screen.set_focus_targets(["identity", "capabilities"])
    screen.handle_key("l")
    assert screen.focused == "capabilities"
    screen.handle_key("h")
    assert screen.focused == "identity"


def test_set_focus_targets_keeps_index_in_range() -> None:
    screen = ListScreen()
    screen.set_focus_targets(["a", "b", "c"])
    screen.focus_next()
    screen.focus_next()
    assert screen.focused == "c"
    screen.set_focus_targets(["only"])
    assert screen.focused == "only"


# ------------------------------------------------------------------ prompts
def test_filter_prompt_applies_on_enter() -> None:
    screen = ListScreen(["a", "b"])
    assert screen.handle_key("/") is Action.SEARCH
    for char in "ab":
        screen.handle_key(char)
    assert screen.prompt is not None
    assert screen.prompt.text == "ab"
    screen.handle_key("\r")
    assert screen.prompt is None
    assert screen.filter_text == "ab"


def test_filter_prompt_cancels_with_escape() -> None:
    screen = ListScreen(["a"])
    screen.handle_key("/")
    screen.handle_key("x")
    screen.handle_key("\x1b")
    assert screen.prompt is None
    assert screen.filter_text == ""


def test_filter_prompt_backspace_edits_text() -> None:
    screen = ListScreen(["a"])
    screen.handle_key("/")
    screen.handle_key("a")
    screen.handle_key("b")
    screen.handle_key("\x7f")
    assert screen.prompt is not None
    assert screen.prompt.text == "a"


def test_command_prompt_reports_unknown_commands() -> None:
    screen = ListScreen()
    screen.handle_key(":")
    assert screen.prompt is not None
    assert screen.prompt.mode == "command"
    for char in "nod":
        screen.handle_key(char)
    screen.handle_key("\r")
    assert screen.status_message == "unknown command: nod"


def test_prompt_line_renders_active_prompt() -> None:
    screen = ListScreen()
    screen.handle_key("/")
    screen.handle_key("h")
    assert screen.prompt_line() == "/h_"


# ------------------------------------------------------------------ marks and actions
def test_space_toggles_multi_select() -> None:
    screen = ListScreen(["a", "b"])
    screen.handle_key(" ")
    assert screen.marked == {0}
    screen.handle_key("j")
    screen.handle_key(" ")
    assert screen.marked == {0, 1}
    screen.handle_key("k")
    screen.handle_key(" ")
    assert screen.marked == {1}


def test_refresh_and_export_return_actions_without_side_effects() -> None:
    screen = ListScreen(["a"])
    assert screen.handle_key("r") is Action.REFRESH
    assert screen.handle_key("e") is Action.EXPORT
    # A refresh key never starts a scan: the base screen has no scan hook at all
    # and the item list is untouched by repeated refreshes.
    screen.handle_key("r")
    screen.handle_key("r")
    assert screen.items == ["a"]


def test_escape_requests_back_navigation() -> None:
    assert ListScreen().handle_key("\x1b") is Action.NAVIGATE_BACK


# ------------------------------------------------------------------ quit
def test_q_quits_when_idle() -> None:
    assert ListScreen().handle_key("q") is Action.QUIT


def test_q_asks_for_confirmation_during_active_run() -> None:
    screen = ListScreen()
    screen.active_run = True
    assert screen.handle_key("q") is Action.NONE
    assert "confirm" in screen.status_message
    assert screen.handle_key("q") is Action.QUIT


def test_quit_confirmation_resets_after_another_key() -> None:
    screen = ListScreen(["a", "b"])
    screen.active_run = True
    screen.handle_key("q")
    screen.handle_key("j")
    assert screen.handle_key("q") is Action.NONE


# ------------------------------------------------------------------ narrow/resize
def test_narrow_detection_uses_eighty_columns() -> None:
    screen = ListScreen(["a"])
    screen.render(NARROW_WIDTH - 1, 10)
    assert screen.is_narrow is True
    assert screen.single_pane() is True
    screen.render(NARROW_WIDTH, 10)
    assert screen.is_narrow is False
    assert screen.single_pane() is False


def test_resize_rerenders_without_stale_dimensions() -> None:
    screen = ListScreen(["a", "b", "c"])
    wide = screen.render(120, 30)
    assert all(len(line) <= 120 for line in wide)
    narrow = screen.render(40, 8)
    assert all(len(line) <= 40 for line in narrow)
    assert len(narrow) <= 8
    again = screen.render(100, 20)
    assert all(len(line) <= 100 for line in again)


def test_render_fits_even_tiny_terminal() -> None:
    screen = ListScreen(["alpha", "beta"])
    lines = screen.render(10, 3)
    assert len(lines) <= 3
    assert all(len(line) <= 10 for line in lines)


# ------------------------------------------------------------------ helpers
def test_window_keeps_selection_visible() -> None:
    screen = ListScreen()
    screen.selected = 50
    assert screen.window(100, 10) == (45, 55)
    assert screen.window(5, 10) == (0, 5)
    assert screen.window(0, 10) == (0, 0)


def test_truncate_pad_and_columns() -> None:
    assert Screen.truncate("abcdef", 4) == "abc…"
    assert Screen.truncate("abc", 4) == "abc"
    assert Screen.truncate("abc", 0) == ""
    assert Screen.pad("ab", 4) == "ab  "
    assert Screen.columns(("a", "bb"), (2, 3)) == "a   bb"


def test_status_line_reports_focus_position_filter_and_marks() -> None:
    screen = ListScreen(["a", "b"])
    screen.set_focus_targets(["table", "detail"])
    screen.filter_text = "hi"
    screen.marked = {0}
    line = screen.status_line()
    assert "focus table" in line
    assert "1/2" in line
    assert "filter:hi" in line
    assert "marked:1" in line
    assert "? help" in line


def test_help_toggle_and_overlay() -> None:
    screen = ListScreen()
    assert screen.handle_key("?") is Action.NONE
    assert screen.help_visible is True
    overlay = screen.render_help(80, 24)
    assert any("next / previous row" in line for line in overlay)
    assert all(len(line) <= 80 for line in overlay)
    screen.handle_key("?")
    assert screen.help_visible is False


def test_key_help_documents_the_keyboard_only_bindings() -> None:
    text = "\n".join(Screen.key_help())
    for expected in ("j / k", "h / l", "/", ":", "Enter", "Esc", "q", "?", "g / G", "Tab", "r", "e"):
        assert expected in text


def test_confidence_and_text_helpers() -> None:
    assert Screen.confidence_value("0.5") == 0.5
    assert Screen.confidence_value(2) == 1.0
    assert Screen.confidence_value(-1) == 0.0
    assert Screen.confidence_value("nope") == 0.0
    assert Screen.text_value(None) == ""


# ------------------------------------------------------------------ registration
class FakeApp:
    def __init__(self) -> None:
        self.registered: dict[str, object] = {}

    def register_screen(self, name: str, screen: object) -> None:
        self.registered[name] = screen


def test_register_core_screens_registers_the_four_screens() -> None:
    app = FakeApp()
    register_core_screens(app)
    assert set(app.registered) == {"assets", "device-detail", "findings", "protocol-inspector"}
    assert all(isinstance(screen, Screen) for screen in app.registered.values())


def test_register_core_screens_accepts_prebuilt_instances() -> None:
    app = FakeApp()
    custom = ListScreen(["x"])
    register_core_screens(app, assets=custom)
    assert app.registered["assets"] is custom
