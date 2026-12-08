"""Shared screen primitives for the keyboard-first TUI.

A screen is a pure state machine: :meth:`Screen.render` turns the current state
into a list of plain-text lines and :meth:`Screen.handle_key` translates one
key press into an :class:`Action`.  Screens never open sockets, run scanners or
write files directly - every piece of data arrives through the shared service
objects passed to the constructor.  That keeps the TUI a thin client of the
same services the CLI uses (spec/06 section 4).

Keys are strings rather than ``curses`` integers so the whole screen layer is
testable headlessly: ``"j"``, ``"\\x1b"`` (Esc), ``"\\t"`` (Tab) and
``"\\x1b[Z"`` (Shift-Tab) are the canonical spellings, and the usual terminal
escape sequences are normalised by :meth:`Screen.normalize_key`.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any

__all__ = ["KEYMAP", "NARROW_WIDTH", "Action", "PromptState", "Screen"]

#: Terminals narrower than this collapse to a single-pane list/detail layout.
NARROW_WIDTH = 80

#: Documented, screen-independent key map (spec/06 section 4).  Every binding
#: is keyboard-only; no action requires a mouse.
KEYMAP: Mapping[str, str] = MappingProxyType(
    {
        "j / k": "next / previous row",
        "h / l": "previous / next pane or level",
        "/": "filter the current view",
        ":": "command palette",
        "Enter": "open / select",
        "Esc": "back / cancel",
        "q": "close screen / quit (confirms during an active run)",
        "?": "help / key bindings",
        "g / G": "top / bottom",
        "Tab / Shift-Tab": "focus next / previous control",
        "Space": "multi-select",
        "r": "refresh local view (never rescans)",
        "p": "plan / profile",
        "e": "export selection",
    }
)


class Action(str, Enum):
    """What the shell should do after a screen handled a key."""

    NAVIGATE_BACK = "navigate-back"
    NAVIGATE_FORWARD = "navigate-forward"
    REFRESH = "refresh"
    QUIT = "quit"
    SEARCH = "search"
    EXPORT = "export"
    CONFIRM = "confirm"
    NONE = "none"


@dataclass(slots=True)
class PromptState:
    """An in-progress text prompt (filter, command palette, screen-specific)."""

    mode: str
    text: str = ""


class Screen:
    """Base class for every TUI screen.

    Subclasses implement :meth:`render` and may override :meth:`activate`,
    :meth:`prompt_committed` or the movement hooks.  The base class already
    provides Vim-like navigation, focus management, filtering, command entry,
    multi-select, narrow-terminal detection and the active-run quit guard.
    """

    title = "screen"

    #: Terminal escape sequences normalised to their canonical key.
    _ESCAPE_ALIASES: Mapping[str, str] = MappingProxyType(
        {
            "\n": "\r",
            "\x08": "\x7f",
            "\x1b[A": "k",
            "\x1b[B": "j",
            "\x1b[C": "l",
            "\x1b[D": "h",
        }
    )

    def __init__(self) -> None:
        self.width = 100
        self.height = 30
        self.selected = 0
        self.marked: set[int] = set()
        self.filter_text = ""
        self.prompt: PromptState | None = None
        self.status_message = ""
        self.help_visible = False
        #: Set by the shell while a scan run is active; quitting then needs a
        #: second confirmation so an operator cannot drop a run by accident.
        self.active_run = False
        self._quit_armed = False
        self._focus_targets: list[str] = ["main"]
        self._focus_index = 0

    # ------------------------------------------------------------------ geometry
    def begin_render(self, width: int, height: int) -> tuple[int, int]:
        """Record the terminal size for this frame and return the sanitized size."""
        self.width = max(1, int(width))
        self.height = max(1, int(height))
        return self.width, self.height

    @property
    def is_narrow(self) -> bool:
        """True when the terminal is too narrow for a side-by-side layout."""
        return self.width < NARROW_WIDTH

    def single_pane(self) -> bool:
        """True when screens should fall back to a single-pane list/detail mode."""
        return self.is_narrow

    # ------------------------------------------------------------------ focus
    @property
    def focus_targets(self) -> tuple[str, ...]:
        return tuple(self._focus_targets)

    @property
    def focused(self) -> str:
        """Name of the pane or control that currently owns the focus."""
        return self._focus_targets[self._focus_index]

    def set_focus_targets(self, targets: Sequence[str]) -> None:
        """Replace the focus ring, keeping the current index when possible."""
        cleaned = [str(target) for target in targets if str(target)]
        self._focus_targets = cleaned or ["main"]
        self._focus_index = min(self._focus_index, len(self._focus_targets) - 1)

    def focus_next(self) -> None:
        self._focus_index = (self._focus_index + 1) % len(self._focus_targets)

    def focus_prev(self) -> None:
        self._focus_index = (self._focus_index - 1) % len(self._focus_targets)

    # ------------------------------------------------------------------ selection
    @property
    def item_count(self) -> int:
        """Number of selectable rows in the current view."""
        return 0

    def move_down(self) -> None:
        if self.item_count:
            self.selected = min(self.selected + 1, self.item_count - 1)

    def move_up(self) -> None:
        self.selected = max(self.selected - 1, 0)

    def move_top(self) -> None:
        self.selected = 0

    def move_bottom(self) -> None:
        self.selected = max(0, self.item_count - 1)

    def toggle_mark(self) -> None:
        """Toggle multi-selection on the current row."""
        if not self.item_count:
            return
        if self.selected in self.marked:
            self.marked.discard(self.selected)
        else:
            self.marked.add(self.selected)

    def window(self, count: int, visible: int) -> tuple[int, int]:
        """Return the ``[start, end)`` slice that keeps the selection on screen."""
        if count <= 0 or visible <= 0:
            return 0, 0
        visible = min(visible, count)
        start = min(max(0, self.selected - visible // 2), count - visible)
        return start, start + visible

    # ------------------------------------------------------------------ prompts
    def start_prompt(self, mode: str) -> None:
        self.prompt = PromptState(mode=mode)

    def prompt_line(self) -> str:
        """Render the active prompt, or an empty string when none is active."""
        if self.prompt is None:
            return ""
        labels = {"filter": "/", "command": ":"}
        label = labels.get(self.prompt.mode, f"{self.prompt.mode}: ")
        return f"{label}{self.prompt.text}_"

    def prompt_committed(self, mode: str, text: str) -> None:
        """Apply a submitted prompt; screens extend this for their own modes."""
        if mode == "filter":
            self.filter_text = text.strip()
        elif mode == "command":
            self.apply_command(text.strip())

    def apply_command(self, command: str) -> None:
        """Handle a command-palette entry; the base screen knows no commands."""
        if command:
            self.status_message = f"unknown command: {command}"

    # ------------------------------------------------------------------ keys
    @classmethod
    def normalize_key(cls, key: str) -> str:
        """Map terminal escape sequences and aliases onto canonical keys."""
        return cls._ESCAPE_ALIASES.get(key, key)

    def handle_key(self, key: str) -> Action | None:
        """Handle one key press.

        Returns the :class:`Action` the shell should perform, :data:`Action.NONE`
        when the screen consumed the key, or ``None`` when the key is unknown.
        """
        key = self.normalize_key(key)
        if self.prompt is not None:
            return self._handle_prompt(key)

        if key != "q":
            self._quit_armed = False

        if key == "q":
            return self._quit_action()
        if key == "\x1b":
            return Action.NAVIGATE_BACK
        if key == "j":
            self.move_down()
            return Action.NONE
        if key == "k":
            self.move_up()
            return Action.NONE
        if key == "g":
            self.move_top()
            return Action.NONE
        if key == "G":
            self.move_bottom()
            return Action.NONE
        if key == "h":
            self.focus_prev()
            return Action.NONE
        if key == "l":
            self.focus_next()
            return Action.NONE
        if key == "\t":
            self.focus_next()
            return Action.NONE
        if key == "\x1b[Z":
            self.focus_prev()
            return Action.NONE
        if key == "/":
            self.start_prompt("filter")
            return Action.SEARCH
        if key == ":":
            self.start_prompt("command")
            return Action.NONE
        if key == " ":
            self.toggle_mark()
            return Action.NONE
        if key == "r":
            return Action.REFRESH
        if key == "e":
            return Action.EXPORT
        if key == "p":
            return Action.NONE
        if key == "?":
            self.help_visible = not self.help_visible
            return Action.NONE
        if key == "\r":
            return self.activate()
        return None

    def activate(self) -> Action:
        """Enter pressed: open the selected row (screens override)."""
        return Action.NONE

    def _handle_prompt(self, key: str) -> Action:
        prompt = self.prompt
        if prompt is None:  # pragma: no cover - guarded by the caller
            return Action.NONE
        if key == "\x1b":
            if prompt.mode == "filter":
                self.filter_text = ""
            self.prompt = None
            return Action.NONE
        if key == "\r":
            self.prompt = None
            self.prompt_committed(prompt.mode, prompt.text)
            return Action.NONE
        if key == "\x7f":
            prompt.text = prompt.text[:-1]
            return Action.NONE
        if len(key) == 1 and key.isprintable():
            prompt.text += key
        return Action.NONE

    def _quit_action(self) -> Action:
        if self.active_run and not self._quit_armed:
            self._quit_armed = True
            self.status_message = "an active run is in progress - press q again to confirm quit"
            return Action.NONE
        return Action.QUIT

    # ------------------------------------------------------------------ status
    def status_line(self) -> str:
        """One-line summary: focus, position, filters, marks and hints."""
        parts: list[str] = []
        if len(self._focus_targets) > 1:
            parts.append(f"focus {self.focused}")
        count = self.item_count
        if count:
            parts.append(f"{min(self.selected + 1, count)}/{count}")
        if self.filter_text:
            parts.append(f"filter:{self.filter_text}")
        if self.marked:
            parts.append(f"marked:{len(self.marked)}")
        if self.status_message:
            parts.append(self.status_message)
        parts.append("? help")
        return "  ".join(parts)

    @classmethod
    def key_help(cls) -> list[str]:
        """The documented key bindings, one line per binding."""
        return [f"{keys:<16} {description}" for keys, description in KEYMAP.items()]

    def render_help(self, width: int, height: int) -> list[str]:
        """Plain-text help overlay shared by every screen."""
        self.begin_render(width, height)
        lines = [
            self.title_line("Help", width),
            self.separator(width),
            *self.key_help(),
            "",
            "? close   Esc back   q quit",
        ]
        return self.fit(lines, width, height)

    # ------------------------------------------------------------------ rendering helpers
    def render(self, width: int, height: int) -> list[str]:
        """Render the screen as plain-text lines; subclasses must implement it."""
        raise NotImplementedError(f"{type(self).__name__} must implement render()")

    @classmethod
    def title_line(cls, text: str, width: int) -> str:
        return cls.truncate(f"KAMKATZ / {text}", width)

    @staticmethod
    def separator(width: int, char: str = "─") -> str:
        return char * max(0, width)

    @staticmethod
    def truncate(text: str, width: int) -> str:
        """Clip ``text`` to ``width`` columns, marking a real cut with an ellipsis."""
        text = str(text)
        if width <= 0:
            return ""
        if len(text) <= width:
            return text
        if width == 1:
            return text[:1]
        return text[: width - 1] + "…"

    @staticmethod
    def pad(text: str, width: int) -> str:
        """Truncate then right-pad ``text`` to exactly ``width`` columns."""
        clipped = Screen.truncate(text, width)
        return clipped + " " * max(0, width - len(clipped))

    @staticmethod
    def columns(cells: Sequence[str], widths: Sequence[int], gap: int = 2) -> str:
        """Format one table row with fixed column widths."""
        parts = [Screen.pad(str(cell), width) for cell, width in zip(cells, widths, strict=False)]
        return (" " * gap).join(parts).rstrip()

    @staticmethod
    def fit(lines: Iterable[str], width: int, height: int | None = None) -> list[str]:
        """Clip every line to ``width`` and the list to ``height`` rows."""
        fitted = [Screen.truncate(line, width) for line in lines]
        if height is not None:
            fitted = fitted[: max(0, height)]
        return fitted

    @staticmethod
    def text_value(value: Any) -> str:
        """Render a model field (enum, datetime, None, ...) as display text."""
        value = getattr(value, "value", value)
        if value is None:
            return ""
        return str(value)

    @staticmethod
    def confidence_value(value: Any) -> float:
        """Coerce a stored confidence to ``[0.0, 1.0]`` without raising."""
        try:
            number = float(value)
        except (TypeError, ValueError):
            return 0.0
        return min(1.0, max(0.0, number))
