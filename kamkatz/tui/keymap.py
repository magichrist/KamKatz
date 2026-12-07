"""Canonical keyboard bindings for the KAMKATZ TUI.

Every TUI action is reachable from the keyboard.  Bindings are organised by
context: ``global`` defaults apply everywhere, and a context (a focused text
input, an active run, a confirmation dialog) can override or suppress them.
This module is pure data plus lookup logic - it never touches a terminal.

Spellings are human-readable (``"Enter"``, ``"Esc"``, ``"Tab"``); raw terminal
keys (``"\\r"``, ``"\\x1b"``, ``"\\t"``) are normalised on lookup, so callers can
pass whatever their input loop produced.
"""

from __future__ import annotations

from collections.abc import Mapping

__all__ = [
    "ACTION_DESCRIPTIONS",
    "CONFIRM",
    "DEFAULT_BINDINGS",
    "DETAIL",
    "GLOBAL",
    "HELP",
    "LIST",
    "RUN_ACTIVE",
    "TEXT_INPUT",
    "Keymap",
    "normalize_key",
]

#: Named contexts a binding can live in.
GLOBAL = "global"
LIST = "list"
DETAIL = "detail"
HELP = "help"
RUN_ACTIVE = "run-active"
CONFIRM = "confirm"
TEXT_INPUT = "text-input"

#: Context -> key -> action.  Later contexts override global bindings for the
#: same key while they are active.
DEFAULT_BINDINGS: Mapping[str, Mapping[str, str]] = {
    GLOBAL: {
        "j": "move-down",
        "Down": "move-down",
        "k": "move-up",
        "Up": "move-up",
        "h": "pane-left",
        "Left": "pane-left",
        "l": "pane-right",
        "Right": "pane-right",
        "/": "filter",
        ":": "command",
        "Enter": "open",
        "Esc": "back",
        "q": "quit",
        "?": "help",
        "g": "top",
        "G": "bottom",
        "Tab": "focus-next",
        "Shift-Tab": "focus-prev",
        "Space": "select",
        "r": "refresh",
        "p": "plan",
        "e": "export",
    },
    LIST: {},
    DETAIL: {
        "j": "scroll-down",
        "k": "scroll-up",
    },
    HELP: {
        "?": "close",
        "Esc": "close",
        "q": "close",
    },
    # An active run makes quitting a two-step decision: q is never a plain quit
    # while probes are still being scheduled.
    RUN_ACTIVE: {
        "q": "quit-confirm",
        "x": "cancel-run",
        "c": "cancel-run",
    },
    CONFIRM: {
        "y": "confirm-yes",
        "Enter": "confirm-yes",
        "n": "confirm-no",
        "Esc": "confirm-no",
    },
    # While a text input owns the keyboard only navigation keys keep meaning;
    # printable keys (including j, q, ?, / and Space) go to the field.
    TEXT_INPUT: {
        "Esc": "cancel-input",
        "Enter": "submit",
        "Tab": "focus-next",
        "Shift-Tab": "focus-prev",
        "Up": "history-prev",
        "Down": "history-next",
        "Backspace": "delete-back",
    },
}

#: Human-readable description for every action the TUI can produce.
ACTION_DESCRIPTIONS: Mapping[str, str] = {
    "move-down": "next row",
    "move-up": "previous row",
    "pane-left": "previous pane / level / tab",
    "pane-right": "next pane / level / tab",
    "filter": "filter the current view",
    "command": "command palette",
    "open": "open / select",
    "back": "back / cancel",
    "quit": "close screen / quit",
    "quit-confirm": "quit (confirmation required while a run is active)",
    "help": "key bindings / help",
    "top": "jump to top",
    "bottom": "jump to bottom",
    "focus-next": "focus next control",
    "focus-prev": "focus previous control",
    "select": "select / toggle mark",
    "refresh": "refresh local view (never reruns a scan)",
    "plan": "plan / profile preview",
    "export": "export current selection",
    "scroll-down": "scroll detail down",
    "scroll-up": "scroll detail up",
    "close": "close overlay",
    "cancel-run": "request run cancellation (confirmation required)",
    "confirm-yes": "confirm",
    "confirm-no": "dismiss confirmation",
    "cancel-input": "cancel text input",
    "submit": "submit text input",
    "history-prev": "previous input",
    "history-next": "next input",
    "delete-back": "delete previous character",
    "edit": "edit field",
    "save": "validate and save",
    "preview": "preview plan",
    "diff": "compare runs",
    "mark": "mark as comparison base",
    "tab-next": "next tab",
    "tab-prev": "previous tab",
}

#: Raw terminal spellings mapped to their canonical key name.
_RAW_KEYS: Mapping[str, str] = {
    "\x1b": "Esc",
    "\r": "Enter",
    "\n": "Enter",
    "\t": "Tab",
    "\x1b[Z": "Shift-Tab",
    " ": "Space",
    "\x7f": "Backspace",
    "\x08": "Backspace",
    "\x1b[A": "Up",
    "\x1b[B": "Down",
    "\x1b[C": "Right",
    "\x1b[D": "Left",
    "\x1b[H": "Home",
    "\x1b[F": "End",
}

#: Long-form key names (curses constants, prose spellings) mapped to canonical.
_ALIASES: Mapping[str, str] = {
    "escape": "Esc",
    "esc": "Esc",
    "return": "Enter",
    "enter": "Enter",
    "space": "Space",
    "spacebar": "Space",
    "tab": "Tab",
    "shift-tab": "Shift-Tab",
    "shift_tab": "Shift-Tab",
    "backtab": "Shift-Tab",
    "btab": "Shift-Tab",
    "up": "Up",
    "down": "Down",
    "left": "Left",
    "right": "Right",
    "backspace": "Backspace",
    "delete": "Backspace",
    "key_up": "Up",
    "key_down": "Down",
    "key_left": "Left",
    "key_right": "Right",
    "key_enter": "Enter",
    "key_backspace": "Backspace",
}


def normalize_key(key: str) -> str:
    """Return the canonical spelling for a raw terminal key."""
    if key in _RAW_KEYS:
        return _RAW_KEYS[key]
    if len(key) > 1:
        alias = _ALIASES.get(key.strip().lower())
        if alias is not None:
            return alias
    return key


def _is_text_key(key: str) -> bool:
    """True when ``key`` should be typed into a focused text field unchanged."""
    if key == "Space":
        return True
    return len(key) == 1 and key.isprintable()


class Keymap:
    """Context-aware key binding table.

    ``resolve`` is the only lookup an input loop needs: it normalises the raw
    key, protects text entry, applies the context override and finally falls
    back to the global bindings.
    """

    def __init__(self, bindings: Mapping[str, Mapping[str, str]] | None = None) -> None:
        source = DEFAULT_BINDINGS if bindings is None else bindings
        self._bindings: dict[str, dict[str, str]] = {
            str(context): {str(key): str(action) for key, action in keys.items()}
            for context, keys in source.items()
        }

    # ------------------------------------------------------------------ lookup
    def resolve(self, context: str, key: str, *, text_entry: bool = False) -> str | None:
        """Return the action bound to ``key`` in ``context``, or ``None``.

        With ``text_entry`` set (a text field owns the keyboard), printable
        keys are never hijacked: the TEXT_INPUT context decides, and anything
        printable that is not explicitly bound resolves to ``None`` so the
        field receives it.
        """
        key = normalize_key(key)
        if text_entry:
            action = self._bindings.get(TEXT_INPUT, {}).get(key)
            if action is not None:
                return action
            if _is_text_key(key):
                return None
        action = self._bindings.get(context, {}).get(key)
        if action is not None:
            return action
        if context != GLOBAL:
            return self._bindings.get(GLOBAL, {}).get(key)
        return None

    def describe(self, action: str) -> str:
        """Human description of ``action`` (the action itself when unknown)."""
        return ACTION_DESCRIPTIONS.get(action, action)

    def bindings_for(self, context: str) -> dict[str, str]:
        """Copy of the bindings declared in one context (no global merge)."""
        return dict(self._bindings.get(context, {}))

    def all_bindings(self) -> dict[str, dict[str, str]]:
        """Deep copy of the whole context -> key -> action map."""
        return {context: dict(keys) for context, keys in self._bindings.items()}

    def contexts(self) -> tuple[str, ...]:
        """Known context names, global first and the rest alphabetically."""
        names = sorted(self._bindings)
        if GLOBAL in names:
            names.remove(GLOBAL)
            names.insert(0, GLOBAL)
        return tuple(names)
