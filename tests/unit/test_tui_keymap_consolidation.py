"""Keymap stability: no conflicting bindings, core keys unchanged."""

from __future__ import annotations

from kamkatz.tui.keymap import (
    CONFIRM,
    GLOBAL,
    HELP,
    RUN_ACTIVE,
    TEXT_INPUT,
    Keymap,
    normalize_key,
)
from kamkatz.tui.screens.base import KEYMAP, Screen


def test_no_key_is_bound_to_two_actions_in_one_context() -> None:
    for context, bindings in Keymap().all_bindings().items():
        keys = list(bindings)
        assert len(keys) == len(set(keys)), context
        # every action in a context is a distinct intent for that key
        for key, action in bindings.items():
            assert isinstance(action, str) and action, (context, key)


def test_every_bound_action_has_a_description() -> None:
    keymap = Keymap()
    for bindings in keymap.all_bindings().values():
        for action in bindings.values():
            assert keymap.describe(action) != action, action


def test_core_keys_are_stable() -> None:
    keymap = Keymap()
    expected = {
        "/": "filter",
        "?": "help",
        "q": "quit",
        "Enter": "open",
        "Esc": "back",
        "Tab": "focus-next",
        "Shift-Tab": "focus-prev",
    }
    for key, action in expected.items():
        assert keymap.resolve(GLOBAL, key) == action, key


def test_core_keys_stay_stable_through_raw_terminal_spellings() -> None:
    keymap = Keymap()
    assert keymap.resolve(GLOBAL, "\x1b") == "back"
    assert keymap.resolve(GLOBAL, "\r") == "open"
    assert keymap.resolve(GLOBAL, "\n") == "open"
    assert keymap.resolve(GLOBAL, "\t") == "focus-next"
    assert keymap.resolve(GLOBAL, "\x1b[Z") == "focus-prev"
    assert keymap.resolve(GLOBAL, "/") == "filter"
    assert keymap.resolve(GLOBAL, "?") == "help"
    assert keymap.resolve(GLOBAL, "q") == "quit"


def test_raw_aliases_never_normalize_two_keys_to_one_conflicting_action() -> None:
    """Every raw spelling of a key resolves to the same canonical action."""
    keymap = Keymap()
    groups = {
        "Enter": ("Enter", "\r", "\n", "return"),
        "Esc": ("Esc", "\x1b", "escape", "esc"),
        "Tab": ("Tab", "\t", "tab"),
        "Shift-Tab": ("Shift-Tab", "\x1b[Z", "backtab", "BTab"),
        "Up": ("Up", "\x1b[A", "KEY_UP"),
        "Down": ("Down", "\x1b[B", "KEY_DOWN"),
    }
    for canonical, spellings in groups.items():
        actions = {keymap.resolve(GLOBAL, spelling) for spelling in spellings}
        assert len(actions) == 1, (canonical, actions)
        assert keymap.resolve(GLOBAL, canonical) in actions


def test_help_and_confirm_contexts_keep_expected_keys() -> None:
    keymap = Keymap()
    assert keymap.resolve(HELP, "?") == "close"
    assert keymap.resolve(HELP, "\x1b") == "close"
    assert keymap.resolve(CONFIRM, "y") == "confirm-yes"
    assert keymap.resolve(CONFIRM, "\r") == "confirm-yes"
    assert keymap.resolve(CONFIRM, "n") == "confirm-no"
    assert keymap.resolve(CONFIRM, "\x1b") == "confirm-no"
    assert keymap.resolve(RUN_ACTIVE, "q") == "quit-confirm"
    assert keymap.resolve(TEXT_INPUT, "\r") == "submit"


def test_base_keymap_documents_the_required_keys() -> None:
    documented = " ".join(KEYMAP)
    for token in ("/", "?", "q", "Enter", "Esc", "Tab", "Shift-Tab"):
        assert token in documented, token


def test_normalize_is_idempotent_for_canonical_keys() -> None:
    for key in ("Esc", "Enter", "Tab", "Shift-Tab", "Up", "Down", "q", "?", "/"):
        assert normalize_key(normalize_key(key)) == normalize_key(key)


def test_screen_normalizes_the_same_aliases() -> None:
    assert Screen.normalize_key("\n") == "\r"
    assert Screen.normalize_key("\x1b[B") == "j"
    assert Screen.normalize_key("\x1b[A") == "k"
