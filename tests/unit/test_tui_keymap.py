"""Headless unit tests for the context-aware TUI keymap."""

from __future__ import annotations

from kamkatz.tui.keymap import (
    CONFIRM,
    DETAIL,
    GLOBAL,
    HELP,
    RUN_ACTIVE,
    TEXT_INPUT,
    Keymap,
    normalize_key,
)


def test_vim_defaults_resolve_in_global_context() -> None:
    keymap = Keymap()
    expected = {
        "j": "move-down",
        "k": "move-up",
        "h": "pane-left",
        "l": "pane-right",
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
    }
    for key, action in expected.items():
        assert keymap.resolve(GLOBAL, key) == action, key


def test_context_falls_back_to_global() -> None:
    assert Keymap().resolve("some-unknown-context", "j") == "move-down"


def test_raw_terminal_keys_are_normalized() -> None:
    keymap = Keymap()
    assert keymap.resolve(GLOBAL, "\x1b") == "back"
    assert keymap.resolve(GLOBAL, "\r") == "open"
    assert keymap.resolve(GLOBAL, "\n") == "open"
    assert keymap.resolve(GLOBAL, "\t") == "focus-next"
    assert keymap.resolve(GLOBAL, "\x1b[Z") == "focus-prev"
    assert keymap.resolve(GLOBAL, " ") == "select"
    assert normalize_key("\x1b[B") == "Down"
    assert normalize_key("KEY_UP") == "Up"
    assert normalize_key("escape") == "Esc"
    # single letters stay case-sensitive: g and G are different bindings
    assert normalize_key("G") == "G"


def test_run_active_overrides_quit_with_confirmation() -> None:
    keymap = Keymap()
    assert keymap.resolve(RUN_ACTIVE, "q") == "quit-confirm"
    assert keymap.resolve(RUN_ACTIVE, "x") == "cancel-run"
    assert keymap.resolve(RUN_ACTIVE, "c") == "cancel-run"
    # everything else still comes from the global context
    assert keymap.resolve(RUN_ACTIVE, "j") == "move-down"
    assert keymap.resolve(RUN_ACTIVE, "r") == "refresh"


def test_text_entry_never_hijacks_printable_keys() -> None:
    keymap = Keymap()
    for key in ("j", "k", "q", "?", "/", ":", "G", " ", "e", "r", "x"):
        assert keymap.resolve(GLOBAL, key, text_entry=True) is None, key
    # navigation keys keep meaning inside a text field
    assert keymap.resolve(GLOBAL, "Esc", text_entry=True) == "cancel-input"
    assert keymap.resolve(GLOBAL, "Enter", text_entry=True) == "submit"
    assert keymap.resolve(GLOBAL, "Tab", text_entry=True) == "focus-next"
    assert keymap.resolve(GLOBAL, "Shift-Tab", text_entry=True) == "focus-prev"


def test_confirm_context_is_explicit() -> None:
    keymap = Keymap()
    assert keymap.resolve(CONFIRM, "y") == "confirm-yes"
    assert keymap.resolve(CONFIRM, "\r") == "confirm-yes"
    assert keymap.resolve(CONFIRM, "n") == "confirm-no"
    assert keymap.resolve(CONFIRM, "\x1b") == "confirm-no"


def test_detail_context_overrides_scrolling() -> None:
    keymap = Keymap()
    assert keymap.resolve(DETAIL, "j") == "scroll-down"
    assert keymap.resolve(DETAIL, "k") == "scroll-up"
    assert keymap.resolve(DETAIL, "h") == "pane-left"  # still global


def test_help_context_closes_on_question_and_escape() -> None:
    keymap = Keymap()
    assert keymap.resolve(HELP, "?") == "close"
    assert keymap.resolve(HELP, "\x1b") == "close"
    assert keymap.resolve(HELP, "q") == "close"


def test_describe_known_and_unknown_actions() -> None:
    keymap = Keymap()
    assert keymap.describe("move-down") == "next row"
    assert keymap.describe("made-up-action") == "made-up-action"


def test_all_bindings_returns_a_deep_copy() -> None:
    keymap = Keymap()
    snapshot = keymap.all_bindings()
    snapshot[GLOBAL]["j"] = "mutated"
    snapshot["new-context"] = {"x": "cancel-run"}
    assert keymap.resolve(GLOBAL, "j") == "move-down"
    assert "new-context" not in keymap.all_bindings()
    # bindings_for is a copy too
    keymap.bindings_for(GLOBAL)["j"] = "mutated"
    assert keymap.resolve(GLOBAL, "j") == "move-down"


def test_custom_bindings_replace_defaults() -> None:
    keymap = Keymap({"global": {"J": "move-down"}})
    assert keymap.resolve(GLOBAL, "J") == "move-down"
    assert keymap.resolve(GLOBAL, "j") is None
    assert keymap.contexts() == ("global",)


def test_contexts_put_global_first() -> None:
    contexts = Keymap().contexts()
    assert contexts[0] == GLOBAL
    assert contexts == tuple([GLOBAL, *sorted(name for name in contexts if name != GLOBAL)])
    assert TEXT_INPUT in contexts
