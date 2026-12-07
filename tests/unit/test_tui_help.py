"""Headless unit tests for the help overlay."""

from __future__ import annotations

from kamkatz.tui.help import HelpOverlay
from kamkatz.tui.keymap import Keymap


def render(overlay: HelpOverlay, width: int = 80, height: int = 40) -> str:
    return "\n".join(overlay.render(width, height))


def test_overlay_renders_bindings_grouped_by_context() -> None:
    text = render(HelpOverlay(no_color=True), height=80)
    assert "[global]" in text
    assert "[run-active]" in text
    assert "[text-input]" in text
    # actions are described in words, not shown as raw ids
    assert "next row" in text
    assert "move-down" not in text
    assert "quit (confirmation required while a run is active)" in text


def test_overlay_closes_on_question_mark() -> None:
    overlay = HelpOverlay()
    assert overlay.handle_key("?").value == "none"
    assert overlay.closed


def test_overlay_closes_on_escape() -> None:
    overlay = HelpOverlay()
    overlay.handle_key("\x1b")
    assert overlay.closed


def test_overlay_scrolls_with_j_k_and_g_G() -> None:
    overlay = HelpOverlay(no_color=True)
    overlay.handle_key("j")
    overlay.handle_key("j")
    assert overlay.selected == 2
    overlay.handle_key("k")
    assert overlay.selected == 1
    overlay.handle_key("G")
    assert overlay.selected == overlay.item_count - 1
    overlay.handle_key("g")
    assert overlay.selected == 0


def test_scroll_position_changes_the_visible_window() -> None:
    overlay = HelpOverlay(no_color=True)
    first = overlay.render(60, 8)
    for _ in range(6):
        overlay.handle_key("j")
    later = overlay.render(60, 8)
    assert first != later
    assert later[0] == first[0]  # title stays pinned


def test_no_color_rendering_is_plain_text() -> None:
    colored = render(HelpOverlay(no_color=False))
    plain = render(HelpOverlay(no_color=True))
    assert "\x1b[" in colored
    assert "\x1b[" not in plain
    assert "[global]" in plain
    assert "[global]" not in colored  # glyph heading instead of ASCII bracket


def test_narrow_and_short_render_is_clipped() -> None:
    lines = HelpOverlay(no_color=True).render(16, 10)
    assert len(lines) <= 10
    assert all(len(line) <= 16 for line in lines)


def test_context_filter_shows_only_that_context() -> None:
    text = render(HelpOverlay(no_color=True, context="run-active"))
    assert "[run-active]" in text
    assert "[global]" not in text


def test_custom_keymap_is_rendered() -> None:
    keymap = Keymap({"global": {"z": "made-up-action"}})
    text = render(HelpOverlay(keymap, no_color=True))
    assert "z" in text
    assert "made-up-action" in text


def test_closed_overlay_stops_scrolling() -> None:
    overlay = HelpOverlay()
    overlay.handle_key("?")
    overlay.handle_key("j")
    assert overlay.selected == 0
    assert overlay.closed
