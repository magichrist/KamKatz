"""Headless unit tests for the module/check catalogue screen."""

from __future__ import annotations

from kamkatz.tui.screens.catalogue import CatalogueEntry, CatalogueScreen

SOURCES = {
    "checks": [
        {"identifier": "check-a", "trust": "trusted: built-in", "safety": "audited source"},
        {"identifier": "check-b", "trust": "untrusted-executable"},
    ],
    "templates": [
        {"identifier": "tpl-1", "title": "camera rce", "trust": "shipped template", "safety": "intrusive"}
    ],
    "metasploit": [
        {"identifier": "exploit/camera/x", "trust": "unreviewed: external module", "safety": "rank good"}
    ],
    "poc": [{"identifier": "poc-1", "trust": "trust: blocked", "safety": "sandbox required"}],
}


def make_screen(**kwargs) -> CatalogueScreen:
    return CatalogueScreen(sources=SOURCES, **kwargs)


def render(screen: CatalogueScreen, width: int = 100, height: int = 24) -> str:
    return "\n".join(screen.render(width, height))


def test_tab_switching_with_h_and_l_wraps() -> None:
    screen = make_screen()
    assert screen.tab == "checks"
    screen.handle_key("l")
    assert screen.tab == "templates"
    screen.handle_key("l")
    assert screen.tab == "metasploit"
    screen.handle_key("l")
    assert screen.tab == "poc"
    screen.handle_key("l")
    assert screen.tab == "checks"
    screen.handle_key("h")
    assert screen.tab == "poc"


def test_tab_switch_resets_selection_and_detail() -> None:
    screen = make_screen()
    screen.handle_key("\r")
    assert screen.detail is not None
    screen.handle_key("l")
    assert screen.detail is None
    assert screen.selected == 0


def test_trust_labels_are_visible_in_every_tab() -> None:
    screen = make_screen()
    assert "trusted: built-in" in render(screen)
    assert "untrusted-executable" in render(screen)
    screen.handle_key("l")
    assert "intrusive" in render(screen)
    screen.handle_key("l")
    assert "unreviewed: external module" in render(screen)
    screen.handle_key("l")
    text = render(screen)
    assert "blocked" in text
    assert "sandbox required" in text


def test_untrusted_entry_is_flagged() -> None:
    assert CatalogueEntry(identifier="x", trust="untrusted-executable").is_untrusted
    assert CatalogueEntry(identifier="x", trust="unreviewed: external module").is_untrusted
    assert not CatalogueEntry(identifier="y", trust="trusted: built-in").is_untrusted


def test_enter_opens_detail_and_escape_returns_to_list() -> None:
    screen = make_screen()
    screen.handle_key("\r")
    assert screen.detail is not None
    assert screen.detail.identifier == "check-a"
    text = render(screen)
    assert "check-a" in text
    assert "trust:" in text
    screen.handle_key("\x1b")
    assert screen.detail is None


def test_detail_scrolls_with_j_and_k() -> None:
    screen = make_screen()
    screen.handle_key("\r")
    screen.handle_key("j")
    screen.handle_key("j")
    assert screen.detail_scroll == 2
    screen.handle_key("k")
    assert screen.detail_scroll == 1


def test_export_produces_text_and_calls_the_exporter() -> None:
    exported: list[CatalogueEntry] = []
    screen = make_screen(exporter=exported.append)
    returned = screen.export_selected()
    assert returned is not None
    assert returned == screen.last_export
    assert "check-a" in returned
    assert exported and exported[0].identifier == "check-a"
    assert "exported check-a" in screen.status_message


def test_export_without_exporter_is_ready_text_only() -> None:
    screen = make_screen()
    returned = screen.export_selected()
    assert returned is not None
    assert "export ready" in screen.status_message


def test_export_failure_is_reported_not_raised() -> None:
    def broken(entry: CatalogueEntry) -> None:
        raise OSError("disk full")

    screen = make_screen(exporter=broken)
    returned = screen.export_selected()
    assert returned is not None
    assert "export failed" in screen.status_message


def test_refresh_reloads_the_local_source_only() -> None:
    loads: list[int] = []

    def source() -> list[dict[str, str]]:
        loads.append(1)
        return [{"identifier": "check-a"}]

    screen = CatalogueScreen(sources={"checks": source})
    assert screen.entries
    assert len(loads) == 1
    screen.handle_key("r")
    assert len(loads) == 2
    assert screen.refresh_count == 1
    assert "nothing executed" in screen.status_message


def test_navigation_clamps_and_jumps() -> None:
    screen = make_screen()
    screen.handle_key("j")
    assert screen.selected == 1
    screen.handle_key("j")
    assert screen.selected == 1  # clamped at the last row
    screen.handle_key("g")
    assert screen.selected == 0
    screen.handle_key("G")
    assert screen.selected == 1


def test_empty_default_metasploit_tab_is_honest(tmp_path) -> None:
    screen = CatalogueScreen(msf_catalogue_path=tmp_path / "missing.json")
    screen.handle_key("l")
    screen.handle_key("l")
    assert screen.tab == "metasploit"
    assert screen.entries == []
    assert "no entries" in render(screen)


def test_narrow_width_collapses_the_tab_bar() -> None:
    screen = make_screen()
    text = render(screen, width=40)
    assert "tab 1/4" in text
    lines = screen.render(40, 20)
    assert all(len(line) <= 40 for line in lines)
