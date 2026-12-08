"""Workspace consolidation: the ten workspaces from spec 09 section 4."""

from __future__ import annotations

from kamkatz.tui.app import KAMKATZTUI
from kamkatz.tui.palette import CommandPalette, PaletteEntry, workspace_entries
from kamkatz.tui.screens.base import Screen
from kamkatz.tui.screens.core import register_core_screens
from kamkatz.tui.screens.workspace import register_workspace_screens
from kamkatz.tui.workspaces import (
    WORKSPACES,
    Workspace,
    workspace,
    workspace_ids,
    workspace_screen_names,
)


class FakeApp:
    def __init__(self) -> None:
        self.screens: dict[str, Screen] = {}

    def register_screen(self, name: str, screen: Screen) -> None:
        self.screens[name] = screen


EXPECTED_IDS = (
    "dashboard",
    "assets",
    "runs",
    "vendors",
    "findings",
    "camera",
    "traffic",
    "firmware",
    "evidence",
    "integrations",
)


def test_the_ten_workspaces_match_the_plan_in_order() -> None:
    assert workspace_ids() == EXPECTED_IDS
    assert len(WORKSPACES) == 10


def test_every_workspace_declares_a_primary_screen_in_its_screens() -> None:
    for item in WORKSPACES:
        assert item.primary_screen in item.screens
        assert item.title and item.description
        assert item.shortcut in "1234567890"


def test_workspace_lookup_by_id_title_and_screen() -> None:
    assert workspace("traffic") is workspace("Traffic capture & analysis")
    assert workspace("live-view") is workspace("camera")
    assert workspace("no-such-workspace") is None


def test_workspace_screen_names_are_unique_and_ordered() -> None:
    names = workspace_screen_names()
    assert len(names) == len(set(names))
    assert names[0] == "dashboard"
    assert "replay-lab" in names and "catalogue" in names


def test_every_workspace_screen_is_registered_by_a_full_shell() -> None:
    app = FakeApp()
    register_core_screens(app)
    register_workspace_screens(app)
    for item in WORKSPACES:
        for screen in item.screens:
            assert screen in app.screens, (item.workspace_id, screen)


def test_every_workspace_is_reachable_from_the_shell() -> None:
    shell = KAMKATZTUI()
    for item in WORKSPACES:
        assert shell._navigate_to(item.workspace_id) is True
        # "traffic" is both a workspace id and a screen name; either resolves
        # inside the workspace, which is what reachability means.
        assert shell.screen in item.screens
        shell.screen = "home"


def test_home_menu_lists_every_workspace() -> None:
    shell = KAMKATZTUI()
    items = shell._home_items()
    actions = {action for _title, action, _description in items}
    for item in WORKSPACES:
        assert f"workspace:{item.workspace_id}" in actions
    assert "palette" in actions and "quit" in actions


def test_home_menu_search_filters_by_workspace_text() -> None:
    shell = KAMKATZTUI()
    shell.filter_text = "firmware"
    titles = [title for title, _action, _desc in shell._filtered_home_items()]
    assert any("Firmware" in title for title in titles)
    assert len(titles) < len(shell._home_items())


def test_command_palette_lists_every_workspace() -> None:
    palette = CommandPalette()
    labels = [entry.label for entry in palette.entries()]
    for index, item in enumerate(WORKSPACES, start=1):
        assert f"{index}. {item.title}" in labels


def test_command_palette_search_and_selection() -> None:
    palette = CommandPalette()
    palette.type_text("firmware")
    entries = palette.entries()
    assert entries
    assert all("firmware" in f"{e.label} {e.hint} {e.target}".lower() for e in entries)
    palette.move_down()
    palette.move_up()
    chosen = palette.handle_key("\r")
    assert chosen is not None and chosen.target == "firmware"


def test_command_palette_keeps_extra_actions_after_workspaces() -> None:
    extra = PaletteEntry("Quit", "quit", "action", "exit")
    palette = CommandPalette(extras=[extra])
    entries = palette.entries()
    assert entries[-1] is extra
    assert len(entries) == 10 + 1


def test_workspace_entries_are_numbered() -> None:
    entries = workspace_entries()
    assert len(entries) == 10
    assert entries[0].kind == "workspace"
    assert entries[0].target == "dashboard"


def test_palette_opens_a_workspace_from_the_shell() -> None:
    shell = KAMKATZTUI()
    shell._handle_key(ord(":"))
    assert shell.palette is not None
    for char in "firmware":
        shell._handle_key(ord(char))
    shell._handle_key(13)  # Enter
    assert shell.palette is None
    assert shell.screen == "firmware"


def test_help_overlay_closes_back_to_home() -> None:
    shell = KAMKATZTUI()
    shell.screen = "help"
    shell._handle_key(ord("?"))
    assert shell.screen == "home"


def test_number_shortcut_opens_a_workspace_from_home() -> None:
    shell = KAMKATZTUI()
    shell.screen = "home"
    shell._handle_key(ord("1"))
    assert shell.screen == "dashboard"
    shell.screen = "home"
    shell._handle_key(ord("0"))
    assert shell.screen == "integrations"


def test_custom_workspace_outside_the_canonical_set_has_no_shortcut() -> None:
    custom = Workspace("custom", "Custom", "custom workspace", "assets", ("assets",))
    assert custom.number == 0
    assert custom.shortcut == ""
    assert custom.matches("custom") and custom.matches("assets")
