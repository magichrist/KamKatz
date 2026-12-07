"""Headless unit tests for the asset inventory screen."""

from __future__ import annotations

from kamkatz.storage.asset_history import AssetHistory, AssetSnapshot
from kamkatz.tui.screens import Action
from kamkatz.tui.screens.assets import AssetRow, AssetsScreen, rows_from_history


def _history() -> AssetHistory:
    history = AssetHistory(path=None)
    history.record(
        AssetSnapshot(
            asset_id="cam-1",
            run_id="run-1",
            timestamp=1_700_000_000.0,
            identity={
                "vendor": "Hikvision",
                "model": "DS-2CD2143",
                "role": "camera",
                "confidence": 0.9,
                "host": "10.0.0.5",
            },
            services=[{"port": 80, "protocol": "tcp"}, {"port": 554, "protocol": "tcp"}],
        )
    )
    history.record(
        AssetSnapshot(
            asset_id="nvr-1",
            run_id="run-1",
            timestamp=1_700_000_100.0,
            identity={"vendor": "Dahua", "model": "NVR2104", "role": "nvr", "confidence": 0.4},
            services=[{"port": 37777, "protocol": "tcp"}],
        )
    )
    history.record(
        AssetSnapshot(
            asset_id="cam-2",
            run_id="run-1",
            timestamp=1_700_000_200.0,
            identity={"vendor": "Axis", "role": "camera"},
        )
    )
    return history


# ------------------------------------------------------------------ row derivation
def test_rows_from_history_use_the_latest_snapshot() -> None:
    history = _history()
    history.record(
        AssetSnapshot(
            asset_id="cam-1",
            run_id="run-2",
            timestamp=1_700_000_300.0,
            identity={"vendor": "Hikvision", "model": "DS-2CD2143", "role": "camera", "confidence": 0.95},
        )
    )
    rows = {row.asset_id: row for row in rows_from_history(history)}
    assert rows["cam-1"].confidence == 0.95
    assert rows["cam-1"].last_seen > ""
    assert rows["nvr-1"].role == "nvr"


def test_rows_from_history_marks_retired_assets() -> None:
    history = _history()
    history.retire("cam-2", "run-2", timestamp=1_700_000_400.0)
    rows = {row.asset_id: row for row in rows_from_history(history)}
    assert rows["cam-2"].role == "retired"


def test_rows_from_history_services_are_summarized() -> None:
    rows = {row.asset_id: row for row in rows_from_history(_history())}
    assert rows["cam-1"].key_services == "80/tcp, 554/tcp"
    assert rows["nvr-1"].key_services == "37777/tcp"


# ------------------------------------------------------------------ rendering
def test_render_table_from_history() -> None:
    screen = AssetsScreen(_history())
    lines = screen.render(120, 30)
    text = "\n".join(lines)
    assert "ASSET ID" in text
    assert "cam-1" in text
    assert "Hikvision DS-2CD2143" in text
    assert "80/tcp" in text
    assert all(len(line) <= 120 for line in lines)


def test_render_compact_below_table_width() -> None:
    screen = AssetsScreen(_history())
    lines = screen.render(90, 24)
    text = "\n".join(lines)
    assert "ASSET ID" not in text
    assert "cam-1" in text
    assert "conf 0.90" in text
    assert all(len(line) <= 90 for line in lines)


def test_render_narrow_terminal_fits() -> None:
    screen = AssetsScreen(_history())
    lines = screen.render(60, 20)
    assert screen.single_pane() is True
    assert all(len(line) <= 60 for line in lines)
    assert len(lines) <= 20


def test_render_empty_inventory() -> None:
    lines = AssetsScreen().render(100, 20)
    assert any("no assets recorded" in line for line in lines)


def test_render_with_plain_rows() -> None:
    screen = AssetsScreen(
        [AssetRow(asset_id="a-1", role="camera", identity_candidate="Hikvision", confidence=0.5)]
    )
    text = "\n".join(screen.render(120, 20))
    assert "a-1" in text
    assert "Hikvision" in text


# ------------------------------------------------------------------ navigation/filter
def test_navigation_clamps_to_rows() -> None:
    screen = AssetsScreen(_history())
    assert screen.selected == 0
    screen.handle_key("k")
    assert screen.selected == 0
    screen.handle_key("j")
    assert screen.selected == 1
    screen.handle_key("G")
    assert screen.selected == 2
    screen.handle_key("g")
    assert screen.selected == 0


def test_filter_by_vendor_role_and_host() -> None:
    screen = AssetsScreen(_history())

    screen.filter_text = "hikvision"
    assert [row.asset_id for row in screen.filtered_rows] == ["cam-1"]

    screen.filter_text = "nvr"
    assert [row.asset_id for row in screen.filtered_rows] == ["nvr-1"]

    screen.filter_text = "10.0.0.5"
    assert [row.asset_id for row in screen.filtered_rows] == ["cam-1"]

    screen.filter_text = "nothing-matches"
    assert screen.filtered_rows == []


def test_filter_prompt_updates_the_view() -> None:
    screen = AssetsScreen(_history())
    screen.handle_key("/")
    for char in "axis":
        screen.handle_key(char)
    screen.handle_key("\r")
    assert [row.asset_id for row in screen.filtered_rows] == ["cam-2"]


def test_enter_opens_the_selected_asset() -> None:
    screen = AssetsScreen(_history())
    assert screen.handle_key("\r") is Action.NAVIGATE_FORWARD
    assert screen.selected_row is not None
    assert screen.selected_row.asset_id == "cam-1"


def test_enter_on_empty_inventory_does_nothing() -> None:
    assert AssetsScreen().handle_key("\r") is Action.NONE


# ------------------------------------------------------------------ refresh
def test_refresh_reloads_the_local_history_only() -> None:
    history = _history()
    screen = AssetsScreen(history)
    assert len(screen.rows) == 3
    history.record(
        AssetSnapshot(
            asset_id="encoder-1",
            run_id="run-3",
            timestamp=1_700_000_500.0,
            identity={"vendor": "Axis", "role": "encoder"},
        )
    )
    assert screen.handle_key("r") is Action.REFRESH
    assert {row.asset_id for row in screen.rows} == {"cam-1", "cam-2", "nvr-1", "encoder-1"}


def test_refresh_keeps_selection_within_bounds() -> None:
    screen = AssetsScreen(_history())
    screen.handle_key("G")
    assert screen.selected == 2
    screen.filter_text = "hikvision"
    screen.handle_key("r")
    assert screen.selected == 0


def test_refresh_with_iterable_inventory_is_repeatable() -> None:
    rows = (AssetRow(asset_id=f"a-{index}") for index in range(2))
    screen = AssetsScreen(rows)
    assert len(screen.rows) == 2
    assert screen.handle_key("r") is Action.REFRESH
    assert len(screen.rows) == 2


# ------------------------------------------------------------------ help
def test_help_overlay_lists_key_bindings() -> None:
    screen = AssetsScreen(_history())
    screen.handle_key("?")
    lines = screen.render(100, 30)
    assert any("next / previous row" in line for line in lines)
