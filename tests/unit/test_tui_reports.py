"""Headless unit tests for the report browser."""

from __future__ import annotations

from typing import Any

from kamkatz.tui.screens.reports import ReportsScreen

RECORDS: list[dict[str, Any]] = [
    {
        "run_id": "run-1",
        "status": "completed",
        "started_at": "2026-01-01T00:00:00Z",
        "findings_summary": {"high": 2, "low": 1},
        "label": "lab",
    },
    {
        "run_id": "run-2",
        "status": "failed",
        "started_at": "2026-01-02T00:00:00Z",
        "findings_summary": {},
        "label": "retest",
    },
]


class FakeStore:
    """Duck-typed stand-in for RunStore: list_runs() and diff()."""

    def __init__(self, records: list[Any] | None = None) -> None:
        self.records = list(RECORDS if records is None else records)
        self.list_calls = 0
        self.diff_calls: list[tuple[str, str]] = []

    def list_runs(self) -> list[Any]:
        self.list_calls += 1
        return list(self.records)

    def diff(self, run_a: str, run_b: str) -> dict[str, Any]:
        self.diff_calls.append((run_a, run_b))
        return {"run_a": run_a, "run_b": run_b, "changed": True, "status": {"a": "completed", "b": "failed"}}


def render(screen: ReportsScreen, width: int = 100, height: int = 24) -> str:
    return "\n".join(screen.render(width, height))


def test_empty_store_is_rendered_honestly() -> None:
    text = render(ReportsScreen(FakeStore([])))
    assert "no runs recorded" in text


def test_listing_shows_run_fields() -> None:
    text = render(ReportsScreen(FakeStore()))
    assert "run-1" in text
    assert "completed" in text
    assert "run-2" in text
    assert "findings:3" in text


def test_enter_previews_and_escape_returns() -> None:
    screen = ReportsScreen(FakeStore())
    screen.handle_key("\r")
    assert screen.detail is not None
    text = render(screen)
    assert "run-1" in text
    assert "status" in text
    screen.handle_key("\x1b")
    assert screen.detail is None


def test_export_produces_json_for_the_selection() -> None:
    screen = ReportsScreen(FakeStore())
    exported = screen.export_selected()
    assert exported is not None
    assert '"run_id": "run-1"' in exported
    assert screen.last_export == exported
    assert "export ready" in screen.status_message


def test_export_callback_is_used_when_injected() -> None:
    received: list[Any] = []
    screen = ReportsScreen(FakeStore(), exporter=received.append)
    screen.export_selected()
    assert received and received[0]["run_id"] == "run-1"


def test_mark_then_diff_compares_two_runs() -> None:
    store = FakeStore()
    screen = ReportsScreen(store)
    screen.handle_key(" ")
    assert screen.marked_run_id == "run-1"
    screen.handle_key("j")
    screen.handle_key("d")
    assert store.diff_calls == [("run-1", "run-2")]
    assert screen.diff_lines is not None
    text = render(screen)
    assert "run-1 -> run-2" in text
    assert "changed: yes" in text


def test_diff_without_base_only_marks() -> None:
    store = FakeStore()
    screen = ReportsScreen(store)
    screen.handle_key("d")
    assert store.diff_calls == []
    assert screen.marked_run_id == "run-1"
    assert "diff base marked" in screen.status_message


def test_diff_of_the_same_run_is_refused() -> None:
    store = FakeStore()
    screen = ReportsScreen(store)
    screen.handle_key(" ")
    screen.handle_key("d")
    assert store.diff_calls == []
    assert "different run" in screen.status_message


def test_refresh_rereads_the_store_and_never_diffs() -> None:
    store = FakeStore()
    screen = ReportsScreen(store)
    before = store.list_calls
    refreshes = screen.refresh_count
    screen.handle_key("r")
    assert store.list_calls == before + 1
    assert store.diff_calls == []
    assert screen.refresh_count == refreshes + 1


def test_store_failure_is_reported_not_raised() -> None:
    class BrokenStore:
        def list_runs(self) -> list[Any]:
            raise OSError("journal corrupt")

    screen = ReportsScreen(BrokenStore())
    assert screen.records == []
    assert "journal corrupt" in screen.status_message


def test_narrow_render_fits_width() -> None:
    lines = ReportsScreen(FakeStore()).render(40, 12)
    assert len(lines) <= 12
    assert all(len(line) <= 40 for line in lines)
