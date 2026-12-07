"""Report browser over the run store: list, preview, export, diff.

Rows come from ``RunStore.list_runs()`` (a duck-typed store is accepted), the
detail view is the record's own ``to_dict()`` form, and ``d`` compares the
marked run with the selection through ``RunStore.diff()``.  The screen never
scans; ``r`` re-reads the store and nothing else.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping
from typing import Any

from ._widgets import json_lines, kv
from .base import Action, Screen

__all__ = ["ReportsScreen"]


def _get(record: Any, name: str, default: Any = "") -> Any:
    if isinstance(record, Mapping):
        return record.get(name, default)
    return getattr(record, name, default)


def _record_dict(record: Any) -> dict[str, Any]:
    if record is None:
        return {}
    to_dict = getattr(record, "to_dict", None)
    if callable(to_dict):
        try:
            data = to_dict()
        except Exception:
            data = None
        if isinstance(data, Mapping):
            return dict(data)
    if isinstance(record, Mapping):
        return dict(record)
    return {
        name: getattr(record, name)
        for name in ("run_id", "status", "started_at", "finished_at", "operator", "label", "profile")
        if hasattr(record, name)
    }


class ReportsScreen(Screen):
    """Run/report list with preview, export and a two-run diff view."""

    title = "Reports"

    def __init__(
        self,
        store: Any | None = None,
        *,
        exporter: Callable[[Any], Any] | None = None,
    ) -> None:
        super().__init__()
        self.store = store
        self._exporter = exporter
        self.records: list[Any] = []
        self.detail: Any | None = None
        self.detail_scroll = 0
        self.diff_lines: list[str] | None = None
        self.diff_scroll = 0
        self.last_export: str | None = None
        self.refresh_count = 0
        self.reload()

    # ------------------------------------------------------------------ data
    def reload(self) -> None:
        """Re-read the local run store; never starts or repeats a run."""
        self.refresh_count += 1
        if self.store is None:
            self.records = []
        else:
            try:
                self.records = list(self.store.list_runs())
            except Exception as exc:  # a corrupt store must not kill the TUI
                self.status_message = f"could not list runs: {exc}"
                self.records = []
        self.selected = min(self.selected, max(0, len(self.records) - 1))
        self.marked = {index for index in self.marked if index < len(self.records)}

    @property
    def item_count(self) -> int:
        if self.detail is not None or self.diff_lines is not None:
            return 0
        return len(self.records)

    @property
    def selected_record(self) -> Any | None:
        if 0 <= self.selected < len(self.records):
            return self.records[self.selected]
        return None

    @property
    def marked_run_id(self) -> str:
        for index in sorted(self.marked):
            if index < len(self.records):
                return str(_get(self.records[index], "run_id"))
        return ""

    def toggle_mark(self) -> None:
        """Keep a single diff base rather than a free-form multi-selection."""
        if self.detail is not None or self.diff_lines is not None:
            return
        self.marked = set() if self.selected in self.marked else {self.selected}

    # ------------------------------------------------------------------ actions
    def activate(self) -> Action:
        if self.detail is None and self.diff_lines is None and self.selected_record is not None:
            self.detail = self.selected_record
            self.detail_scroll = 0
            return Action.NAVIGATE_FORWARD
        return Action.NONE

    def open_diff(self) -> list[str] | None:
        """Diff the marked run against the selection (``d``)."""
        current = self.selected_record
        if current is None:
            self.status_message = "no run selected"
            return None
        run_b = str(_get(current, "run_id"))
        run_a = self.marked_run_id
        if not run_a:
            self.marked = {self.selected}
            self.status_message = f"diff base marked: {run_b}; move and press d to compare"
            return None
        if run_a == run_b:
            self.status_message = "pick a different run to compare against"
            return None
        if self.store is None:
            self.status_message = "no run store attached"
            return None
        try:
            diff = self.store.diff(run_a, run_b)
        except Exception as exc:
            self.status_message = f"diff failed: {exc}"
            return None
        self.detail = None
        self.diff_lines = self._diff_text(run_a, run_b, diff)
        self.diff_scroll = 0
        return self.diff_lines

    @staticmethod
    def _diff_text(run_a: str, run_b: str, diff: Any) -> list[str]:
        lines = [f"diff {run_a} -> {run_b}"]
        data: Any = diff if isinstance(diff, Mapping) else None
        to_dict = getattr(diff, "to_dict", None)
        if data is None and callable(to_dict):
            try:
                data = to_dict()
            except Exception:
                data = None
        if isinstance(data, Mapping):
            lines.append(f"changed: {'yes' if data.get('changed') else 'no'}")
            lines.extend(json_lines(data))
        else:
            lines.extend(str(diff).splitlines())
        return lines

    def export_selected(self) -> str | None:
        record = self.detail if self.detail is not None else self.selected_record
        if record is None:
            self.status_message = "nothing to export"
            return None
        text = json.dumps(_record_dict(record), indent=2, sort_keys=True, default=str)
        self.last_export = text
        if self._exporter is None:
            run_id = _get(record, "run_id") or "selection"
            self.status_message = f"export ready: {run_id} ({len(text)} bytes)"
            return text
        try:
            result = self._exporter(record)
        except Exception as exc:
            self.status_message = f"export failed: {exc}"
            return text
        self.status_message = f"exported {_get(record, 'run_id') or 'selection'}" + (
            f" -> {result}" if result else ""
        )
        return text

    # ------------------------------------------------------------------ keys
    def handle_key(self, key: str) -> Action | None:
        normalized = self.normalize_key(key)
        if self.detail is not None:
            return self._detail_key(normalized)
        if self.diff_lines is not None:
            return self._diff_key(normalized)
        if normalized == "d":
            self.open_diff()
            return Action.NONE
        action = super().handle_key(key)
        if action is Action.REFRESH:
            self.reload()
        elif action is Action.EXPORT:
            self.export_selected()
        return action

    def _detail_key(self, key: str) -> Action | None:
        if key in ("\x1b", "Esc"):
            self.detail = None
            self.detail_scroll = 0
            return Action.NAVIGATE_BACK
        if key == "j":
            self.detail_scroll += 1
            return Action.NONE
        if key == "k":
            self.detail_scroll = max(0, self.detail_scroll - 1)
            return Action.NONE
        if key == "e":
            self.export_selected()
            return Action.EXPORT
        if key == "r":
            self.reload()
            return Action.REFRESH
        return None

    def _diff_key(self, key: str) -> Action | None:
        if key in ("\x1b", "Esc"):
            self.diff_lines = None
            self.diff_scroll = 0
            return Action.NAVIGATE_BACK
        if key == "j":
            self.diff_scroll += 1
            return Action.NONE
        if key == "k":
            self.diff_scroll = max(0, self.diff_scroll - 1)
            return Action.NONE
        return None

    # ------------------------------------------------------------------ render
    def render(self, width: int, height: int) -> list[str]:
        width, height = self.begin_render(width, height)
        if self.help_visible:
            return self.render_help(width, height)
        if self.detail is not None:
            return self._render_scrolling(
                width,
                height,
                self.title_line(f"Reports / {_get(self.detail, 'run_id') or 'run'}", width),
                self._detail_lines(self.detail),
                self.detail_scroll,
                "j/k scroll   e export   Esc back   ? help",
            )
        if self.diff_lines is not None:
            return self._render_scrolling(
                width,
                height,
                self.title_line("Reports / diff", width),
                self.diff_lines,
                self.diff_scroll,
                "j/k scroll   Esc back   ? help",
            )

        lines = [self.title_line(f"Reports - runs ({len(self.records)})", width), self.separator(width)]
        if not self.records:
            lines.append("  no runs recorded")
            lines.append("  run an assessment first, or point the browser at another run store")
        else:
            visible = max(1, height - 4)
            start, end = self.window(len(self.records), visible)
            for index in range(start, end):
                record = self.records[index]
                marker = "▸ " if index == self.selected else ("* " if index in self.marked else "  ")
                findings = _get(record, "findings_summary", {}) or {}
                count = sum(findings.values()) if isinstance(findings, Mapping) else 0
                lines.append(
                    self.truncate(
                        f"{marker}{_get(record, 'run_id')!s:<24} "
                        f"{_get(record, 'status')!s:<12} "
                        f"{_get(record, 'started_at')!s:<26} "
                        f"findings:{count:<4} {_get(record, 'label')}",
                        width,
                    )
                )
            if self.marked_run_id:
                lines.append(self.truncate(f"* diff base: {self.marked_run_id}", width))
        lines.append(self.prompt_line() or self.status_line())
        return self.fit(lines, width, height)

    def _render_scrolling(
        self,
        width: int,
        height: int,
        header: str,
        body: list[str],
        scroll: int,
        footer: str,
    ) -> list[str]:
        visible = max(1, height - 3)
        max_scroll = max(0, len(body) - visible)
        scroll = min(scroll, max_scroll)
        lines = [header, self.separator(width)]
        lines.extend(body[scroll : scroll + visible])
        lines.append(self.truncate(footer, width))
        return self.fit(lines, width, height)

    def _detail_lines(self, record: Any) -> list[str]:
        data = _record_dict(record)
        if not data:
            return ["(no stored detail for this run)"]
        lines: list[str] = []
        for name in sorted(data):
            value = data[name]
            if isinstance(value, (Mapping, list, tuple)) and value:
                lines.append(f"{name}:")
                lines.extend("  " + line for line in json_lines(value))
            else:
                lines.append(kv(name, value))
        return lines

    def status_line(self) -> str:
        base = super().status_line()
        if self.marked_run_id:
            return f"{base}  diff base {self.marked_run_id}  d compare"
        return f"{base}  d diff  e export"
