"""Dashboard workspace: the engagement overview.

The dashboard is a read-only summary.  It never scans, captures or probes: it
counts what the injected sources already hold and lists the ten workspaces so
an operator can jump straight to the right one.  Sources are duck-typed
services - an object with ``assets()``/``list_runs()``/``all()``, or a plain
iterable - so the screen works equally with the real stores and with test
doubles, and holds no business logic of its own.

``r`` re-reads the sources; rendering only formats the cached snapshot.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any

from ..workspaces import WORKSPACES
from ._widgets import kv
from .base import Action, Screen

__all__ = ["DashboardScreen"]


def _as_list(source: Any) -> list[Any]:
    """Materialise a source without assuming its exact type."""
    if source is None:
        return []
    for name in ("assets", "list_runs", "all", "list", "entries"):
        method = getattr(source, name, None)
        if callable(method):
            try:
                value = method()
            except Exception:
                return []
            if isinstance(value, Mapping):
                return list(value.values())
            return list(value or [])
    if isinstance(source, Mapping):
        return list(source.values())
    if isinstance(source, Iterable) and not isinstance(source, (str, bytes)):
        return list(source)
    return [source]


def _field(record: Any, name: str, default: Any = "") -> Any:
    if record is None:
        return default
    if isinstance(record, Mapping):
        return record.get(name, default)
    return getattr(record, name, default)


class DashboardScreen(Screen):
    """Engagement overview with counts, recent runs and the workspace map."""

    title = "Dashboard"

    def __init__(
        self,
        *,
        asset_source: Any | None = None,
        run_source: Any | None = None,
        finding_source: Any | None = None,
        job_source: Any | None = None,
        engagement: str = "",
        operator: str = "",
        summary_loader: Callable[[], Mapping[str, Any]] | None = None,
    ) -> None:
        super().__init__()
        self.asset_source = asset_source
        self.run_source = run_source
        self.finding_source = finding_source
        self.job_source = job_source
        self.engagement = engagement
        self.operator = operator
        self._summary_loader = summary_loader
        self.summary: dict[str, Any] = {}
        self.refresh_count = 0
        self.reload()

    # ------------------------------------------------------------------ data
    def reload(self) -> None:
        """Re-read the injected sources; performs no network or scan work."""
        self.refresh_count += 1
        summary: dict[str, Any] = {}
        if self._summary_loader is not None:
            try:
                loaded = self._summary_loader()
            except Exception as exc:  # a broken loader must not kill the TUI
                self.status_message = f"could not load engagement summary: {exc}"
                loaded = {}
            if isinstance(loaded, Mapping):
                summary.update(loaded)
        assets = _as_list(self.asset_source)
        runs = _as_list(self.run_source)
        findings = _as_list(self.finding_source)
        jobs = _as_list(self.job_source)
        summary.setdefault("assets", len(assets))
        summary.setdefault("runs", len(runs))
        summary.setdefault("findings", len(findings))
        summary.setdefault("jobs", len(jobs))
        summary.setdefault("recent_runs", runs[-5:])
        summary.setdefault(
            "open_jobs",
            [
                job
                for job in jobs
                if str(_field(job, "status", _field(job, "state", ""))).lower()
                not in {"done", "completed", "stopped", "failed", "cancelled"}
            ],
        )
        self.summary = summary
        if not self.status_message:
            self.status_message = (
                f"summary refreshed: {summary.get('assets', 0)} asset(s), "
                f"{summary.get('runs', 0)} run(s), {summary.get('findings', 0)} finding(s)"
            )

    @property
    def open_jobs(self) -> list[Any]:
        value = self.summary.get("open_jobs") or []
        return list(value)

    # ------------------------------------------------------------------ actions
    def activate(self) -> Action:
        """Enter on the workspace map nothing to do; the shell owns navigation."""
        return Action.NONE

    def handle_key(self, key: str) -> Action | None:
        action = super().handle_key(key)
        if action is Action.REFRESH:
            self.reload()
        return action

    # ------------------------------------------------------------------ render
    def overview_lines(self) -> list[str]:
        summary = self.summary
        lines = [
            kv("engagement", self.engagement or "(not named)"),
            kv("operator", self.operator or "(current user)"),
            kv("assets", summary.get("assets", 0)),
            kv("runs", summary.get("runs", 0)),
            kv("findings", summary.get("findings", 0)),
            kv("jobs", summary.get("jobs", 0)),
            kv("open jobs", len(self.open_jobs)),
        ]
        for name in sorted(set(summary) - {"recent_runs", "open_jobs"}):
            if name in {"assets", "runs", "findings", "jobs"}:
                continue
            lines.append(kv(name, summary[name]))
        return lines

    def recent_run_lines(self) -> list[str]:
        runs = list(self.summary.get("recent_runs") or [])
        if not runs:
            return ["  no runs recorded"]
        lines: list[str] = []
        for run in runs:
            run_id = str(_field(run, "run_id", "") or "?")
            status = str(_field(run, "status", "") or "-")
            started = str(_field(run, "started_at", "") or "")
            lines.append(f"  {run_id:<22} {status:<10} {started}")
        return lines

    def workspace_lines(self) -> list[str]:
        lines: list[str] = []
        for item in WORKSPACES:
            lines.append(
                self.truncate(
                    f"  [{item.shortcut}] {item.title:<28} {item.primary_screen}",
                    self.width,
                )
            )
        return lines

    def render(self, width: int, height: int) -> list[str]:
        width, height = self.begin_render(width, height)
        if self.help_visible:
            return self.render_help(width, height)

        lines = [
            self.title_line("Dashboard - engagement overview", width),
            self.separator(width),
            *self.overview_lines(),
            self.separator(width),
            "recent runs:",
            *self.recent_run_lines(),
            self.separator(width),
            "workspaces (1-9,0 open from home):",
            *self.workspace_lines(),
        ]
        lines.append(self.prompt_line() or self.status_line())
        return self.fit(lines, width, height)

    def status_line(self) -> str:
        base = super().status_line()
        return f"{base}  r refresh (local read only)"
