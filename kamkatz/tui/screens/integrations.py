"""Integrations / doctor / jobs workspace.

Three focus sections over shared services:

* ``doctor`` - tool availability from :func:`kamkatz.app.diagnostics.diagnose_tools`
  (read-only PATH/version probes, run only on an explicit refresh).
* ``integrations`` - the module catalogue's integration entries, injected by
  the shell or read through a loader.
* ``jobs`` - the jobs held by an injected job store (capture, replay, ...).

The screen never starts a job or a scan.  Cancelling a job is a state-changing
action, so ``x`` does not do it directly: it fills a
:class:`~kamkatz.tui.screens.confirmation.ConfirmationRequest` (target,
operation, scope, impact) and returns :data:`Action.CONFIRM` so the shell shows
the review screen first.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from typing import Any

from ._widgets import kv
from .base import Action, Screen
from .confirmation import ConfirmationRequest

__all__ = ["SECTIONS", "IntegrationsScreen"]

#: Focus sections, in display order.
SECTIONS: tuple[str, ...] = ("doctor", "integrations", "jobs")


def _field(record: Any, name: str, default: Any = "") -> Any:
    if record is None:
        return default
    if isinstance(record, Mapping):
        return record.get(name, default)
    return getattr(record, name, default)


def _text(value: Any) -> str:
    value = getattr(value, "value", value)
    return "" if value is None else str(value)


def _listed(source: Any) -> list[Any]:
    """Materialise a store or iterable through its own list method."""
    if source is None:
        return []
    for name in ("list", "all", "jobs"):
        method = getattr(source, name, None)
        if callable(method):
            try:
                value = method()
            except Exception:
                return []
            return list(value or [])
    if isinstance(source, Mapping):
        return list(source.values())
    if isinstance(source, Iterable) and not isinstance(source, (str, bytes)):
        return list(source)
    return []


class IntegrationsScreen(Screen):
    """Tool diagnostics, integration entries and job control."""

    title = "Integrations, doctor & jobs"

    def __init__(
        self,
        *,
        doctor: Callable[[], Iterable[Any]] | None = None,
        diagnostics: Iterable[Any] | None = None,
        integration_source: Any | None = None,
        job_store: Any | None = None,
        jobs: Iterable[Any] | None = None,
        cancel_job: Callable[[str], Any] | None = None,
    ) -> None:
        super().__init__()
        self._doctor = doctor
        self._diagnostics = list(diagnostics) if diagnostics is not None else None
        self.integration_source = integration_source
        self.job_store = job_store
        self._jobs = list(jobs) if jobs is not None else _listed(job_store)
        self._cancel_job = cancel_job
        self.diagnostics: list[Any] = list(self._diagnostics or [])
        self.integrations: list[Any] = _listed(integration_source)
        self.detail: tuple[str, Any] | None = None
        self.detail_scroll = 0
        self.refresh_count = 0
        #: Filled when a state-changing action needs the review screen.
        self.pending_confirmation: ConfirmationRequest | None = None
        self.set_focus_targets(SECTIONS)

    # ------------------------------------------------------------------ data
    def refresh(self) -> None:
        """Re-run the doctor probe and re-read the local stores."""
        self.refresh_count += 1
        doctor = self._doctor
        if doctor is None:
            from ...app.diagnostics import diagnose_tools

            doctor = diagnose_tools
        try:
            self.diagnostics = list(doctor())
        except Exception as exc:  # a broken probe must not kill the TUI
            self.status_message = f"doctor probe failed: {exc}"
        self.integrations = _listed(self.integration_source)
        self._jobs = _listed(self.job_store)
        if not self.status_message:
            self.status_message = (
                f"doctor: {len(self.diagnostics)} tool(s); "
                f"{len(self.integrations)} integration(s); {len(self._jobs)} job(s)"
            )
        self._clamp()

    def _items(self, section: str) -> list[Any]:
        if section == "doctor":
            return self.diagnostics
        if section == "integrations":
            return self.integrations
        return self._jobs

    def _item_text(self, section: str, item: Any) -> str:
        if section == "doctor":
            found = bool(_field(item, "found", False))
            mark = "✓" if found else "✗"
            required = "required" if _field(item, "required", False) else "optional"
            version = _text(_field(item, "version", ""))
            return (
                f"{mark} {_text(_field(item, 'name', '?')):<12} {required:<8} "
                f"{version or '-':<12} {_field(item, 'path', '')}"
            )
        if section == "integrations":
            return (
                f"{_text(_field(item, 'identifier', _field(item, 'name', '?'))):<32} "
                f"{_text(_field(item, 'trust', _field(item, 'status', '')))}"
            )
        job_id = _field(item, "job_id", _field(item, "capture_id", "?"))
        state = _text(_field(item, "state", _field(item, "status", "")))
        return (
            f"{job_id!s:<20} {state:<12} "
            f"{_text(_field(item, 'mode', _field(item, 'kind', '')))} "
            f"{_text(_field(item, 'progress', ''))}"
        )

    @property
    def item_count(self) -> int:
        if self.detail is not None:
            return 0
        return len(self._items(self.focused))

    @property
    def selected_item(self) -> Any | None:
        items = self._items(self.focused)
        if 0 <= self.selected < len(items):
            return items[self.selected]
        return None

    def _clamp(self) -> None:
        self.selected = min(max(0, self.selected), max(0, len(self._items(self.focused)) - 1))

    # ------------------------------------------------------------------ actions
    def activate(self) -> Action:
        item = self.selected_item
        if item is None:
            self.status_message = "nothing selected"
            return Action.NONE
        self.detail = (self.focused, item)
        self.detail_scroll = 0
        return Action.NAVIGATE_FORWARD

    def request_cancel_selected(self) -> Action:
        """Fill a review request for cancelling the selected job (``x``)."""
        if self.focused != "jobs":
            self.status_message = "switch to the jobs section to cancel a job"
            return Action.NONE
        item = self.selected_item
        if item is None:
            self.status_message = "select a job to cancel"
            return Action.NONE
        job_id = str(_field(item, "job_id", _field(item, "capture_id", "")))
        if not job_id:
            self.status_message = "the selected job has no id"
            return Action.NONE
        if self.job_store is None and self._cancel_job is None:
            self.status_message = "no job store attached - cannot cancel"
            return Action.NONE
        state = _text(_field(item, "state", _field(item, "status", ""))) or "unknown"
        self.pending_confirmation = ConfirmationRequest(
            target=job_id,
            operation="cancel job",
            scope="local job manager; no new network activity is started",
            impact="the job stops; partial output and evidence are retained",
            details=(f"current state: {state}",),
            on_confirm=lambda: self._perform_cancel(job_id),
        )
        return Action.CONFIRM

    def _perform_cancel(self, job_id: str) -> Any:
        canceller = self._cancel_job
        if canceller is None:
            canceller = getattr(self.job_store, "cancel", None) or getattr(self.job_store, "stop", None)
        if not callable(canceller):
            self.status_message = "job store cannot cancel jobs"
            return None
        try:
            result = canceller(job_id)
        except Exception as exc:
            self.status_message = f"could not cancel {job_id}: {exc}"
            return None
        self.status_message = f"cancellation requested for {job_id}"
        self._jobs = _listed(self.job_store)
        self._clamp()
        return result

    # ------------------------------------------------------------------ keys
    def handle_key(self, key: str) -> Action | None:
        normalized = self.normalize_key(key)
        if self.detail is not None:
            return self._detail_key(normalized)
        if normalized == "x":
            return self.request_cancel_selected()
        if normalized in ("h", "l", "\t", "\x1b[Z"):
            action = super().handle_key(normalized)
            self.selected = 0
            return action
        action = super().handle_key(normalized)
        if action is Action.REFRESH:
            self.refresh()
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
        if key == "g":
            self.detail_scroll = 0
            return Action.NONE
        if key == "G":
            self.detail_scroll = 1_000_000
            return Action.NONE
        return None

    # ------------------------------------------------------------------ render
    def _tab_bar(self) -> str:
        cells = [f"[{section}]" if section == self.focused else f" {section} " for section in SECTIONS]
        text = "".join(cells)
        if len(text) > self.width:
            return f"section {SECTIONS.index(self.focused) + 1}/{len(SECTIONS)}: {self.focused}"
        return text

    def render(self, width: int, height: int) -> list[str]:
        width, height = self.begin_render(width, height)
        if self.help_visible:
            return self.render_help(width, height)
        if self.detail is not None:
            return self._render_detail(width, height)

        lines = [
            self.title_line("Integrations / doctor / jobs", width),
            self.separator(width),
            self.truncate(self._tab_bar(), width),
            self.separator(width),
        ]
        lines.extend(self._section_lines(width, max(1, height - len(lines) - 1)))
        lines.append(self.prompt_line() or self.status_line())
        return self.fit(lines, width, height)

    def _section_lines(self, width: int, height: int) -> list[str]:
        items = self._items(self.focused)
        lines = [self.truncate(f"{self.focused.upper()} ({len(items)})", width)]
        if not items:
            lines.append(f"  no {self.focused} entries (r refreshes)")
            return lines
        start, end = self.window(len(items), max(1, height - 1))
        for index in range(start, end):
            marker = "▸ " if index == self.selected else "  "
            lines.append(
                marker + self.truncate(self._item_text(self.focused, items[index]), max(1, width - 2))
            )
        return lines

    def _render_detail(self, width: int, height: int) -> list[str]:
        assert self.detail is not None
        section, item = self.detail
        header = [
            self.title_line(f"{section} / detail", width),
            self.separator(width),
        ]
        body = self._detail_lines(section, item)
        visible = max(1, height - len(header) - 1)
        max_scroll = max(0, len(body) - visible)
        self.detail_scroll = min(self.detail_scroll, max_scroll)
        lines = header + body[self.detail_scroll : self.detail_scroll + visible]
        lines.append(self.truncate("j/k scroll   Esc back   ? help", width))
        return self.fit(lines, width, height)

    def _detail_lines(self, section: str, item: Any) -> list[str]:
        if section == "doctor":
            return [
                kv("tool", _field(item, "name", "")),
                kv("kind", _field(item, "kind", "")),
                kv("found", "yes" if _field(item, "found", False) else "no"),
                kv("required", "yes" if _field(item, "required", False) else "no"),
                kv("version", _field(item, "version", "")),
                kv("path", _field(item, "path", "")),
                kv("note", _field(item, "note", "")),
            ]
        if section == "integrations":
            lines: list[str] = []
            data = item.to_dict() if callable(getattr(item, "to_dict", None)) else None
            if isinstance(data, Mapping):
                for name in sorted(data):
                    lines.append(kv(name, data[name]))
            else:
                for name in ("identifier", "title", "trust", "safety", "source", "detail"):
                    value = _field(item, name, None)
                    if value not in (None, ""):
                        lines.append(kv(name, value))
            return lines or ["(no stored detail)"]
        lines = []
        for name in (
            "job_id",
            "capture_id",
            "state",
            "status",
            "mode",
            "kind",
            "started_at",
            "updated_at",
            "error",
            "output_path",
        ):
            value = _field(item, name, None)
            if value not in (None, ""):
                lines.append(kv(name, value))
        history = list(_field(item, "history", ()) or ())
        if history:
            lines.extend(["", "[history]"])
            for entry in history[-10:]:
                lines.append(
                    "  "
                    + self.truncate(
                        f"{_field(entry, 'at', '')}  {_text(_field(entry, 'status', ''))}  "
                        f"{_field(entry, 'note', '')}",
                        160,
                    )
                )
        return lines or ["(no stored detail)"]

    def status_line(self) -> str:
        base = super().status_line()
        if self.pending_confirmation is not None:
            base = f"{base}  pending: {self.pending_confirmation.operation}"
        return f"{base}  h/l sections  Enter inspect  x cancel job  r refresh"
