"""Capture workspace: interfaces, capture jobs, counters and a confirmed start.

The screen is a thin view over an injected ``CaptureService``: ``i`` inventories
interfaces (read-only), ``Enter`` on an interface runs the service's preflight
and only then arms a confirmation, ``x`` stops the selected job immediately and
``r`` re-reads the local job list.  Nothing here opens a capture handle by
itself and rendering only formats cached rows - a frame never starts, stops or
inspects a capture.

Preflight is a separate, non-destructive step: a rejected preflight is shown in
``status_message`` and the confirmation is never armed.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from ._widgets import kv
from .base import Action, Screen

__all__ = ["CaptureRow", "CaptureScreen"]

#: Terminal width from which rows gain their secondary detail line.
DETAIL_WIDTH = 80


def _field(record: Any, name: str, default: Any = "") -> Any:
    if record is None:
        return default
    if isinstance(record, Mapping):
        return record.get(name, default)
    return getattr(record, name, default)


def _text(value: Any) -> str:
    value = getattr(value, "value", value)
    return "" if value is None else str(value)


def _count(value: Any) -> str:
    return "-" if value is None else str(value)


def _elapsed(job: Any) -> str:
    """Seconds between ``started_at`` and the last known timestamp.

    ``ended_at`` wins, then ``updated_at``; nothing is sampled from the clock,
    so a running job's elapsed text stays stable between renders.
    """
    started = str(_field(job, "started_at", "") or "")
    if not started:
        return "-"
    ended = str(_field(job, "ended_at", "") or _field(job, "updated_at", "") or "")
    if not ended:
        return "-"
    try:
        start = datetime.fromisoformat(started.replace("Z", "+00:00"))
        end = datetime.fromisoformat(ended.replace("Z", "+00:00"))
    except ValueError:
        return "-"
    return f"{max(0.0, (end - start).total_seconds()):.0f}s"


@dataclass(frozen=True, slots=True)
class CaptureRow:
    """One selectable row: a local interface or a persisted capture job."""

    kind: str
    identifier: str
    primary: str
    secondary: str = ""
    payload: Any = None


class CaptureScreen(Screen):
    """Interface inventory plus running/recent captures with counters."""

    title = "Capture"

    def __init__(
        self,
        service: Any | None = None,
        *,
        interfaces: Iterable[Any] | None = None,
        inventory_loader: Callable[[], Any] | None = None,
        jobs: Iterable[Any] | None = None,
        storage_note: str = "",
    ) -> None:
        super().__init__()
        self.service = service
        self._interfaces: list[Any] = list(interfaces or [])
        self._inventory_loader = inventory_loader
        self._jobs: list[Any] = list(jobs or [])
        if service is not None and jobs is None:
            self._jobs = self._safe_jobs()
        self.storage_note = storage_note or self._default_storage_note()
        self.detail: Any | None = None
        self.detail_scroll = 0
        self.preflight: Any | None = None
        self.pending: tuple[str, Any] | None = None
        self.refresh_count = 0

    def _default_storage_note(self) -> str:
        if self.service is None:
            return "storage: not configured"
        root = str(getattr(self.service, "root", "") or "")
        base = "storage: captures are sensitive evidence - keep retention bounded"
        return f"{base} ({root})" if root else base

    # ------------------------------------------------------------------ data
    def _safe_jobs(self) -> list[Any]:
        if self.service is None:
            return []
        try:
            return list(self.service.list())
        except Exception as exc:  # a corrupt job store must not kill the TUI
            self.status_message = f"could not list capture jobs: {exc}"
            return []

    def refresh_jobs(self) -> None:
        """Re-read the local job list; never starts or stops anything."""
        self.refresh_count += 1
        if self.service is None:
            self.status_message = "no capture service attached"
            return
        self._jobs = self._safe_jobs()
        self.status_message = f"{len(self._jobs)} capture job(s)"
        self._clamp()

    def inventory_interfaces(self) -> None:
        """Enumerate interfaces read-only (``i``)."""
        loader = self._inventory_loader
        if loader is None:
            from ...network.capture.interfaces import inventory

            loader = inventory
        try:
            self._interfaces = list(loader())
        except Exception as exc:
            self.status_message = f"interface inventory failed: {exc}"
            return
        self.status_message = f"{len(self._interfaces)} interface(s) inventoried (read-only)"
        self._clamp()

    @property
    def rows(self) -> list[CaptureRow]:
        rows: list[CaptureRow] = []
        for interface in self._interfaces:
            name = str(_field(interface, "name", "") or "(interface)")
            stable = str(_field(interface, "stable_id", "") or "")
            addresses = ", ".join(str(item) for item in _field(interface, "addresses", ()) or ())
            up = _field(interface, "is_up", None)
            wireless = _field(interface, "is_wireless", None)
            flags = " ".join(
                part
                for part in (
                    "" if up is None else ("up" if up else "down"),
                    "" if wireless is None else ("wireless" if wireless else "wired"),
                )
                if part
            )
            rows.append(
                CaptureRow(
                    kind="interface",
                    identifier=name,
                    primary=f"{name:<12} {flags}".rstrip(),
                    secondary=" ".join(part for part in (stable, addresses) if part),
                    payload=interface,
                )
            )
        for job in self._jobs:
            capture_id = str(_field(job, "capture_id", "") or "(job)")
            status = _text(_field(job, "status", ""))
            counters = (
                f"pkts:{_count(_field(job, 'packet_count', None))} "
                f"bytes:{_count(_field(job, 'byte_count', None))} "
                f"dropped:{_count(_field(job, 'dropped_packets', None))} "
                f"elapsed:{_elapsed(job)}"
            )
            rows.append(
                CaptureRow(
                    kind="job",
                    identifier=capture_id,
                    primary=f"{capture_id} [{status}] {counters}",
                    secondary=str(_field(job, "output_path", "") or ""),
                    payload=job,
                )
            )
        return rows

    @property
    def visible_rows(self) -> list[CaptureRow]:
        needle = self.filter_text.strip().lower()
        rows = self.rows
        if not needle:
            return rows
        return [
            row
            for row in rows
            if needle in f"{row.identifier} {row.primary} {row.secondary}".lower()
        ]

    @property
    def item_count(self) -> int:
        if self.detail is not None:
            return 0
        return len(self.visible_rows)

    @property
    def selected_row(self) -> CaptureRow | None:
        rows = self.visible_rows
        if 0 <= self.selected < len(rows):
            return rows[self.selected]
        return None

    def _clamp(self) -> None:
        self.selected = min(max(0, self.selected), max(0, len(self.visible_rows) - 1))

    # ------------------------------------------------------------------ actions
    def activate(self) -> Action:
        row = self.selected_row
        if row is None:
            self.status_message = "nothing selected"
            return Action.NONE
        if row.kind == "job":
            self.detail = row.payload
            self.detail_scroll = 0
            return Action.NAVIGATE_FORWARD
        self._preflight_start(row.payload)
        return Action.NONE

    def _preflight_start(self, interface: Any) -> None:
        if self.service is None:
            self.status_message = "no capture service attached"
            return
        name = str(_field(interface, "name", "") or _field(interface, "stable_id", ""))
        try:
            report = self.service.preflight(interface=name)
        except Exception as exc:
            self.status_message = f"preflight failed: {exc}"
            return
        self.preflight = report
        if not bool(_field(report, "ok", False)):
            errors = _field(report, "errors", ()) or ()
            reason = "; ".join(str(error) for error in errors) or "unknown reason"
            self.status_message = f"preflight rejected: {reason}"
            return
        warnings = _field(report, "warnings", ()) or ()
        note = f" ({len(warnings)} warning(s))" if warnings else ""
        self.status_message = f"preflight passed for {name}{note}"
        self.pending = ("start-capture", name)
        self.start_prompt("confirm")

    def _start_capture(self, interface: str) -> None:
        if self.service is None:
            self.status_message = "no capture service attached"
            return
        starter = getattr(self.service, "start", None)
        if not callable(starter):
            self.status_message = "capture service cannot start captures"
            return
        try:
            job = starter(interface=interface)
        except Exception as exc:
            self.status_message = f"capture start failed: {exc}"
            return
        self.status_message = f"capture started: {_field(job, 'capture_id', 'capture')}"
        self._jobs = self._safe_jobs()

    def stop_selected(self) -> None:
        """Stop the selected capture job immediately (``x``)."""
        row = self.selected_row
        if row is None or row.kind != "job":
            self.status_message = "select a capture job to stop"
            return
        if self.service is None:
            self.status_message = "no capture service attached"
            return
        stopper = getattr(self.service, "stop", None)
        if not callable(stopper):
            self.status_message = "capture service cannot stop captures"
            return
        try:
            job = stopper(row.identifier)
        except Exception as exc:
            self.status_message = f"could not stop {row.identifier}: {exc}"
            return
        self.status_message = (
            f"stop requested: {row.identifier} [{_text(_field(job, 'status', ''))}]"
        )
        self._jobs = self._safe_jobs()

    def _apply_pending(self) -> None:
        pending = self.pending
        self.pending = None
        if pending is None:
            return
        kind, payload = pending
        if kind == "start-capture":
            self._start_capture(payload)

    # ------------------------------------------------------------------ confirm
    def _confirm_key(self, key: str) -> Action:
        prompt = self.prompt
        if prompt is None:
            return Action.NONE
        if key == "x":
            # The emergency stop stays reachable even inside a confirmation.
            self.prompt = None
            self.pending = None
            self.stop_selected()
            return Action.NONE
        if key in ("n", "N", "\x1b"):
            self.prompt = None
            self.pending = None
            self.status_message = "cancelled - no capture started"
            return Action.NONE
        if key in ("y", "Y"):
            self.prompt = None
            self._apply_pending()
            return Action.NONE
        if key == "\r":
            text = prompt.text.strip().lower()
            self.prompt = None
            if text == "yes":
                self._apply_pending()
            else:
                self.pending = None
                self.status_message = "confirmation rejected: type yes or press y"
            return Action.NONE
        if key == "\x7f":
            prompt.text = prompt.text[:-1]
            return Action.NONE
        if len(key) == 1 and key.isprintable():
            prompt.text += key
        return Action.NONE

    def prompt_line(self) -> str:
        prompt = self.prompt
        if prompt is not None and prompt.mode == "confirm":
            interface = self.pending[1] if self.pending else "?"
            return (
                f"start a live capture on {interface}? "
                f"scope: this interface only; "
                f"impact: writes a PCAPNG and manifest to the capture store. "
                f"type yes or press y (n cancels): {prompt.text}_"
            )
        return super().prompt_line()

    def prompt_committed(self, mode: str, text: str) -> None:
        super().prompt_committed(mode, text)
        if mode == "filter":
            self._clamp()

    # ------------------------------------------------------------------ keys
    def handle_key(self, key: str) -> Action | None:
        normalized = self.normalize_key(key)
        if self.prompt is not None and self.prompt.mode == "confirm":
            return self._confirm_key(normalized)
        if self.prompt is None:
            if normalized == "x":
                self.stop_selected()
                return Action.NONE
            if normalized == "i":
                self.inventory_interfaces()
                return Action.NONE
        if self.detail is not None:
            return self._detail_key(normalized)
        action = super().handle_key(normalized)
        if action is Action.REFRESH:
            self.refresh_jobs()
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
        if key == "r":
            self.refresh_jobs()
            current = _field(self.detail, "capture_id", "")
            self.detail = next(
                (job for job in self._jobs if _field(job, "capture_id", "") == current),
                self.detail,
            )
            return Action.REFRESH
        return None

    # ------------------------------------------------------------------ render
    def render(self, width: int, height: int) -> list[str]:
        width, height = self.begin_render(width, height)
        if self.help_visible:
            return self.render_help(width, height)
        if self.detail is not None:
            return self._render_detail(width, height)

        rows = self.visible_rows
        lines = [
            self.title_line("Capture - interfaces & jobs", width),
            self.separator(width),
            self.truncate(self.storage_note, width),
            self.separator(width),
        ]
        if not rows:
            lines.append("  no capture configured")
            lines.append("  press i to inventory interfaces or attach a capture service")
        else:
            visible = max(1, height - len(lines) - 1)
            start, end = self.window(len(rows), visible)
            for index in range(start, end):
                row = rows[index]
                marker = "▸ " if index == self.selected else "  "
                tag = "I" if row.kind == "interface" else "J"
                lines.append(marker + self.truncate(f"[{tag}] {row.primary}", max(1, width - 2)))
                if width >= DETAIL_WIDTH and row.secondary:
                    lines.append("    " + self.truncate(row.secondary, max(1, width - 4)))
        lines.append(self.prompt_line() or self.status_line())
        return self.fit(lines, width, height)

    def _render_detail(self, width: int, height: int) -> list[str]:
        job = self.detail
        assert job is not None
        header = [
            self.title_line(f"Capture / {_field(job, 'capture_id', 'job')}", width),
            self.separator(width),
        ]
        body = self._detail_lines(job)
        visible = max(1, height - len(header) - 1)
        max_scroll = max(0, len(body) - visible)
        self.detail_scroll = min(self.detail_scroll, max_scroll)
        lines = header + body[self.detail_scroll : self.detail_scroll + visible]
        lines.append(self.truncate("j/k scroll   r refresh   Esc back   ? help", width))
        return self.fit(lines, width, height)

    def _detail_lines(self, job: Any) -> list[str]:
        source = _field(job, "source", None)
        lines = [
            kv("capture", _field(job, "capture_id", "")),
            kv("state", _text(_field(job, "status", ""))),
            kv("backend", _field(job, "backend", "")),
            kv("interface", _field(source, "interface_name", "") if source is not None else ""),
            kv("link type", _field(source, "link_type", "") if source is not None else ""),
            kv("output", _field(job, "output_path", "")),
            kv("manifest", _field(job, "manifest_path", "")),
            kv("packets", _count(_field(job, "packet_count", None))),
            kv("bytes", _count(_field(job, "byte_count", None))),
            kv("dropped", _count(_field(job, "dropped_packets", None))),
            kv("elapsed", _elapsed(job)),
            kv("started at", _field(job, "started_at", "") or "-"),
            kv("updated at", _field(job, "updated_at", "")),
            kv("error", _field(job, "error", "") or "-"),
        ]
        history = list(_field(job, "history", ()) or ())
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
        return lines

    def status_line(self) -> str:
        base = super().status_line()
        return f"{base}  i inventory  Enter start  x stop  r refresh"
