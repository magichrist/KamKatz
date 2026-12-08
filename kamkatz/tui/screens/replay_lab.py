"""Replay lab workspace: offline results, lab profiles and raw-network status.

Three focus sections (``offline`` / ``profiles`` / ``raw``) over injected
stores and services:

* ``offline`` lists stored offline replay results; Enter loads one read-only.
* ``profiles`` lists approved lab profiles; Enter runs the raw-network
  *plan* (preflight) for the selected profile - a dry run that transmits
  nothing.
* ``raw`` shows the plan and the persisted replay jobs.  Raw replay is
  unavailable unless the plan/preflight reports a validated profile, and it
  needs two confirmations typed in the screen (the lab id, then ``yes``)
  before the service's ``run`` is called with both confirmation flags.

``x`` stops the active replay job immediately through the injected service.
Rendering never calls a store or service; ``r`` refreshes explicitly.
"""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from ._widgets import json_lines, kv
from .base import Action, Screen

__all__ = ["SECTIONS", "SECTION_LABELS", "ReplayLabScreen"]

#: Focus sections, in display order.
SECTIONS: tuple[str, ...] = ("offline", "profiles", "raw")

SECTION_LABELS: dict[str, str] = {
    "offline": "Offline replay",
    "profiles": "Lab profiles",
    "raw": "Raw network",
}

Runner = Callable[[Any], Any]


def default_runner(awaitable: Any) -> Any:
    """Run one awaitable from synchronous TUI code (see live_view)."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(awaitable)
    closer = getattr(awaitable, "close", None)
    if callable(closer):
        closer()
    raise RuntimeError("cannot run an async service call inside an active event loop")


def _field(record: Any, name: str, default: Any = "") -> Any:
    if record is None:
        return default
    if isinstance(record, Mapping):
        return record.get(name, default)
    return getattr(record, name, default)


def _text(value: Any) -> str:
    value = getattr(value, "value", value)
    return "" if value is None else str(value)


class ReplayLabScreen(Screen):
    """Offline results, lab profiles and the guarded raw-network replay flow."""

    title = "Replay lab"

    def __init__(
        self,
        *,
        profile_store: Any | None = None,
        replay_service: Any | None = None,
        job_store: Any | None = None,
        offline_store: Any | None = None,
        capture_path: str = "",
        profiles: Iterable[Any] | None = None,
        offline_results: Iterable[Any] | None = None,
        jobs: Iterable[Any] | None = None,
        operator: str = "",
        runner: Runner | None = None,
    ) -> None:
        super().__init__()
        self.profile_store = profile_store
        self.replay_service = replay_service
        self.job_store = job_store
        self.offline_store = offline_store
        self.capture_path = capture_path
        self.operator = operator
        self._runner = runner if runner is not None else default_runner
        self.profiles: list[Any] = list(profiles or [])
        self.offline_items: list[Any] = list(offline_results or [])
        self.jobs: list[Any] = list(jobs or [])
        self.plan: Any | None = None
        self.detail_lines: list[str] | None = None
        self.detail_scroll = 0
        self.pending_profile = ""
        self.active_job_id = ""
        self.refresh_count = 0
        self.set_focus_targets(SECTIONS)
        has_store = any(store is not None for store in (profile_store, job_store, offline_store))
        has_service_jobs = replay_service is not None and getattr(replay_service, "jobs", None) is not None
        if has_store or has_service_jobs:
            self._load_all()

    # ------------------------------------------------------------------ calls
    def _call(self, func: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        result = func(*args, **kwargs)
        if inspect.isawaitable(result):
            return self._runner(result)
        return result

    # ------------------------------------------------------------------ data
    def _jobs_store(self) -> Any | None:
        if self.job_store is not None:
            return self.job_store
        return getattr(self.replay_service, "jobs", None)

    def _load_all(self) -> None:
        if self.profile_store is not None:
            try:
                self.profiles = list(self.profile_store.list())
            except Exception as exc:
                self.status_message = f"could not list lab profiles: {exc}"
        if self.offline_store is not None:
            lister = getattr(self.offline_store, "list_ids", None)
            if callable(lister):
                try:
                    self.offline_items = list(lister())
                except Exception as exc:
                    self.status_message = f"could not list offline results: {exc}"
        store = self._jobs_store()
        if store is not None:
            try:
                self.jobs = list(store.list())
            except Exception as exc:
                self.status_message = f"could not list replay jobs: {exc}"

    def refresh(self) -> None:
        """Re-read the local stores; never talks to the network."""
        self.refresh_count += 1
        self.status_message = ""
        self._load_all()
        if not self.status_message:
            self.status_message = (
                f"refreshed: {len(self.profiles)} profile(s), "
                f"{len(self.offline_items)} offline result(s), {len(self.jobs)} job(s)"
            )

    def _section_items(self, section: str) -> list[Any]:
        if section == "offline":
            return self.offline_items
        if section == "profiles":
            return self.profiles
        return self.jobs

    def _item_text(self, section: str, item: Any) -> str:
        if section == "offline":
            if isinstance(item, str):
                return item
            return str(_field(item, "replay_id", "") or _field(item, "id", "") or item)
        if section == "profiles":
            return (
                f"{_field(item, 'lab_id', '?')}  owner:{_field(item, 'owner', '')}  "
                f"iface:{_field(item, 'interface_stable_id', '')}  "
                f"approved:{_field(item, 'approved_at', None) or 'no'}"
            )
        metrics = _field(item, "metrics", None)
        return (
            f"{_field(item, 'job_id', '?')} [{_text(_field(item, 'state', ''))}] "
            f"{_text(_field(item, 'mode', ''))} profile:{_field(item, 'profile_id', '')} "
            f"tx:{_field(metrics, 'transmitted', 0)}"
        )

    def _visible(self, section: str) -> list[Any]:
        items = self._section_items(section)
        needle = self.filter_text.strip().lower()
        if not needle:
            return items
        return [item for item in items if needle in self._item_text(section, item).lower()]

    @property
    def item_count(self) -> int:
        if self.detail_lines is not None:
            return 0
        return len(self._visible(self.focused))

    def _selected_item(self) -> Any | None:
        items = self._visible(self.focused)
        if 0 <= self.selected < len(items):
            return items[self.selected]
        return None

    def _clamp(self) -> None:
        self.selected = min(max(0, self.selected), max(0, len(self._visible(self.focused)) - 1))

    def _focus(self, name: str) -> None:
        for _ in range(len(self.focus_targets)):
            if self.focused == name:
                return
            self.focus_next()

    # ------------------------------------------------------------------ raw plan
    def _plan_ready(self) -> bool:
        plan = self.plan
        if plan is None:
            return False
        ready = getattr(plan, "ready", None)
        if isinstance(ready, bool):
            return ready
        if isinstance(plan, Mapping) and "ready" in plan:
            return bool(plan["ready"])
        state = _text(_field(plan, "state", ""))
        if state:
            return state == "ready_for_operator_confirmation"
        preflight = _field(plan, "preflight", None)
        return bool(_field(preflight, "passed", False))

    def _plan_profile_id(self) -> str:
        if self.plan is not None:
            profile_id = str(_field(self.plan, "profile_id", "") or "")
            if profile_id:
                return profile_id
        item = self._selected_item()
        if self.focused == "profiles" and item is not None:
            return str(_field(item, "lab_id", "") or "")
        return self.pending_profile

    def plan_raw(self) -> None:
        """Run the dry-run plan/preflight for the selected lab profile."""
        if self.replay_service is None:
            self.status_message = "no replay service attached"
            return
        profile_id = self._plan_profile_id()
        if not profile_id:
            self.status_message = "select a lab profile first"
            return
        if not self.capture_path:
            self.status_message = "no capture path configured for planning"
            return
        planner = getattr(self.replay_service, "plan", None)
        if not callable(planner):
            self.status_message = "replay service cannot plan"
            return
        try:
            self.plan = self._call(planner, self.capture_path, profile_id)
        except Exception as exc:
            self.status_message = f"replay plan failed: {exc}"
            return
        self.pending_profile = profile_id
        state = _text(_field(self.plan, "state", ""))
        verdict = "validated" if self._plan_ready() else "rejected"
        self.status_message = f"plan {verdict} for {profile_id} [{state or 'unknown state'}]"
        self._focus("raw")

    def _begin_raw(self) -> None:
        """Start the two typed confirmations; never transmits by itself."""
        if not self._plan_ready():
            self.status_message = "raw replay unavailable: no validated profile/plan"
            return
        runner = getattr(self.replay_service, "run", None) if self.replay_service is not None else None
        if not callable(runner):
            self.status_message = "raw replay unavailable: no replay service attached"
            return
        self.pending_profile = self._plan_profile_id()
        self.start_prompt("confirm-isolation")
        self.status_message = (
            f"raw replay needs two typed confirmations for profile {self.pending_profile}"
        )

    def _run_raw(self) -> None:
        runner = getattr(self.replay_service, "run", None) if self.replay_service is not None else None
        if not callable(runner):
            self.status_message = "raw replay unavailable: no replay service attached"
            return
        try:
            job = self._call(
                runner,
                self.capture_path,
                self.pending_profile,
                confirm_isolated_lab=True,
                confirm=True,
                operator=self.operator,
            )
        except Exception as exc:
            self.status_message = f"raw replay rejected: {exc}"
            return
        self.active_job_id = str(_field(job, "job_id", "") or "")
        self.status_message = f"raw replay started: {self.active_job_id or 'job'}"
        self._load_all()

    def stop_active(self) -> None:
        """Stop the active replay job immediately (``x``)."""
        job_id = self._active_job_id()
        if not job_id:
            self.status_message = "no active replay job to stop"
            return
        stopper = (
            getattr(self.replay_service, "stop", None) if self.replay_service is not None else None
        )
        if not callable(stopper):
            self.status_message = "replay service cannot stop jobs"
            return
        try:
            job = self._call(stopper, job_id)
        except Exception as exc:
            self.status_message = f"could not stop {job_id}: {exc}"
            return
        self.status_message = (
            f"replay stopped: {job_id} [{_text(_field(job, 'state', '')) or 'stopped'}]"
        )
        self.active_job_id = ""
        self._load_all()

    def _active_job_id(self) -> str:
        if self.active_job_id:
            return self.active_job_id
        item = self._selected_item()
        if self.focused != "raw" or item is None:
            return ""
        if _text(_field(item, "state", "")) == "running":
            return str(_field(item, "job_id", "") or "")
        return ""

    # ------------------------------------------------------------------ offline
    def _open_offline(self) -> None:
        item = self._selected_item()
        if item is None:
            self.status_message = "no offline replay result selected"
            return
        loader = getattr(self.offline_store, "load", None)
        document: Any = item
        if callable(loader) and isinstance(item, str):
            try:
                document = loader(item)
            except Exception as exc:
                self.status_message = f"could not load offline result: {exc}"
                return
        self.detail_lines = self._document_lines(document)
        self.detail_scroll = 0
        self.status_message = "offline replay result validated (read-only)"

    @staticmethod
    def _document_lines(document: Any) -> list[str]:
        if isinstance(document, Mapping):
            lines: list[str] = []
            for name in sorted(document):
                value = document[name]
                if isinstance(value, (Mapping, list, tuple)) and value:
                    lines.append(f"{name}:")
                    lines.extend("  " + line for line in json_lines(value))
                else:
                    lines.append(kv(name, value))
            return lines
        return str(document).splitlines() or ["(empty document)"]

    # ------------------------------------------------------------------ actions
    def activate(self) -> Action:
        if self.focused == "offline":
            self._open_offline()
            return Action.NONE
        if self.focused == "profiles":
            self.plan_raw()
            return Action.NONE
        # raw
        if self._plan_ready():
            self._begin_raw()
        elif self.plan is None and (self.pending_profile or self.profiles):
            self.plan_raw()
        else:
            self.status_message = "raw replay unavailable: no validated profile/plan"
        return Action.NONE

    def prompt_committed(self, mode: str, text: str) -> None:
        if mode == "confirm-isolation":
            expected = self.pending_profile
            if text.strip() != expected:
                self.status_message = (
                    f"isolation not confirmed: type the exact lab id {expected!r}"
                )
                return
            self.start_prompt("confirm-transmit")
            self.status_message = "isolation confirmed - type yes to transmit"
            return
        if mode == "confirm-transmit":
            if text.strip().lower() != "yes":
                self.status_message = "transmission not confirmed"
                return
            self._run_raw()
            return
        super().prompt_committed(mode, text)
        if mode == "filter":
            self._clamp()

    def prompt_line(self) -> str:
        prompt = self.prompt
        if prompt is not None and prompt.mode == "confirm-isolation":
            return (
                f"type the lab id ({self.pending_profile}) to confirm isolation "
                f"(scope: isolated lab profile only; impact: captured packets will be "
                f"transmitted on the lab interface): {prompt.text}_"
            )
        if prompt is not None and prompt.mode == "confirm-transmit":
            return (
                f"type yes to transmit to the lab target "
                f"(impact: raw packets are sent; no production interface is allowed): "
                f"{prompt.text}_"
            )
        return super().prompt_line()

    def handle_key(self, key: str) -> Action | None:
        normalized = self.normalize_key(key)
        if self.prompt is not None:
            return super().handle_key(normalized)
        if normalized == "x":
            self.stop_active()
            return Action.NONE
        if self.detail_lines is not None:
            return self._detail_key(normalized)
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
            self.detail_lines = None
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
    def render_pane(self, section: str, width: int, height: int) -> list[str]:
        """Body lines for one section, bounded to ``height`` rows."""
        if section == "raw":
            lines = self._raw_lines(width)
            return self.fit(lines, width, height)
        label = SECTION_LABELS[section].upper()
        items = self._visible(section)
        lines = [self.truncate(f"{label} ({len(items)})", width)]
        if not items:
            lines.append("  none stored")
            return lines
        start, end = self.window(len(items), max(1, height - 1))
        for index in range(start, end):
            marker = "▸ " if index == self.selected else "  "
            lines.append(
                marker + self.truncate(self._item_text(section, items[index]), max(1, width - 2))
            )
        return self.fit(lines, width, height)

    def _raw_lines(self, width: int) -> list[str]:
        lines = [self.truncate("RAW NETWORK REPLAY (isolated lab only)", width)]
        if self.plan is not None:
            plan = self.plan
            lines.append(
                self.truncate(
                    f"plan: {_field(plan, 'profile_id', '?')} "
                    f"state={_text(_field(plan, 'state', '')) or '?'} "
                    f"packets={_field(plan, 'packets', 0)} "
                    f"interface={_field(plan, 'interface', '') or '?'}",
                    width,
                )
            )
            lines.append(
                self.truncate(
                    f"validated: {'yes' if self._plan_ready() else 'no - raw replay is unavailable'}",
                    width,
                )
            )
        else:
            lines.append("plan: none - select a lab profile and press Enter")
        lines.append(self.truncate(f"capture: {self.capture_path or '(not configured)'}", width))
        lines.append(self.separator(width))
        lines.append(self.truncate(f"replay jobs ({len(self.jobs)})", width))
        if not self.jobs:
            lines.append("  no replay jobs recorded")
        else:
            for index, job in enumerate(self._visible("raw")):
                marker = "▸ " if index == self.selected else "  "
                lines.append(
                    marker + self.truncate(self._item_text("raw", job), max(1, width - 2))
                )
        return lines

    def render(self, width: int, height: int) -> list[str]:
        width, height = self.begin_render(width, height)
        if self.help_visible:
            return self.render_help(width, height)
        if self.detail_lines is not None:
            return self._render_detail(width, height)

        lines = [
            self.title_line("Replay lab", width),
            self.separator(width),
            self.truncate(self._tab_bar(), width),
            self.separator(width),
        ]
        lines.extend(self.render_pane(self.focused, width, max(1, height - len(lines) - 1)))
        lines.append(self.prompt_line() or self.status_line())
        return self.fit(lines, width, height)

    def _tab_bar(self) -> str:
        cells = [
            f"[{SECTION_LABELS[section]}]"
            if section == self.focused
            else f" {SECTION_LABELS[section]} "
            for section in SECTIONS
        ]
        text = "".join(cells)
        if len(text) > self.width:
            return f"section {SECTIONS.index(self.focused) + 1}/{len(SECTIONS)}: {self.focused}"
        return text

    def _render_detail(self, width: int, height: int) -> list[str]:
        header = [self.title_line("Replay lab / detail", width), self.separator(width)]
        body = self.detail_lines or []
        visible = max(1, height - len(header) - 1)
        max_scroll = max(0, len(body) - visible)
        self.detail_scroll = min(self.detail_scroll, max_scroll)
        lines = header + body[self.detail_scroll : self.detail_scroll + visible]
        lines.append(self.truncate("j/k scroll   Esc back   ? help", width))
        return self.fit(lines, width, height)

    def status_line(self) -> str:
        base = super().status_line()
        hints = "Enter plan/open  x stop"
        if self.prompt is not None:
            return base
        return f"{base}  {hints}"
