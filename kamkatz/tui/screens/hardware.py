"""Hardware controls workspace: capability inventory, state reads and emergency stop.

Two focus panes (``capabilities`` / ``detail``) over an injected
``CameraHardwareManager``.  Discovery and state reads happen only on an
explicit refresh or Enter - rendering never talks to a provider.  The state
snapshot is a confirmed action: the operator has to type ``yes`` (or press
``y``) and it is rejected outright when the manager cannot take one.  ``x``
latches the manager's emergency stop immediately; that hotkey never waits for
a confirmation.
"""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from ._widgets import joined, kv
from .base import Action, Screen

__all__ = ["PANES", "HardwareScreen", "default_runner"]

#: Focus panes, side by side (wide) or one at a time (narrow).
PANES: tuple[str, ...] = ("capabilities", "detail")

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


class HardwareScreen(Screen):
    """Capabilities, current state and a confirmed snapshot with emergency stop."""

    title = "Hardware controls"

    def __init__(
        self,
        manager: Any | None = None,
        *,
        capabilities: Iterable[Any] | None = None,
        states: Mapping[str, Any] | None = None,
        runner: Runner | None = None,
    ) -> None:
        super().__init__()
        self.manager = manager
        self.capabilities: list[Any] = list(capabilities or [])
        self.states: dict[str, Any] = dict(states or {})
        self._runner = runner if runner is not None else default_runner
        self.snapshots: list[Any] = []
        self.pending: str | None = None
        self.detail_scroll = 0
        self.refresh_count = 0
        self.emergency_latched = False
        self.set_focus_targets(PANES)

    # ------------------------------------------------------------------ calls
    def _call(self, func: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        result = func(*args, **kwargs)
        if inspect.isawaitable(result):
            return self._runner(result)
        return result

    @property
    def asset_id(self) -> str:
        return str(_field(self.manager, "asset_id", "") or "")

    # ------------------------------------------------------------------ data
    def refresh(self) -> None:
        """Discover capabilities and read every readable state; never moves anything."""
        self.refresh_count += 1
        if self.manager is None:
            self.status_message = "no hardware manager attached"
            return
        try:
            discover = getattr(self.manager, "discover", None)
            if callable(discover):
                self.capabilities = list(self._call(discover) or [])
            reader = getattr(self.manager, "read", None)
            if callable(reader):
                states = self._call(reader)
                if isinstance(states, Mapping):
                    self.states = dict(states)
                else:
                    self.states = {
                        str(_field(state, "capability_id", "")): state for state in states or ()
                    }
            self.status_message = (
                f"discovered {len(self.capabilities)} capability(ies), "
                f"{len(self.states)} state(s) read"
            )
        except Exception as exc:  # a broken provider must not kill the TUI
            self.status_message = f"hardware discovery failed: {exc}"
        self._clamp()

    @property
    def visible_capabilities(self) -> list[Any]:
        needle = self.filter_text.strip().lower()
        if not needle:
            return list(self.capabilities)
        filtered = []
        for capability in self.capabilities:
            haystack = " ".join(
                (
                    str(_field(capability, "capability_id", "")),
                    str(_field(capability, "name", "")),
                    _text(_field(capability, "category", "")),
                    _text(_field(capability, "discovery_status", "")),
                )
            ).lower()
            if needle in haystack:
                filtered.append(capability)
        return filtered

    @property
    def item_count(self) -> int:
        return len(self.visible_capabilities)

    @property
    def selected_capability(self) -> Any | None:
        rows = self.visible_capabilities
        if 0 <= self.selected < len(rows):
            return rows[self.selected]
        return None

    def _clamp(self) -> None:
        self.selected = min(max(0, self.selected), max(0, len(self.visible_capabilities) - 1))

    # ------------------------------------------------------------------ actions
    def activate(self) -> Action:
        if self.focused == "detail":
            self.focus_prev()
            return Action.NONE
        capability = self.selected_capability
        if capability is None:
            self.status_message = "no capability selected"
            return Action.NONE
        capability_id = str(_field(capability, "capability_id", ""))
        reader = getattr(self.manager, "read", None) if self.manager is not None else None
        if not callable(reader):
            self.status_message = "hardware manager cannot read state"
            return Action.NONE
        try:
            states = self._call(reader, capability_id)
        except Exception as exc:
            self.status_message = f"could not read {capability_id}: {exc}"
            return Action.NONE
        if isinstance(states, Mapping):
            self.states.update(states)
        elif states is not None:
            self.states[capability_id] = states
        state = self.states.get(capability_id)
        if state is not None and not _field(state, "readable", False):
            self.status_message = f"{capability_id} is not readable"
        else:
            self.status_message = f"read {capability_id}: {_field(state, 'value', None)}"
        self.focus_next()
        return Action.NAVIGATE_FORWARD

    def request_snapshot(self) -> None:
        """Arm the snapshot confirmation; nothing is read or written yet."""
        snapshotter = getattr(self.manager, "snapshot", None) if self.manager is not None else None
        if not callable(snapshotter):
            self.status_message = "hardware manager cannot take a state snapshot"
            return
        if not self.capabilities:
            self.status_message = "no capabilities discovered - refresh first"
            return
        self.pending = "snapshot"
        self.start_prompt("confirm")

    def _take_snapshot(self) -> None:
        snapshotter = getattr(self.manager, "snapshot", None) if self.manager is not None else None
        if not callable(snapshotter):
            self.status_message = "hardware manager cannot take a state snapshot"
            return
        try:
            snapshot = self._call(snapshotter)
        except Exception as exc:
            self.status_message = f"state snapshot failed: {exc}"
            return
        self.snapshots.append(snapshot)
        values = _field(snapshot, "values", {}) or {}
        self.status_message = f"state snapshot taken: {len(values)} readable value(s)"

    def emergency_stop(self) -> None:
        """Latch the stop and halt every provider; never waits for confirmation."""
        stopper = getattr(self.manager, "stop", None) if self.manager is not None else None
        if not callable(stopper):
            self.status_message = "hardware manager cannot stop operations"
            return
        try:
            stopped = self._call(stopper)
        except Exception as exc:
            self.status_message = f"emergency stop failed: {exc}"
            return
        self.emergency_latched = True
        names = ", ".join(str(item) for item in stopped or ()) or "no provider acknowledged"
        self.status_message = f"EMERGENCY STOP latched ({names})"

    def _apply_pending(self) -> None:
        pending = self.pending
        self.pending = None
        if pending == "snapshot":
            self._take_snapshot()

    # ------------------------------------------------------------------ confirm
    def _confirm_key(self, key: str) -> Action:
        prompt = self.prompt
        if prompt is None:
            return Action.NONE
        if key == "x":
            # The emergency stop stays reachable even inside a confirmation.
            self.prompt = None
            self.pending = None
            self.emergency_stop()
            return Action.NONE
        if key in ("n", "N", "\x1b"):
            self.prompt = None
            self.pending = None
            self.status_message = "cancelled - nothing changed"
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
            return (
                "take a state snapshot of every readable control? "
                "scope: read-only state read; no device setting is changed. "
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
        if normalized == "x" and self.prompt is None:
            self.emergency_stop()
            return Action.NONE
        if normalized == "s" and self.prompt is None:
            self.request_snapshot()
            return Action.NONE
        if self.focused == "detail" and self.prompt is None:
            if normalized == "j":
                self.detail_scroll += 1
                return Action.NONE
            if normalized == "k":
                self.detail_scroll = max(0, self.detail_scroll - 1)
                return Action.NONE
            if normalized == "g":
                self.detail_scroll = 0
                return Action.NONE
            if normalized == "G":
                self.detail_scroll = 1_000_000
                return Action.NONE
        action = super().handle_key(normalized)
        if action is Action.REFRESH:
            self.refresh()
        return action

    # ------------------------------------------------------------------ render
    def render_pane(self, pane: str, width: int, height: int) -> list[str]:
        """Body lines for one pane, bounded to ``height`` rows."""
        if pane == "detail":
            body = self._detail_lines()
            visible = max(1, height)
            max_scroll = max(0, len(body) - visible)
            self.detail_scroll = min(self.detail_scroll, max_scroll)
            return self.fit(body[self.detail_scroll : self.detail_scroll + visible], width, height)
        return self.fit(self._capability_lines(width, height), width, height)

    def _capability_lines(self, width: int, height: int) -> list[str]:
        rows = self.visible_capabilities
        lines = [self.truncate(f"CAPABILITIES ({len(rows)}/{len(self.capabilities)})", width)]
        if not rows:
            lines.append("  no capabilities discovered")
            lines.append("  attach a hardware manager and press r")
            return lines
        start, end = self.window(len(rows), max(1, height - 1))
        for index in range(start, end):
            capability = rows[index]
            marker = "▸ " if index == self.selected else "  "
            category = _text(_field(capability, "category", ""))
            status = _text(_field(capability, "discovery_status", ""))
            access = (
                ("r" if _field(capability, "readable", False) else "-")
                + ("w" if _field(capability, "writable", False) else "-")
            )
            lines.append(
                self.truncate(
                    f"{marker}{_field(capability, 'capability_id', '?')}  [{status}] "
                    f"{category}  {access}",
                    width,
                )
            )
        return lines

    def _detail_lines(self) -> list[str]:
        capability = self.selected_capability
        if capability is None:
            return ["DETAIL", "  (no capability selected)"]
        capability_id = str(_field(capability, "capability_id", ""))
        header = [f"DETAIL - {capability_id}"]
        value_range = _field(capability, "value_range", None)
        range_text = (
            value_range.describe()
            if hasattr(value_range, "describe")
            else str(value_range or "(not stated)")
        )
        lines = [
            *header,
            kv("id", capability_id),
            kv("name", _field(capability, "name", "")),
            kv("category", _text(_field(capability, "category", ""))),
            kv("provider", _field(capability, "provider", "")),
            kv("protocol", _field(capability, "protocol_version", "")),
            kv("discovery", _text(_field(capability, "discovery_status", ""))),
            kv("readable", "yes" if _field(capability, "readable", False) else "no"),
            kv("writable", "yes" if _field(capability, "writable", False) else "no"),
            kv("range", range_text),
            kv("current", _field(capability, "current_value", None)),
            kv("observed at", _field(capability, "current_value_at", "")),
            kv("confidence", f"{self.confidence_value(_field(capability, 'confidence', 0.0)):.2f}"),
            kv("risk", _text(_field(capability, "risk", ""))),
            kv("confirmation", _text(_field(capability, "confirmation_class", ""))),
        ]
        state = self.states.get(capability_id)
        if state is not None:
            lines.extend(
                [
                    "",
                    "[last read]",
                    kv("value", _field(state, "value", None)),
                    kv("readable", "yes" if _field(state, "readable", False) else "no"),
                    kv("observed at", _field(state, "observed_at", "")),
                    kv("source", _field(state, "source", "")),
                ]
            )
        evidence = _field(capability, "evidence_refs", ()) or ()
        if evidence:
            lines.extend(["", kv("evidence", joined(evidence))])
        return lines

    def render(self, width: int, height: int) -> list[str]:
        width, height = self.begin_render(width, height)
        if self.help_visible:
            return self.render_help(width, height)
        title = self.title_line(f"Hardware - {self.asset_id or 'no asset attached'}", width)
        body_height = max(1, height - 3)
        if self.single_pane():
            lines = [title, self.separator(width)]
            lines.extend(self.render_pane(self.focused, width, body_height))
        else:
            left_width = max(30, width // 2)
            right_width = max(20, width - left_width - 2)
            left = self.render_pane("capabilities", left_width, body_height)
            right = self.render_pane("detail", right_width, body_height)
            lines = [title, self.separator(width)]
            for index in range(max(len(left), len(right))):
                left_cell = left[index] if index < len(left) else ""
                right_cell = right[index] if index < len(right) else ""
                lines.append(
                    self.pad(left_cell, left_width) + "  " + self.truncate(right_cell, right_width)
                )
        if self.emergency_latched:
            lines.append(self.truncate("EMERGENCY STOP latched - reset it on the manager", width))
        lines.append(self.prompt_line() or self.status_line())
        return self.fit(lines, width, height)

    def status_line(self) -> str:
        base = super().status_line()
        return f"{base}  Tab panes  Enter read  s snapshot  x emergency stop"
