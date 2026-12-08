"""Live view workspace: stream profiles, backend availability and playback sessions.

The screen is a pure view over an injected ``CameraStreamManager``: it never
opens a stream, spawns a player or probes a backend itself - every such action
goes through the manager.  ``render`` only formats the cached profile/session
lists, so a frame can never start playback; ``r`` refreshes explicitly and
async manager methods run through the injected runner (``asyncio.run`` by
default, because the curses shell has no event loop).

URIs are always shown through :func:`_display_uri`: the descriptor's redacted
``display_uri`` when it exists, otherwise the shared media redactor.  A raw
stream URL with embedded credentials can never reach the terminal.
"""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from ...camera.media.models import mask_uri
from ._widgets import kv
from .base import Action, Screen

__all__ = ["BACKEND_ORDER", "LiveViewRow", "LiveViewScreen", "default_runner"]

#: Playback backends shown in the availability line, in preference order.
BACKEND_ORDER: tuple[str, ...] = ("vlc", "embedded", "snapshot")

Runner = Callable[[Any], Any]


def default_runner(awaitable: Any) -> Any:
    """Run one awaitable from synchronous TUI code.

    The curses shell has no event loop, so ``asyncio.run`` is safe there; in a
    context that already owns a loop the call is refused instead of deadlocking.
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(awaitable)
    closer = getattr(awaitable, "close", None)
    if callable(closer):
        closer()
    raise RuntimeError("cannot run an async service call inside an active event loop")


def _field(record: Any, name: str, default: Any = "") -> Any:
    """Read one field from a typed record or a mapping, never raising."""
    if record is None:
        return default
    if isinstance(record, Mapping):
        return record.get(name, default)
    return getattr(record, name, default)


def _text(value: Any) -> str:
    value = getattr(value, "value", value)
    return "" if value is None else str(value)


def _display_uri(record: Any) -> str:
    """Redacted URI for a descriptor/session; never the raw stream URL."""
    display = _field(record, "display_uri", "")
    if display:
        return str(display)
    descriptor = _field(record, "descriptor", None)
    if descriptor is not None and descriptor is not record:
        nested = _display_uri(descriptor)
        if nested:
            return nested
    if isinstance(record, Mapping):
        uri = str(record.get("uri") or "")
    else:
        uri = str(getattr(record, "uri", "") or "")
    if not uri:
        return ""
    return mask_uri(uri)


@dataclass(frozen=True, slots=True)
class LiveViewRow:
    """One selectable row: a discovered stream profile or a playback session."""

    kind: str
    identifier: str
    primary: str
    secondary: str = ""
    payload: Any = None


class LiveViewScreen(Screen):
    """Profiles, backends and sessions with a confirmed stop and an emergency stop."""

    title = "Live view"

    def __init__(
        self,
        manager: Any | None = None,
        *,
        profiles: Iterable[Any] | None = None,
        sessions: Iterable[Any] | None = None,
        backend_probe: Callable[[], Any] | None = None,
        runner: Runner | None = None,
        asset: str = "",
    ) -> None:
        super().__init__()
        self.manager = manager
        self.asset = asset
        self._profiles: list[Any] = list(profiles or [])
        self._sessions: list[Any] = list(sessions or [])
        self._backend_probe = backend_probe
        self._runner = runner if runner is not None else default_runner
        self.backends: dict[str, str] = {}
        self.detail: Any | None = None
        self.detail_scroll = 0
        self.pending: tuple[str, Any] | None = None
        self.refresh_count = 0
        self.stopped_all = 0
        self.active_session_id = ""

    # ------------------------------------------------------------------ calls
    def _call(self, func: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
        """Invoke a service method, resolving an awaitable through the runner."""
        result = func(*args, **kwargs)
        if inspect.isawaitable(result):
            return self._runner(result)
        return result

    # ------------------------------------------------------------------ data
    def refresh(self) -> None:
        """Re-read profiles, sessions and backend availability; spawns nothing."""
        self.refresh_count += 1
        if self.manager is None:
            self.status_message = "no stream manager attached"
            self._probe_backends()
            return
        try:
            discover = getattr(self.manager, "discover", None)
            if callable(discover):
                self._profiles = list(self._call(discover) or [])
            self._refresh_sessions()
            self.status_message = (
                f"refreshed: {len(self._profiles)} profile(s), {len(self._sessions)} session(s)"
            )
        except Exception as exc:  # a broken manager must not kill the TUI
            self.status_message = f"stream manager unavailable: {exc}"
        self._probe_backends()
        self._clamp()

    def _refresh_sessions(self) -> None:
        lister = getattr(self.manager, "list_sessions", None) if self.manager is not None else None
        if not callable(lister):
            return
        try:
            self._sessions = list(self._call(lister) or [])
        except Exception as exc:
            self.status_message = f"could not list playback sessions: {exc}"

    def _probe_backends(self) -> None:
        """Ask the injected probe (or a duck-typed manager hook) what is available."""
        probe = self._backend_probe
        if probe is None and self.manager is not None:
            candidate = getattr(self.manager, "backend_capabilities", None)
            probe = candidate if callable(candidate) else None
        if probe is None:
            return
        try:
            raw = self._call(probe)
        except Exception as exc:
            self.status_message = f"backend probe failed: {exc}"
            return
        if isinstance(raw, Mapping):
            pairs = list(raw.items())
        else:
            items = getattr(raw, "items", None)
            pairs = list(items()) if callable(items) else []
        self.backends = {str(name): self._backend_text(value) for name, value in pairs}

    @staticmethod
    def _backend_text(value: Any) -> str:
        if isinstance(value, bool):
            return "available" if value else "unavailable"
        available = getattr(value, "available", None)
        if available is not None:
            if available:
                return "available"
            reason = str(getattr(value, "reason", "") or "no reason")
            return f"unavailable ({reason})"
        return _text(value) or "unknown"

    def _backend_line(self) -> str:
        if not self.backends:
            return "not probed (r refreshes)"
        cells = []
        for name in BACKEND_ORDER:
            if name in self.backends:
                cells.append(f"{name} {self.backends[name]}")
        for name in sorted(set(self.backends) - set(BACKEND_ORDER)):
            cells.append(f"{name} {self.backends[name]}")
        return "  ".join(cells)

    # ------------------------------------------------------------------ rows
    def _profile_rows(self) -> list[LiveViewRow]:
        rows: list[LiveViewRow] = []
        for profile in self._profiles:
            profile_id = str(
                _field(profile, "profile_id", "") or _field(profile, "name", "") or "(unnamed)"
            )
            name = str(_field(profile, "name", "") or "")
            resolution = str(_field(profile, "resolution", "") or "")
            codec = str(_field(profile, "codec", "") or "")
            transport = str(_field(profile, "transport", "") or "")
            confidence = _text(_field(profile, "confidence", ""))
            uri = _display_uri(profile)
            primary = " ".join(part for part in (profile_id, name, resolution, codec) if part)
            secondary = " ".join(
                part
                for part in (
                    transport,
                    f"confidence {confidence}" if confidence else "",
                    uri,
                )
                if part
            )
            rows.append(
                LiveViewRow(
                    kind="profile",
                    identifier=profile_id,
                    primary=primary,
                    secondary=secondary,
                    payload=profile,
                )
            )
        return rows

    def _session_rows(self) -> list[LiveViewRow]:
        rows: list[LiveViewRow] = []
        for session in self._sessions:
            session_id = str(_field(session, "session_id", "") or "(session)")
            backend = _text(_field(session, "backend", ""))
            state = _text(_field(session, "state", ""))
            asset = str(_field(session, "asset", "") or "")
            uri = _display_uri(session)
            detail = str(_field(session, "detail", "") or "")
            primary = " ".join(
                part
                for part in (
                    session_id,
                    f"[{state}]" if state else "",
                    backend,
                    asset,
                )
                if part
            )
            secondary = " ".join(part for part in (uri, detail) if part)
            rows.append(
                LiveViewRow(
                    kind="session",
                    identifier=session_id,
                    primary=primary,
                    secondary=secondary,
                    payload=session,
                )
            )
        return rows

    @property
    def rows(self) -> list[LiveViewRow]:
        """Every cached row: profiles first, then playback sessions."""
        return self._profile_rows() + self._session_rows()

    @property
    def visible_rows(self) -> list[LiveViewRow]:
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
    def selected_row(self) -> LiveViewRow | None:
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
        if row.kind == "session":
            self.detail = row.payload
            self.detail_scroll = 0
            return Action.NAVIGATE_FORWARD
        return self._open_profile(row.payload)

    def _open_profile(self, profile: Any) -> Action:
        if self.manager is None:
            self.status_message = "no stream manager attached - cannot view this profile"
            return Action.NONE
        opener = getattr(self.manager, "open", None)
        if not callable(opener):
            self.status_message = "stream manager cannot open streams"
            return Action.NONE
        try:
            status = self._call(opener, profile, asset=self.asset)
        except Exception as exc:
            self.status_message = f"could not open stream: {exc}"
            return Action.NONE
        session_id = str(_field(status, "session_id", "") or "")
        self.active_session_id = session_id
        self.status_message = f"playback started: {session_id or 'session'}"
        self._refresh_sessions()
        return Action.NAVIGATE_FORWARD

    def request_stop_selected(self) -> None:
        """Arm the stop confirmation; nothing is stopped yet."""
        row = self.selected_row
        if row is None or row.kind != "session":
            self.status_message = "select a playback session to stop"
            return
        stopper = getattr(self.manager, "stop", None) if self.manager is not None else None
        if not callable(stopper):
            self.status_message = "stream manager cannot stop sessions"
            return
        self.pending = ("stop-session", row.identifier)
        self.start_prompt("confirm")

    def stop_all(self) -> None:
        """Emergency stop for every session: immediate, never confirmed."""
        stopper = getattr(self.manager, "stop_all", None) if self.manager is not None else None
        if not callable(stopper):
            self.status_message = "stream manager cannot stop playback"
            return
        try:
            self._call(stopper)
        except Exception as exc:
            self.status_message = f"stop failed: {exc}"
            return
        self.stopped_all += 1
        self.active_session_id = ""
        self.status_message = "all playback sessions stopped"
        self._refresh_sessions()

    def _apply_pending(self) -> None:
        pending = self.pending
        self.pending = None
        if pending is None:
            return
        kind, payload = pending
        if kind != "stop-session":
            return
        stopper = getattr(self.manager, "stop", None) if self.manager is not None else None
        if not callable(stopper):
            self.status_message = "stream manager cannot stop sessions"
            return
        try:
            self._call(stopper, payload)
        except Exception as exc:
            self.status_message = f"could not stop {payload}: {exc}"
            return
        self.status_message = f"stopped playback session {payload}"
        self._refresh_sessions()

    # ------------------------------------------------------------------ confirm
    def _confirm_key(self, key: str) -> Action:
        prompt = self.prompt
        if prompt is None:
            return Action.NONE
        if key == "x":
            # The emergency stop stays reachable even inside a confirmation.
            self.prompt = None
            self.pending = None
            self.stop_all()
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

    def _confirm_question(self) -> str:
        if self.pending is None:
            return "confirm?"
        kind, payload = self.pending
        if kind == "stop-session":
            return (
                f"stop playback session {payload}? "
                f"scope: local playback session; "
                f"impact: the stream stops, already-recorded evidence is retained."
            )
        return f"confirm {kind}?"

    def prompt_line(self) -> str:
        prompt = self.prompt
        if prompt is not None and prompt.mode == "confirm":
            return f"{self._confirm_question()} type yes or press y (n cancels): {prompt.text}_"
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
            self.stop_all()
            return Action.NONE
        if normalized == "s" and self.prompt is None and self.detail is None:
            self.request_stop_selected()
            return Action.NONE
        if self.detail is not None:
            return self._detail_key(normalized)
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
        if key == "r":
            self.refresh()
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
        compact = self.single_pane()
        lines = [
            self.title_line(f"Live view - streams & sessions ({len(rows)})", width),
            self.separator(width),
            self.truncate(f"backends: {self._backend_line()}", width),
            self.separator(width),
        ]
        if not rows:
            lines.append("  no stream profiles or playback sessions")
            lines.append("  attach a stream manager and press r to discover profiles")
        else:
            visible = max(1, height - len(lines) - 1)
            start, end = self.window(len(rows), visible)
            for index in range(start, end):
                row = rows[index]
                marker = "▸ " if index == self.selected else "  "
                tag = "P" if row.kind == "profile" else "S"
                lines.append(marker + self.truncate(f"[{tag}] {row.primary}", max(1, width - 2)))
                if not compact and row.secondary:
                    lines.append("    " + self.truncate(row.secondary, max(1, width - 4)))
        lines.append(self.prompt_line() or self.status_line())
        return self.fit(lines, width, height)

    def _render_detail(self, width: int, height: int) -> list[str]:
        session = self.detail
        assert session is not None
        header = [
            self.title_line(f"Live view / {_field(session, 'session_id', 'session')}", width),
            self.separator(width),
        ]
        body = self._detail_lines(session)
        visible = max(1, height - len(header) - 1)
        max_scroll = max(0, len(body) - visible)
        self.detail_scroll = min(self.detail_scroll, max_scroll)
        lines = header + body[self.detail_scroll : self.detail_scroll + visible]
        lines.append(self.truncate("j/k scroll   r refresh   Esc back   ? help", width))
        return self.fit(lines, width, height)

    def _detail_lines(self, session: Any) -> list[str]:
        lines = [
            kv("session", _field(session, "session_id", "")),
            kv("asset", _field(session, "asset", "")),
            kv("backend", _text(_field(session, "backend", ""))),
            kv("state", _text(_field(session, "state", ""))),
            kv("detail", _field(session, "detail", "")),
            kv("uri", _display_uri(session) or "(none)"),
            kv("created at", _field(session, "created_at", "")),
            kv("updated at", _field(session, "updated_at", "")),
        ]
        descriptor = _field(session, "descriptor", None)
        if descriptor is not None:
            profile = _field(descriptor, "profile", None)
            if profile is not None:
                lines.append(kv("profile", _field(profile, "profile_id", "")))
                lines.append(kv("codec", _field(profile, "codec", "")))
                lines.append(kv("resolution", _field(profile, "resolution", "")))
        lines.append("")
        lines.append("credentials are never shown; the URI is always redacted")
        return lines

    def status_line(self) -> str:
        base = super().status_line()
        return f"{base}  Enter view  s stop  x stop all  r refresh"
