"""Headless unit tests for the live view workspace."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from kamkatz.tui.screens.base import Screen
from kamkatz.tui.screens.live_view import LiveViewScreen
from kamkatz.tui.screens.workspace import SCREEN_NAMES, register_workspace_screens


@dataclass
class FakeProfile:
    """Stand-in for a discovered StreamDescriptor/StreamProfile pair."""

    profile_id: str
    name: str = ""
    codec: str = "h264"
    width: int | None = 1920
    height: int | None = 1080
    transport: str = "rtsp"
    confidence: str = "high"
    uri: str = ""

    @property
    def resolution(self) -> str:
        if self.width is None or self.height is None:
            return ""
        return f"{self.width}x{self.height}"


@dataclass
class FakeSession:
    """Stand-in for a MediaSession record."""

    session_id: str
    asset: str = "cam-1"
    backend: str = "vlc"
    state: str = "running"
    detail: str = ""
    display_uri: str = "rtsp://cam/stream1"
    created_at: str = "2026-01-01T00:00:00Z"
    updated_at: str = "2026-01-01T00:00:01Z"
    descriptor: Any = None


@dataclass
class FakeBackend:
    available: bool
    reason: str = ""


@dataclass
class FakeStreamManager:
    """Small local fake of CameraStreamManager; counts every service call."""

    profiles: list[FakeProfile] = field(default_factory=lambda: [FakeProfile("main", "Main")])
    sessions: list[FakeSession] = field(default_factory=lambda: [FakeSession("sess-1")])
    vlc_available: bool = True
    calls: int = 0
    opened: list[Any] = field(default_factory=list)
    stopped: list[str] = field(default_factory=list)
    stop_all_calls: int = 0

    async def discover(self) -> list[FakeProfile]:
        self.calls += 1
        return list(self.profiles)

    def list_sessions(self) -> list[FakeSession]:
        self.calls += 1
        return list(self.sessions)

    def backend_capabilities(self) -> dict[str, Any]:
        self.calls += 1
        return {
            "vlc": FakeBackend(self.vlc_available, "vlc missing"),
            "embedded": FakeBackend(False, "not installed"),
            "snapshot": True,
        }

    async def open(self, stream: FakeProfile, *, asset: str = "") -> FakeSession:
        self.calls += 1
        self.opened.append((stream, asset))
        session = FakeSession("sess-new", asset=asset, descriptor=stream)
        self.sessions.append(session)
        return session

    async def stop(self, session_id: str) -> None:
        self.calls += 1
        self.stopped.append(session_id)
        self.sessions = [item for item in self.sessions if item.session_id != session_id]

    async def stop_all(self) -> None:
        self.calls += 1
        self.stop_all_calls += 1
        self.sessions = []


def render(screen: Screen, width: int = 100, height: int = 30) -> str:
    return "\n".join(screen.render(width, height))


def filled_screen(**overrides: Any) -> LiveViewScreen:
    manager = overrides.pop("manager", FakeStreamManager())
    screen = LiveViewScreen(manager, **overrides)
    screen.refresh()
    return screen


# ---------------------------------------------------------------------- rendering


def test_render_shows_profiles_sessions_and_backends() -> None:
    screen = filled_screen()
    text = render(screen)
    assert "Live view" in text
    assert "main" in text
    assert "1920x1080" in text
    assert "sess-1" in text
    assert "[running]" in text
    assert "vlc available" in text
    assert "embedded unavailable" in text
    assert "snapshot available" in text


def test_narrow_render_fits_terminal() -> None:
    lines = filled_screen().render(60, 20)
    assert len(lines) <= 20
    assert all(len(line) <= 60 for line in lines)
    assert not any("1920x1080" in line and "confidence" in line for line in lines)


def test_empty_state_is_honest() -> None:
    screen = LiveViewScreen()
    screen.refresh()
    text = render(screen)
    assert "no stream profiles or playback sessions" in text
    assert "no stream manager attached" in text


def test_raw_uri_is_never_rendered() -> None:
    profile = FakeProfile("main", uri="rtsp://admin:supersecret@cam/stream")
    screen = filled_screen(manager=FakeStreamManager(profiles=[profile], sessions=[]))
    text = render(screen, height=40)
    assert "supersecret" not in text
    assert "rtsp://" in text


# ---------------------------------------------------------------------- navigation


def test_navigation_moves_selection() -> None:
    manager = FakeStreamManager(
        profiles=[FakeProfile("main"), FakeProfile("sub")],
        sessions=[FakeSession("sess-1")],
    )
    screen = filled_screen(manager=manager)
    assert screen.item_count == 3
    screen.handle_key("j")
    assert screen.selected == 1
    screen.handle_key("k")
    assert screen.selected == 0
    screen.handle_key("G")
    assert screen.selected == 2
    screen.handle_key("g")
    assert screen.selected == 0


def test_filter_narrows_rows() -> None:
    manager = FakeStreamManager(
        profiles=[FakeProfile("main"), FakeProfile("sub")],
        sessions=[],
    )
    screen = filled_screen(manager=manager)
    screen.handle_key("/")
    for char in "sub":
        screen.handle_key(char)
    screen.handle_key("\r")
    assert screen.filter_text == "sub"
    assert screen.item_count == 1
    assert "sub" in screen.visible_rows[0].primary


# ---------------------------------------------------------------------- actions


def test_enter_on_profile_opens_stream_through_manager() -> None:
    manager = FakeStreamManager()
    screen = filled_screen(manager=manager, asset="cam-1")
    screen.handle_key("\r")
    assert manager.opened
    assert manager.opened[0][1] == "cam-1"
    assert "playback started" in screen.status_message


def test_enter_on_session_opens_cached_detail() -> None:
    screen = filled_screen()
    screen.handle_key("j")  # move to the session row
    screen.handle_key("\r")
    assert screen.detail is not None
    text = render(screen)
    assert "sess-1" in text
    assert "credentials are never shown" in text
    screen.handle_key("\x1b")
    assert screen.detail is None


def test_stop_selected_requires_typed_confirmation() -> None:
    manager = FakeStreamManager()
    screen = filled_screen(manager=manager)
    screen.handle_key("j")  # session row
    screen.handle_key("s")
    assert screen.prompt is not None
    for char in "ok":
        screen.handle_key(char)
    screen.handle_key("\r")
    assert manager.stopped == []
    assert screen.prompt is None

    screen.handle_key("s")
    screen.handle_key("y")
    assert manager.stopped == ["sess-1"]


def test_stop_selected_cancel_with_n_changes_nothing() -> None:
    manager = FakeStreamManager()
    screen = filled_screen(manager=manager)
    screen.handle_key("j")
    screen.handle_key("s")
    screen.handle_key("n")
    assert manager.stopped == []
    assert screen.prompt is None
    assert screen.pending is None


def test_stop_all_hotkey_is_immediate() -> None:
    manager = FakeStreamManager()
    screen = filled_screen(manager=manager)
    screen.handle_key("x")
    assert manager.stop_all_calls == 1
    assert screen.prompt is None
    assert screen.stopped_all == 1


def test_stop_all_stays_available_inside_a_confirmation() -> None:
    manager = FakeStreamManager()
    screen = filled_screen(manager=manager)
    screen.handle_key("j")  # session row
    screen.handle_key("s")
    assert screen.prompt is not None
    screen.handle_key("x")
    assert manager.stop_all_calls == 1
    assert screen.prompt is None
    assert screen.pending is None


def test_render_never_calls_the_manager() -> None:
    manager = FakeStreamManager()
    screen = LiveViewScreen(manager)
    screen.refresh()
    before = manager.calls
    for _ in range(3):
        screen.render(100, 30)
        screen.handle_key("?")
        screen.handle_key("?")
    assert manager.calls == before


# ---------------------------------------------------------------------- registration


class FakeApp:
    def __init__(self) -> None:
        self.screens: dict[str, Screen] = {}

    def register_screen(self, name: str, screen: Screen) -> None:
        self.screens[name] = screen


def test_register_workspace_screens_registers_the_new_workspaces() -> None:
    app = FakeApp()
    register_workspace_screens(app)
    expected = {"live-view", "hardware", "capture", "traffic", "replay-lab"}
    assert expected <= set(app.screens)
    assert expected <= set(SCREEN_NAMES)
    assert all(isinstance(app.screens[name], Screen) for name in expected)
