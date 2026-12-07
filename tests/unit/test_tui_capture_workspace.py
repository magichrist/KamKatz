"""Headless unit tests for the capture workspace."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from kamkatz.tui.screens.base import Screen
from kamkatz.tui.screens.capture import CaptureScreen


@dataclass
class FakeInterface:
    name: str
    stable_id: str = ""
    addresses: tuple[str, ...] = ()
    is_up: bool | None = True
    is_wireless: bool | None = False


@dataclass
class FakeJob:
    capture_id: str
    status: str = "running"
    packet_count: int | None = 120
    byte_count: int | None = 4096
    dropped_packets: int | None = 0
    output_path: str = "/tmp/kamkatz/captures/cap-1.pcapng"
    manifest_path: str = "/tmp/kamkatz/manifests/cap-1.json"
    started_at: str | None = "2026-01-01T00:00:00Z"
    ended_at: str | None = "2026-01-01T00:00:10Z"
    updated_at: str = "2026-01-01T00:00:10Z"
    error: str = ""
    history: tuple[Any, ...] = ()
    source: Any = None


class FakeCaptureService:
    """Small local fake of CaptureService; counts every service call."""

    root = "/tmp/kamkatz"

    def __init__(
        self,
        jobs: list[FakeJob] | None = None,
        *,
        preflight_ok: bool = True,
        fail_start: bool = False,
        fail_stop: bool = False,
    ) -> None:
        self._jobs = list(jobs if jobs is not None else [FakeJob("cap-1")])
        self.preflight_ok = preflight_ok
        self.fail_start = fail_start
        self.fail_stop = fail_stop
        self.list_calls = 0
        self.preflight_calls: list[dict[str, Any]] = []
        self.start_calls: list[dict[str, Any]] = []
        self.stop_calls: list[str] = []

    def list(self) -> list[FakeJob]:
        self.list_calls += 1
        return list(self._jobs)

    def preflight(self, **kwargs: Any) -> Any:
        self.preflight_calls.append(kwargs)
        if self.preflight_ok:
            return _Report(ok=True, errors=(), warnings=("broad capture",))
        return _Report(ok=False, errors=("capture backend unavailable",), warnings=())

    def start(self, **kwargs: Any) -> FakeJob:
        self.start_calls.append(kwargs)
        if self.fail_start:
            raise RuntimeError("backend refused to start")
        job = FakeJob("cap-new", status="running")
        self._jobs.append(job)
        return job

    def stop(self, capture_id: str) -> FakeJob:
        self.stop_calls.append(capture_id)
        if self.fail_stop:
            raise RuntimeError("backend refused to stop")
        return next(job for job in self._jobs if job.capture_id == capture_id)


@dataclass(frozen=True)
class _Report:
    ok: bool
    errors: tuple[str, ...]
    warnings: tuple[str, ...]


def render(screen: Screen, width: int = 100, height: int = 30) -> str:
    return "\n".join(screen.render(width, height))


def filled_screen(**overrides: Any) -> CaptureScreen:
    overrides.setdefault("service", FakeCaptureService())
    overrides.setdefault("interfaces", [FakeInterface("en0", "mac-aabbcc", ("10.0.0.5",))])
    return CaptureScreen(**overrides)


# ---------------------------------------------------------------------- rendering


def test_render_shows_interfaces_jobs_and_counters() -> None:
    text = render(filled_screen())
    assert "Capture - interfaces & jobs" in text
    assert "en0" in text
    assert "cap-1" in text
    assert "[running]" in text
    assert "pkts:120" in text
    assert "bytes:4096" in text
    assert "dropped:0" in text
    assert "elapsed:10s" in text
    assert "/tmp/kamkatz" in text


def test_narrow_render_fits_terminal() -> None:
    lines = filled_screen().render(60, 20)
    assert len(lines) <= 20
    assert all(len(line) <= 60 for line in lines)


def test_empty_state_is_honest() -> None:
    screen = CaptureScreen()
    text = render(screen)
    assert "no capture configured" in text
    assert "storage: not configured" in text
    screen.handle_key("r")
    assert "no capture service attached" in screen.status_message


# ---------------------------------------------------------------------- navigation


def test_navigation_moves_selection() -> None:
    screen = filled_screen()
    assert screen.item_count == 2
    screen.handle_key("j")
    assert screen.selected == 1
    screen.handle_key("k")
    assert screen.selected == 0


def test_filter_narrows_rows() -> None:
    screen = filled_screen()
    screen.handle_key("/")
    for char in "cap-1":
        screen.handle_key(char)
    screen.handle_key("\r")
    assert screen.item_count == 1
    assert screen.visible_rows[0].kind == "job"


# ---------------------------------------------------------------------- actions


def test_inventory_is_an_explicit_service_call() -> None:
    calls: list[int] = []

    def loader() -> list[FakeInterface]:
        calls.append(1)
        return [FakeInterface("en9", "mac-99")]

    screen = filled_screen(inventory_loader=loader, interfaces=[])
    assert calls == []
    screen.handle_key("i")
    assert len(calls) == 1
    assert screen.visible_rows[0].identifier == "en9"


def test_start_requires_preflight_then_confirmation() -> None:
    service = FakeCaptureService()
    screen = filled_screen(service=service)
    screen.handle_key("\r")
    assert service.preflight_calls
    assert screen.prompt is not None
    for char in "ok":
        screen.handle_key(char)
    screen.handle_key("\r")
    assert service.start_calls == []

    screen.handle_key("\r")
    screen.handle_key("y")
    assert service.start_calls
    assert service.start_calls[0]["interface"] == "en0"


def test_rejected_preflight_never_arms_the_confirmation() -> None:
    service = FakeCaptureService(preflight_ok=False)
    screen = filled_screen(service=service)
    screen.handle_key("\r")
    assert screen.prompt is None
    assert "preflight rejected" in screen.status_message
    assert "capture backend unavailable" in screen.status_message
    assert service.start_calls == []


def test_stop_hotkey_stops_the_selected_job() -> None:
    service = FakeCaptureService()
    screen = filled_screen(service=service)
    screen.handle_key("j")  # job row
    screen.handle_key("x")
    assert service.stop_calls == ["cap-1"]
    assert screen.prompt is None


def test_backend_error_surfaces_in_status_message() -> None:
    service = FakeCaptureService(fail_stop=True)
    screen = filled_screen(service=service)
    screen.handle_key("j")
    screen.handle_key("x")
    assert "backend refused to stop" in screen.status_message


def test_render_never_calls_the_service() -> None:
    service = FakeCaptureService()
    screen = filled_screen(service=service)
    before = service.list_calls
    for _ in range(3):
        screen.render(100, 30)
        screen.render(60, 20)
        screen.handle_key("?")
        screen.handle_key("?")
    assert service.list_calls == before
