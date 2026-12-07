"""Headless unit tests for the replay lab workspace."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from kamkatz.tui.screens.base import Screen
from kamkatz.tui.screens.replay_lab import ReplayLabScreen


@dataclass
class FakeProfile:
    lab_id: str
    owner: str = "ops"
    interface_stable_id: str = "mac-aabb"
    approved_at: str | None = "2026-01-01T00:00:00Z"


@dataclass
class FakePlan:
    profile_id: str
    ready: bool = True
    state: str = "ready_for_operator_confirmation"
    packets: int = 10
    interface: str = "en7"


@dataclass
class FakeJob:
    job_id: str
    state: str = "running"
    mode: str = "raw-network"
    profile_id: str = "lab-1"
    metrics: Any = None


class FakeProfileStore:
    def __init__(self, profiles: list[FakeProfile] | None = None) -> None:
        self._profiles = list(profiles if profiles is not None else [FakeProfile("lab-1")])
        self.list_calls = 0

    def list(self) -> list[FakeProfile]:
        self.list_calls += 1
        return list(self._profiles)


class FakeJobStore:
    def __init__(self, jobs: list[FakeJob] | None = None) -> None:
        self._jobs = list(jobs or [])
        self.list_calls = 0

    def list(self) -> list[FakeJob]:
        self.list_calls += 1
        return list(self._jobs)


class FakeOfflineStore:
    def __init__(self) -> None:
        self.ids = ["replay-a"]
        self.list_calls = 0
        self.load_calls = 0

    def list_ids(self) -> list[str]:
        self.list_calls += 1
        return list(self.ids)

    def load(self, replay_id: str) -> dict[str, Any]:
        self.load_calls += 1
        return {"replay_id": replay_id, "packets": 4, "limitations": ["no audio"]}


class FakeReplayService:
    """Small local fake of RawNetworkReplayService; counts every call."""

    def __init__(self, *, ready: bool = True, jobs: list[FakeJob] | None = None) -> None:
        self.ready = ready
        self.jobs = FakeJobStore(jobs)
        self.plan_calls: list[tuple[str, str]] = []
        self.run_calls: list[tuple[str, str, dict[str, Any]]] = []
        self.stop_calls: list[str] = []

    def plan(self, capture_path: str, profile_id: str) -> FakePlan:
        self.plan_calls.append((capture_path, profile_id))
        state = "ready_for_operator_confirmation" if self.ready else "preflight_rejected"
        return FakePlan(profile_id, ready=self.ready, state=state)

    def run(self, capture_path: str, profile_id: str, **kwargs: Any) -> FakeJob:
        self.run_calls.append((capture_path, profile_id, kwargs))
        return FakeJob("replay-new", state="running")

    def stop(self, job_id: str) -> FakeJob:
        self.stop_calls.append(job_id)
        return FakeJob(job_id, state="stopped_by_operator")


def render(screen: Screen, width: int = 100, height: int = 30) -> str:
    return "\n".join(screen.render(width, height))


def make_screen(**overrides: Any) -> ReplayLabScreen:
    overrides.setdefault("profile_store", FakeProfileStore())
    overrides.setdefault("replay_service", FakeReplayService())
    overrides.setdefault("job_store", FakeJobStore([FakeJob("replay-1")]))
    overrides.setdefault("offline_store", FakeOfflineStore())
    overrides.setdefault("capture_path", "cap.pcapng")
    return ReplayLabScreen(**overrides)


def plan_ready(screen: ReplayLabScreen, service: FakeReplayService) -> None:
    screen.handle_key("l")  # offline -> profiles
    screen.handle_key("\r")
    assert service.plan_calls


# ---------------------------------------------------------------------- rendering


def test_render_shows_sections_and_rows() -> None:
    screen = make_screen()
    text = render(screen)
    assert "Replay lab" in text
    assert "[Offline replay]" in text
    assert "replay-a" in text
    screen.handle_key("l")
    text = render(screen)
    assert "lab-1" in text
    assert "owner:ops" in text
    screen.handle_key("l")
    text = render(screen)
    assert "RAW NETWORK REPLAY (isolated lab only)" in text
    assert "replay-1" in text


def test_narrow_render_fits_terminal() -> None:
    lines = make_screen().render(60, 20)
    assert len(lines) <= 20
    assert all(len(line) <= 60 for line in lines)


def test_empty_state_is_honest() -> None:
    text = render(ReplayLabScreen())
    assert "none stored" in text
    screen = ReplayLabScreen()
    screen.handle_key("l")
    screen.handle_key("l")
    text = render(screen)
    assert "plan: none" in text
    assert "no replay jobs recorded" in text


# ---------------------------------------------------------------------- navigation


def test_navigation_and_section_switching() -> None:
    screen = make_screen(profile_store=FakeProfileStore([FakeProfile("lab-1"), FakeProfile("lab-2")]))
    assert screen.focused == "offline"
    screen.handle_key("l")
    assert screen.focused == "profiles"
    assert screen.item_count == 2
    screen.handle_key("j")
    assert screen.selected == 1
    screen.handle_key("k")
    assert screen.selected == 0
    screen.handle_key("h")
    assert screen.focused == "offline"


def test_filter_narrows_the_focused_section() -> None:
    screen = make_screen()
    screen.handle_key("/")
    for char in "replay-a":
        screen.handle_key(char)
    screen.handle_key("\r")
    assert screen.filter_text == "replay-a"
    assert screen.item_count == 1
    screen.handle_key("/")
    for char in "zzz":
        screen.handle_key(char)
    screen.handle_key("\r")
    assert screen.item_count == 0


# ---------------------------------------------------------------------- offline


def test_enter_on_offline_result_loads_and_validates_it() -> None:
    store = FakeOfflineStore()
    screen = make_screen(offline_store=store)
    screen.handle_key("\r")
    assert store.load_calls == 1
    assert screen.detail_lines is not None
    text = render(screen)
    assert "replay_id" in text
    assert "no audio" in text
    screen.handle_key("\x1b")
    assert screen.detail_lines is None


# ---------------------------------------------------------------------- raw plan


def test_plan_requires_a_profile_and_marks_validation() -> None:
    service = FakeReplayService()
    screen = make_screen(replay_service=service)
    plan_ready(screen, service)
    assert screen.focused == "raw"
    assert screen.plan is not None
    text = render(screen)
    assert "validated: yes" in text


def test_raw_replay_needs_both_typed_confirmations() -> None:
    service = FakeReplayService()
    screen = make_screen(replay_service=service)
    plan_ready(screen, service)

    screen.handle_key("\r")  # begin: isolation confirmation
    assert screen.prompt is not None
    for char in "wrong-lab":
        screen.handle_key(char)
    screen.handle_key("\r")
    assert service.run_calls == []

    screen.handle_key("\r")
    for char in "lab-1":
        screen.handle_key(char)
    screen.handle_key("\r")
    assert screen.prompt.mode == "confirm-transmit"
    for char in "ok":
        screen.handle_key(char)
    screen.handle_key("\r")
    assert service.run_calls == []

    screen.handle_key("\r")
    for char in "lab-1":
        screen.handle_key(char)
    screen.handle_key("\r")
    for char in "yes":
        screen.handle_key(char)
    screen.handle_key("\r")
    assert service.run_calls
    capture_path, profile_id, kwargs = service.run_calls[0]
    assert capture_path == "cap.pcapng"
    assert profile_id == "lab-1"
    assert kwargs["confirm_isolated_lab"] is True
    assert kwargs["confirm"] is True


def test_raw_replay_is_unavailable_without_a_validated_plan() -> None:
    service = FakeReplayService(ready=False)
    screen = make_screen(replay_service=service)
    plan_ready(screen, service)
    assert not screen._plan_ready()
    screen.handle_key("\r")
    assert screen.prompt is None
    assert service.run_calls == []
    assert "unavailable" in screen.status_message


def test_stop_hotkey_stops_the_active_replay_job() -> None:
    service = FakeReplayService()
    screen = make_screen(replay_service=service)
    screen.handle_key("l")
    screen.handle_key("l")  # raw section, running job selected
    screen.handle_key("x")
    assert service.stop_calls == ["replay-1"]
    assert screen.prompt is None


# ---------------------------------------------------------------------- purity


def test_render_never_calls_the_stores() -> None:
    profiles = FakeProfileStore()
    jobs = FakeJobStore([FakeJob("replay-1")])
    offline = FakeOfflineStore()
    screen = make_screen(profile_store=profiles, job_store=jobs, offline_store=offline)
    before = (profiles.list_calls, jobs.list_calls, offline.list_calls)
    for _ in range(3):
        screen.render(100, 30)
        screen.render(60, 20)
        screen.handle_key("?")
        screen.handle_key("?")
    assert (profiles.list_calls, jobs.list_calls, offline.list_calls) == before
