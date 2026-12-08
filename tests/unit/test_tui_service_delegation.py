"""Screens are thin clients of services, and media never renders video in-band."""

from __future__ import annotations

import inspect

from kamkatz.tui.screens import live_view as live_view_module
from kamkatz.tui.screens.capture import CaptureScreen
from kamkatz.tui.screens.findings import FindingsScreen
from kamkatz.tui.screens.live_view import LiveViewScreen


class FakeCaptureService:
    root = "/tmp/kamkatz-captures"

    def __init__(self) -> None:
        self.jobs: list[dict[str, object]] = [{"capture_id": "cap-1", "status": "running"}]
        self.preflights: list[str] = []
        self.starts: list[str] = []
        self.stops: list[str] = []

    def list(self) -> list[dict[str, object]]:
        return list(self.jobs)

    def preflight(self, interface: str) -> dict[str, object]:
        self.preflights.append(interface)
        return {"ok": True, "warnings": ["link type guessed"]}

    def start(self, interface: str) -> dict[str, object]:
        self.starts.append(interface)
        job = {"capture_id": "cap-2", "status": "running"}
        self.jobs.append(job)
        return job

    def stop(self, capture_id: str) -> dict[str, object]:
        self.stops.append(capture_id)
        return {"capture_id": capture_id, "status": "stopped"}


INTERFACES = [
    {
        "name": "eth0",
        "stable_id": "if-1",
        "addresses": ["10.0.0.2"],
        "is_up": True,
        "is_wireless": False,
    }
]


def test_capture_screen_delegates_preflight_start_and_stop_to_the_service() -> None:
    service = FakeCaptureService()
    screen = CaptureScreen(service, interfaces=INTERFACES, jobs=[{"capture_id": "cap-1"}])

    screen.handle_key("\r")  # Enter on the interface row
    assert service.preflights == ["eth0"]
    assert screen.prompt is not None  # review before the state change
    prompt = screen.prompt_line()
    assert "eth0" in prompt and "scope:" in prompt and "impact:" in prompt

    screen.handle_key("y")
    assert service.starts == ["eth0"]

    screen.handle_key("j")  # move to the first job row
    screen.handle_key("x")
    assert service.stops == ["cap-1"]


def test_capture_screen_owns_no_capture_logic() -> None:
    source = inspect.getsource(CaptureScreen)
    for forbidden in ("subprocess", "Popen", "socket(", "dumpcap", "os.system"):
        assert forbidden not in source, forbidden


class FakeStreamManager:
    def __init__(self) -> None:
        self.opened: list[tuple[object, str]] = []
        self.stopped: list[str] = []
        self.stopped_all = 0

    def discover(self) -> list[dict[str, str]]:
        return [
            {
                "profile_id": "main",
                "name": "Main",
                "resolution": "1080p",
                "codec": "h264",
                "uri": "rtsp://operator:supersecret@10.0.0.5/stream",
            }
        ]

    def list_sessions(self) -> list[dict[str, str]]:
        return []

    def backend_capabilities(self) -> dict[str, object]:
        return {"vlc": True, "embedded": False, "snapshot": True}

    def open(self, profile: object, asset: str = "") -> dict[str, str]:
        self.opened.append((profile, asset))
        return {"session_id": "sess-1", "state": "running"}

    def stop_all(self) -> list[str]:
        self.stopped_all += 1
        return ["sess-1"]


def test_live_view_delegates_stream_opening_to_the_media_backend() -> None:
    manager = FakeStreamManager()
    screen = LiveViewScreen(manager, asset="asset-7")
    screen.refresh()
    screen.handle_key("\r")
    assert len(manager.opened) == 1
    assert manager.opened[0][1] == "asset-7"
    assert screen.active_session_id == "sess-1"


def test_live_view_never_renders_video_into_the_terminal() -> None:
    manager = FakeStreamManager()
    screen = LiveViewScreen(manager, asset="asset-7")
    screen.refresh()
    text = "\n".join(screen.render(100, 30))
    # Plain text only: no terminal escape sequences, no frame data.
    assert "\x1b" not in text
    assert "supersecret" not in text
    assert "rtsp://" in text  # the redacted URI is still useful context
    assert "[REDACTED]" in text
    assert not hasattr(screen, "render_frame")
    for line in screen.render(40, 12):
        assert isinstance(line, str)


def test_live_view_module_has_no_player_or_video_decoder():
    source = inspect.getsource(live_view_module)
    for forbidden in ("subprocess", "Popen", "os.system", "ffplay", "cv2", "imageio"):
        assert forbidden not in source, forbidden


def test_live_view_emergency_stop_still_goes_through_the_manager() -> None:
    manager = FakeStreamManager()
    screen = LiveViewScreen(manager)
    screen.refresh()
    screen.handle_key("x")
    assert manager.stopped_all == 1


class FakeFalsePositiveService:
    def __init__(self) -> None:
        self.records: list[tuple[object, str, str]] = []

    def mark_false_positive(self, finding: object, reason: str, *, operator: str = "") -> object:
        self.records.append((finding, reason, operator))
        return {"accepted_risk": True}


def test_findings_screen_delegates_false_positive_triage_to_the_service() -> None:
    service = FakeFalsePositiveService()
    finding = {
        "title": "Exposed RTSP",
        "severity": "high",
        "host": "10.0.0.5",
        "evidence": "rtsp://user:secret@10.0.0.5/stream",
    }
    screen = FindingsScreen([finding], false_positive_service=service, operator="tester")
    screen.handle_key("x")
    for char in "lab only":
        screen.handle_key(char)
    screen.handle_key("\r")
    assert len(service.records) == 1
    assert service.records[0][1] == "lab only"
    assert service.records[0][2] == "tester"


def test_findings_evidence_view_redacts_secrets() -> None:
    finding = {
        "title": "Exposed RTSP",
        "severity": "high",
        "host": "10.0.0.5",
        "evidence": "rtsp://user:secret@10.0.0.5/stream",
    }
    screen = FindingsScreen([finding])
    screen.handle_key("\r")  # inspect evidence
    text = "\n".join(screen.render(100, 30))
    assert "secret" not in text
    assert "[REDACTED]" in text
