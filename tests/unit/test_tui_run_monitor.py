"""Headless unit tests for the run monitor and its cancellation flow."""

from __future__ import annotations

import threading

from kamkatz.tui.screens.base import Action
from kamkatz.tui.screens.run_monitor import (
    RunMonitorScreen,
    RunProgress,
    StageProgress,
    StaticRunController,
)


def sample_progress() -> RunProgress:
    return RunProgress(
        run_id="run-7",
        stages=(
            StageProgress(name="discover", done=2, total=4),
            StageProgress(name="fingerprint", done=1, total=10),
        ),
        requests=120,
        rate_per_second=3.5,
        failures=2,
        policy_blocks=1,
        timeouts=4,
        elapsed_seconds=30.0,
    )


def render(screen: RunMonitorScreen, width: int = 100, height: int = 24) -> str:
    return "\n".join(screen.render(width, height))


def test_progress_rendering_includes_stages_and_counters() -> None:
    screen = RunMonitorScreen(StaticRunController(sample_progress()))
    text = render(screen)
    assert "run-7" in text
    assert "discover" in text
    assert "fingerprint" in text
    assert "requests 120" in text
    assert "failures 2" in text
    assert "policy blocks 1" in text
    assert "timeouts 4" in text
    assert "50%" in text  # discover: 2/4
    assert "[" in text and "█" in text  # progress bar
    assert "rate 3.5 req/s" in text


def test_no_run_data_is_rendered_honestly() -> None:
    text = render(RunMonitorScreen())
    assert "no run data" in text


def test_cancel_requires_an_explicit_confirmation() -> None:
    controller = StaticRunController(sample_progress())
    screen = RunMonitorScreen(controller)
    screen.handle_key("x")
    assert screen.confirm_pending
    assert controller.cancel_calls == 0  # nothing stopped yet
    assert "y confirm" in render(screen)
    screen.handle_key("n")
    assert not screen.confirm_pending
    assert controller.cancel_calls == 0
    screen.handle_key("c")
    assert screen.confirm_pending
    screen.handle_key("y")
    assert controller.cancel_calls == 1
    assert not screen.confirm_pending
    assert "partial run retained" in screen.status_message


def test_cancel_escape_dismisses_without_stopping() -> None:
    controller = StaticRunController(sample_progress())
    screen = RunMonitorScreen(controller)
    screen.handle_key("x")
    screen.handle_key("\x1b")
    assert not screen.confirm_pending
    assert controller.cancel_calls == 0
    assert "dismissed" in screen.status_message


def test_cancel_propagates_through_the_shared_token() -> None:
    token = threading.Event()
    screen = RunMonitorScreen(cancel_token=token, progress=sample_progress())
    screen.handle_key("x")
    assert not token.is_set()
    screen.handle_key("y")
    assert token.is_set()
    assert screen.cancelled


def test_refresh_only_pulls_a_snapshot() -> None:
    controller = StaticRunController(sample_progress())
    screen = RunMonitorScreen(controller)
    before = screen.progress
    start_calls = controller.snapshot_calls
    screen.handle_key("r")
    screen.handle_key("r")
    assert controller.snapshot_calls == start_calls + 2
    assert controller.cancel_calls == 0
    assert screen.progress == before
    assert screen.refresh_count == 2
    assert "no probes were scheduled" in screen.status_message
    # the controller contract has no way to start or rerun work
    assert not hasattr(controller, "start")
    assert not hasattr(controller, "run")
    assert not hasattr(controller, "restart")


def test_q_while_active_needs_a_second_press() -> None:
    screen = RunMonitorScreen(progress=sample_progress())
    assert screen.active_run
    assert screen.handle_key("q") is Action.NONE
    assert "press q again" in screen.status_message
    assert screen.handle_key("q") is Action.QUIT


def test_stopped_run_shows_reason_and_partial_results() -> None:
    progress = RunProgress(run_id="run-9", stopped=True, stop_reason="request budget exhausted")
    text = render(RunMonitorScreen(progress=progress))
    assert "request budget exhausted" in text
    assert "partial results retained" in text
    assert "run stopped" in text


def test_running_mapping_is_coerced() -> None:
    progress = RunProgress.from_mapping(
        {
            "run_id": "run-1",
            "stages": [{"name": "checks", "done": 3, "total": 6}],
            "requests": 10,
            "rate_per_second": 1.5,
            "failures": 1,
            "policy_blocks": 2,
            "timeouts": 3,
        }
    )
    assert progress.run_id == "run-1"
    assert progress.stages[0].percent == 50
    assert (progress.requests, progress.failures, progress.policy_blocks, progress.timeouts) == (
        10,
        1,
        2,
        3,
    )


def test_summary_lines_are_flat_key_values() -> None:
    screen = RunMonitorScreen(progress=sample_progress())
    lines = screen.summary_lines()
    assert any(line.startswith("run:") for line in lines)
    assert any("stage discover" in line for line in lines)


def test_narrow_render_fits_width_and_height() -> None:
    screen = RunMonitorScreen(StaticRunController(sample_progress()))
    lines = screen.render(40, 12)
    assert len(lines) <= 12
    assert all(len(line) <= 40 for line in lines)
