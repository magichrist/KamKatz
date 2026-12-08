"""State-changing actions go through the review/confirmation screen."""

from __future__ import annotations

from kamkatz.tui.app import KAMKATZTUI
from kamkatz.tui.screens.base import Action
from kamkatz.tui.screens.confirmation import ConfirmationRequest, ConfirmationScreen
from kamkatz.tui.screens.integrations import IntegrationsScreen


class FakeJobStore:
    def __init__(self) -> None:
        self.cancelled: list[str] = []

    def list(self) -> list[dict[str, str]]:
        return [{"job_id": "cap-1", "state": "running", "mode": "capture"}]

    def cancel(self, job_id: str) -> dict[str, str]:
        self.cancelled.append(job_id)
        return {"job_id": job_id, "state": "stopping"}


def _request() -> ConfirmationRequest:
    return ConfirmationRequest(
        target="cam-7",
        operation="reboot device",
        scope="engagement #3, asset cam-7 only",
        impact="camera offline for ~60s; recording may pause",
        details=("firmware: 5.2.1",),
    )


def test_confirmation_screen_shows_target_operation_scope_and_impact() -> None:
    screen = ConfirmationScreen(_request())
    text = "\n".join(screen.render(100, 20))
    assert "cam-7" in text
    assert "reboot device" in text
    assert "engagement #3" in text
    assert "offline" in text
    assert "firmware: 5.2.1" in text


def test_confirmation_requires_an_explicit_yes() -> None:
    screen = ConfirmationScreen(_request())
    assert screen.handle_key("x") is None
    assert screen.decision is None
    assert screen.handle_key("n") is Action.NONE
    assert screen.decision is False


def test_confirmation_runs_the_callback_only_when_confirmed() -> None:
    calls: list[str] = []
    request = ConfirmationRequest(
        target="job-1",
        operation="cancel job",
        scope="local job manager",
        impact="job stops",
        on_confirm=lambda: calls.append("confirmed") or "done",
        on_cancel=lambda: calls.append("cancelled"),
    )
    screen = ConfirmationScreen(request)
    screen.handle_key("n")
    assert screen.resolve() is None
    assert calls == ["cancelled"]

    screen = ConfirmationScreen(request)
    screen.handle_key("y")
    assert screen.resolve() == "done"
    assert calls == ["cancelled", "confirmed"]


def test_confirmation_renders_at_narrow_dimensions() -> None:
    screen = ConfirmationScreen(_request())
    for width, height in ((40, 12), (20, 8), (10, 5)):
        lines = screen.render(width, height)
        assert lines and all(isinstance(line, str) and len(line) <= width for line in lines)


def test_integrations_cancel_fills_a_review_request_before_doing_anything() -> None:
    store = FakeJobStore()
    screen = IntegrationsScreen(job_store=store)
    screen.focus_next()
    screen.focus_next()
    assert screen.focused == "jobs"
    action = screen.handle_key("x")
    assert action is Action.CONFIRM
    assert store.cancelled == []  # nothing changed yet
    request = screen.pending_confirmation
    assert request is not None
    assert request.target == "cap-1"
    assert request.operation == "cancel job"
    assert request.scope and request.impact
    request.on_confirm()
    assert store.cancelled == ["cap-1"]


def test_app_opens_the_confirmation_screen_for_a_state_change() -> None:
    shell = KAMKATZTUI()
    store = FakeJobStore()
    screen = IntegrationsScreen(job_store=store)
    shell.screens["integrations"] = screen
    shell.screen = "integrations"
    shell._handle_key(ord("l"))
    shell._handle_key(ord("l"))
    assert screen.focused == "jobs"

    shell._handle_key(ord("x"))
    assert shell.screen == "confirmation"
    assert shell.confirmation is not None
    request = shell.confirmation.request
    assert (request.target, request.operation) == ("cap-1", "cancel job")
    assert request.scope and request.impact
    assert store.cancelled == []

    shell._handle_key(ord("y"))
    assert shell.screen == "integrations"
    assert shell.confirmation is None
    assert store.cancelled == ["cap-1"]
    assert screen.pending_confirmation is None


def test_app_confirmation_cancel_changes_nothing() -> None:
    shell = KAMKATZTUI()
    store = FakeJobStore()
    screen = IntegrationsScreen(job_store=store)
    shell.screens["integrations"] = screen
    shell.screen = "integrations"
    shell._handle_key(ord("l"))
    shell._handle_key(ord("l"))
    shell._handle_key(ord("x"))
    assert shell.screen == "confirmation"
    shell._handle_key(27)  # Esc
    assert shell.screen == "integrations"
    assert store.cancelled == []
    assert screen.pending_confirmation is None
