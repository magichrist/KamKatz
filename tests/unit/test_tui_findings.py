"""Headless unit tests for the findings browser."""

from __future__ import annotations

from typing import Any

from kamkatz.core.models import Confidence, Finding, Severity
from kamkatz.storage.suppression import Suppression, SuppressionError
from kamkatz.tui.screens import Action
from kamkatz.tui.screens.findings import FindingsScreen


def _findings() -> list[Any]:
    return [
        Finding(
            host="10.0.0.5",
            port=80,
            title="Default admin password",
            severity=Severity.HIGH,
            confidence=Confidence.CONFIRMED,
            source="default-creds",
            evidence="Authorization: Basic YWRtaW46YWRtaW4=",
            remediation="Change the default password.",
        ),
        {
            "host": "10.0.0.6",
            "title": "Open RTSP stream",
            "severity": "medium",
            "confidence": "likely",
            "source": "rtsp",
            "status": "accepted-risk",
            "evidence": "rtsp://admin:pass@10.0.0.6/stream",
        },
        {
            "host": "10.0.0.7",
            "title": "Server banner leak",
            "severity": "low",
            "confidence": "possible",
            "source": "http-surface",
            "status": "suppressed",
            "evidence": "Server: Boa/0.94",
        },
    ]


class FakeFalsePositiveService:
    def __init__(self) -> None:
        self.calls: list[tuple[Any, str, str]] = []

    def mark_false_positive(self, finding: Any, reason: str, *, operator: str = "") -> dict[str, Any]:
        self.calls.append((finding, reason, operator))
        return {"recorded": True}


class ExplodingFalsePositiveService:
    def mark_false_positive(self, finding: Any, reason: str, *, operator: str = "") -> None:
        raise SuppressionError("a suppression needs an operator identity")


# ------------------------------------------------------------------ rendering
def test_render_table_lists_findings() -> None:
    screen = FindingsScreen(_findings())
    lines = screen.render(120, 30)
    text = "\n".join(lines)
    assert "SEVERITY" in text
    assert "Default admin password" in text
    assert "10.0.0.5" in text
    assert all(len(line) <= 120 for line in lines)


def test_render_compact_below_table_width() -> None:
    screen = FindingsScreen(_findings())
    lines = screen.render(90, 24)
    text = "\n".join(lines)
    assert "SEVERITY" not in text
    assert "Default admin password" in text
    assert "[open]" in text
    assert all(len(line) <= 90 for line in lines)


def test_render_empty_findings() -> None:
    lines = FindingsScreen().render(100, 20)
    assert any("no findings recorded" in line for line in lines)


# ------------------------------------------------------------------ filters
def test_severity_filter_cycles() -> None:
    screen = FindingsScreen(_findings())
    assert screen.item_count == 3
    screen.handle_key("s")  # critical
    assert screen.item_count == 0
    screen.handle_key("s")  # high
    assert [row.severity for row in screen.filtered_rows] == ["high"]
    screen.handle_key("s")  # medium
    assert [row.severity for row in screen.filtered_rows] == ["medium"]


def test_confidence_filter_cycles() -> None:
    screen = FindingsScreen(_findings())
    screen.handle_key("c")  # confirmed
    assert [row.confidence for row in screen.filtered_rows] == ["confirmed"]
    screen.handle_key("c")  # likely
    assert [row.confidence for row in screen.filtered_rows] == ["likely"]


def test_status_filter_cycles() -> None:
    screen = FindingsScreen(_findings())
    screen.handle_key("t")  # open
    assert [row.status for row in screen.filtered_rows] == ["open"]
    screen.handle_key("t")  # accepted-risk
    assert [row.status for row in screen.filtered_rows] == ["accepted-risk"]
    screen.handle_key("t")  # suppressed
    assert [row.status for row in screen.filtered_rows] == ["suppressed"]


def test_text_filter_via_prompt() -> None:
    screen = FindingsScreen(_findings())
    screen.handle_key("/")
    for char in "rtsp":
        screen.handle_key(char)
    screen.handle_key("\r")
    assert [row.title for row in screen.filtered_rows] == ["Open RTSP stream"]


def test_suppression_lookup_marks_status() -> None:
    suppression = Suppression(
        finding_key="10.0.0.5/80/-/default-creds",
        reason="not exploitable in this lab",
        operator="alice",
        accepted_risk=False,
    )
    screen = FindingsScreen(_findings(), suppression_lookup=lambda _finding: suppression)
    assert screen.rows[0].status == "suppressed"


# ------------------------------------------------------------------ evidence
def test_enter_opens_redacted_evidence() -> None:
    screen = FindingsScreen(_findings())
    assert screen.handle_key("\r") is Action.NAVIGATE_FORWARD
    assert screen.mode == "evidence"
    text = "\n".join(screen.render(100, 30))
    assert "[REDACTED]" in text
    assert "YWRtaW46YWRtaW4=" not in text
    assert "Change the default password." in text


def test_evidence_redacts_url_credentials() -> None:
    screen = FindingsScreen(_findings())
    screen.handle_key("j")
    screen.handle_key("\r")
    text = "\n".join(screen.render(100, 30))
    assert "admin:pass@" not in text
    assert "rtsp://[REDACTED]@10.0.0.6/stream" in text


def test_escape_returns_from_evidence_to_the_list() -> None:
    screen = FindingsScreen(_findings())
    screen.handle_key("\r")
    assert screen.handle_key("\x1b") is Action.NAVIGATE_BACK
    assert screen.mode == "list"


# ------------------------------------------------------------------ false positives
def test_false_positive_flow_calls_the_service() -> None:
    service = FakeFalsePositiveService()
    screen = FindingsScreen(_findings(), false_positive_service=service, operator="alice")
    selected = screen.selected_row
    assert selected is not None
    assert screen.handle_key("x") is Action.NONE
    for char in "not exploitable":
        screen.handle_key(char)
    screen.handle_key("\r")
    assert len(service.calls) == 1
    finding, reason, operator = service.calls[0]
    assert finding is selected.finding
    assert reason == "not exploitable"
    assert operator == "alice"
    assert "recorded false positive" in screen.status_message


def test_false_positive_requires_a_reason() -> None:
    service = FakeFalsePositiveService()
    screen = FindingsScreen(_findings(), false_positive_service=service, operator="alice")
    screen.handle_key("x")
    screen.handle_key("\r")
    assert service.calls == []
    assert "needs a reason" in screen.status_message


def test_false_positive_without_service_reports_clearly() -> None:
    screen = FindingsScreen(_findings())
    screen.handle_key("x")
    for char in "reason":
        screen.handle_key(char)
    screen.handle_key("\r")
    assert "no false-positive service" in screen.status_message


def test_false_positive_service_error_does_not_crash() -> None:
    screen = FindingsScreen(
        _findings(), false_positive_service=ExplodingFalsePositiveService(), operator="alice"
    )
    screen.handle_key("x")
    for char in "reason":
        screen.handle_key(char)
    screen.handle_key("\r")
    assert "could not record false positive" in screen.status_message
    assert screen.prompt is None


def test_false_positive_prompt_can_be_cancelled() -> None:
    service = FakeFalsePositiveService()
    screen = FindingsScreen(_findings(), false_positive_service=service, operator="alice")
    screen.handle_key("x")
    screen.handle_key("a")
    screen.handle_key("\x1b")
    assert screen.prompt is None
    assert service.calls == []


# ------------------------------------------------------------------ export
def test_export_action_and_text() -> None:
    screen = FindingsScreen(_findings())
    assert screen.handle_key("e") is Action.EXPORT
    exported = screen.export_text()
    assert "title: Default admin password" in exported
    assert "severity: high" in exported
    assert "YWRtaW46YWRtaW4=" not in exported
    assert "[REDACTED]" in exported


def test_export_without_selection_is_empty() -> None:
    assert FindingsScreen().export_text() == ""


# ------------------------------------------------------------------ navigation
def test_navigation_clamps() -> None:
    screen = FindingsScreen(_findings())
    screen.handle_key("k")
    assert screen.selected == 0
    screen.handle_key("G")
    assert screen.selected == 2
    screen.handle_key("g")
    assert screen.selected == 0


def test_quit_and_help() -> None:
    screen = FindingsScreen(_findings())
    assert screen.handle_key("q") is Action.QUIT
    screen = FindingsScreen(_findings())
    screen.handle_key("?")
    assert any("next / previous row" in line for line in screen.render(100, 30))
