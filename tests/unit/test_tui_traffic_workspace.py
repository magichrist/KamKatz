"""Headless unit tests for the traffic analysis workspace."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from kamkatz.tui.screens.base import Screen
from kamkatz.tui.screens.traffic import TrafficScreen


@dataclass
class FakeReport:
    """Mapping-shaped stand-in for TrafficReport rows."""

    packets: int = 12
    flows: list[Any] = field(
        default_factory=lambda: [
            {
                "flow": {
                    "endpoint_a": {"address": "10.0.0.1", "port": 554},
                    "endpoint_b": {"address": "10.0.0.2", "port": 5000},
                    "protocol": "tcp",
                },
                "packets": 3,
                "bytes": 300,
                "first_packet": {"index": 1, "timestamp": 1.0},
                "last_packet": {"index": 9, "timestamp": 2.0},
            },
            {
                "flow": {
                    "endpoint_a": {"address": "10.0.0.3", "port": 80},
                    "endpoint_b": {"address": "10.0.0.4", "port": 6000},
                    "protocol": "udp",
                },
                "packets": 2,
                "bytes": 120,
                "first_packet": {"index": 4, "timestamp": 1.2},
                "last_packet": {"index": 5, "timestamp": 1.3},
            },
        ]
    )
    observations: list[Any] = field(
        default_factory=lambda: [
            {
                "protocol": "rtsp",
                "confidence": "high",
                "parser_id": "rtsp.v1",
                "summary": "DESCRIBE ok",
                "packet_refs": [{"index": 2, "timestamp": 1.1}],
            }
        ]
    )
    streams: list[Any] = field(
        default_factory=lambda: [
            {
                "stream_id": "rtp-1",
                "source": {"address": "10.0.0.1", "port": 5000},
                "destination": {"address": "10.0.0.2", "port": 6000},
                "codec": "h264",
                "payload_type": 96,
                "packets": 10,
                "sequence_gaps": 1,
                "reconstruction": "partial",
                "packet_refs": [{"index": 3, "timestamp": 1.15}],
            }
        ]
    )
    findings: list[Any] = field(
        default_factory=lambda: [
            {
                "category": "exposure",
                "confidence": "medium",
                "title": "RTSP without auth",
                "asset": "cam-1",
                "evidence": [{"index": 3, "timestamp": 1.2}],
            }
        ]
    )


def render(screen: Screen, width: int = 100, height: int = 30) -> str:
    return "\n".join(screen.render(width, height))


def filled_screen() -> TrafficScreen:
    return TrafficScreen(FakeReport())


# ---------------------------------------------------------------------- rendering


def test_render_shows_pane_bar_and_conversations() -> None:
    text = render(filled_screen())
    assert "Traffic - capture analysis (read-only)" in text
    assert "conversations:2" in text
    assert "protocols:1" in text
    assert "10.0.0.1:554 <-> 10.0.0.2:5000 tcp" in text
    assert "pkts:3" in text


def test_narrow_render_fits_terminal() -> None:
    lines = filled_screen().render(60, 20)
    assert len(lines) <= 20
    assert all(len(line) <= 60 for line in lines)


def test_empty_state_is_honest() -> None:
    text = render(TrafficScreen())
    assert "no traffic report loaded" in text
    assert "kamkatz traffic" in text


# ---------------------------------------------------------------------- navigation


def test_navigation_moves_within_the_focused_pane() -> None:
    screen = filled_screen()
    assert screen.item_count == 2
    screen.handle_key("j")
    assert screen.selected == 1
    screen.handle_key("k")
    assert screen.selected == 0


def test_pane_switching_changes_the_visible_rows() -> None:
    screen = filled_screen()
    assert screen.focused == "conversations"
    screen.handle_key("l")
    assert screen.focused == "protocols"
    assert screen.item_count == 1
    text = render(screen)
    assert "DESCRIBE ok" in text


def test_filter_applies_to_the_focused_pane() -> None:
    screen = filled_screen()
    screen.handle_key("l")  # protocols
    screen.handle_key("/")
    for char in "rtsp":
        screen.handle_key(char)
    screen.handle_key("\r")
    assert screen.filter_text == "rtsp"
    assert screen.item_count == 1


# ---------------------------------------------------------------------- detail


def test_enter_opens_packet_references_and_esc_returns() -> None:
    screen = filled_screen()
    screen.handle_key("\r")
    assert screen.detail is not None
    text = render(screen)
    assert "packet references (2)" in text
    assert "frame 1" in text
    assert "frame 9" in text
    screen.handle_key("\x1b")
    assert screen.detail is None


def test_finding_detail_shows_evidence_frames() -> None:
    screen = filled_screen()
    for _ in range(3):
        screen.handle_key("l")
    assert screen.focused == "findings"
    screen.handle_key("\r")
    text = render(screen)
    assert "RTSP without auth" in text
    assert "frame 3" in text


# ---------------------------------------------------------------------- read-only


def test_render_never_calls_the_loader() -> None:
    calls: list[int] = []

    def loader() -> FakeReport:
        calls.append(1)
        return FakeReport()

    screen = TrafficScreen(loader=loader)
    assert len(calls) == 1  # constructor load is explicit and one-off
    before = len(calls)
    for _ in range(3):
        screen.render(100, 30)
        screen.handle_key("?")
        screen.handle_key("?")
    assert len(calls) == before
    screen.handle_key("r")
    assert len(calls) == before + 1


def test_read_only_keys_never_mutate_the_report() -> None:
    screen = filled_screen()
    report = screen.report
    for key in ("x", "s", "d"):
        screen.handle_key(key)
    assert screen.report is report
    assert screen.prompt is None
