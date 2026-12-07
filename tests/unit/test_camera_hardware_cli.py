"""Code-only tests for hardware argparse wiring and confirm gating."""

from __future__ import annotations

import argparse
from io import StringIO

import pytest
from rich.console import Console

from kamkatz.camera.hardware.cli import (
    add_hardware_commands,
    cmd_camera_hardware,
    parse_duration,
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="kamkatz")
    sub = parser.add_subparsers(dest="command")
    camera = sub.add_parser("camera")
    camera_sub = camera.add_subparsers(dest="camera_command")
    add_hardware_commands(camera_sub)
    return parser


def _parse(*argv: str) -> argparse.Namespace:
    return _parser().parse_args(["camera", *argv])


def _console() -> tuple[Console, StringIO]:
    buffer = StringIO()
    return Console(file=buffer, width=120, force_terminal=False), buffer


# ------------------------------------------------------------------ parser shape


def test_capabilities_parser() -> None:
    args = _parse("capabilities", "192.0.2.10", "--output", "caps.json")
    assert args.hardware_command == "capabilities"
    assert args.asset == "192.0.2.10"
    assert args.output == "caps.json"


def test_controls_read_and_snapshot_parsers() -> None:
    read = _parse("controls", "read", "192.0.2.10")
    assert read.hardware_command == "controls-read"
    assert read.controls_command == "read"

    snapshot = _parse("controls", "snapshot", "192.0.2.10", "--output", "state.json")
    assert snapshot.hardware_command == "controls-snapshot"
    assert snapshot.output == "state.json"

    with pytest.raises(SystemExit):
        _parse("controls", "snapshot", "192.0.2.10")


def test_controls_set_requires_control_value_and_flag() -> None:
    args = _parse(
        "controls",
        "set",
        "192.0.2.10",
        "--control",
        "day-night-mode",
        "--value",
        "auto",
    )
    assert args.hardware_command == "controls-set"
    assert args.control == "day-night-mode"
    assert args.value == "auto"
    assert args.confirm is False

    confirmed = _parse(
        "controls",
        "set",
        "192.0.2.10",
        "--control",
        "day-night-mode",
        "--value",
        "auto",
        "--confirm",
    )
    assert confirmed.confirm is True

    with pytest.raises(SystemExit):
        _parse("controls", "set", "192.0.2.10", "--value", "auto")
    with pytest.raises(SystemExit):
        _parse("controls", "set", "192.0.2.10", "--control", "day-night-mode")


def test_controls_restore_parser() -> None:
    args = _parse(
        "controls", "restore", "192.0.2.10", "--snapshot", "state.json", "--confirm"
    )
    assert args.hardware_command == "controls-restore"
    assert args.snapshot == "state.json"
    assert args.confirm is True
    with pytest.raises(SystemExit):
        _parse("controls", "restore", "192.0.2.10")


def test_ptz_parsers() -> None:
    assert _parse("ptz", "status", "192.0.2.10").hardware_command == "ptz-status"
    assert _parse("ptz", "presets", "192.0.2.10").hardware_command == "ptz-presets"
    assert _parse("ptz", "stop", "192.0.2.10").hardware_command == "ptz-stop"

    move = _parse("ptz", "move", "192.0.2.10", "--direction", "left")
    assert move.hardware_command == "ptz-move"
    assert move.direction == "left"
    assert move.duration == "1s"
    assert move.confirm is False

    with pytest.raises(SystemExit):
        _parse("ptz", "move", "192.0.2.10")


# ------------------------------------------------------------------ durations


def test_parse_duration_accepts_seconds_and_milliseconds() -> None:
    assert parse_duration("1s") == 1.0
    assert parse_duration("500ms") == 0.5
    assert parse_duration("2") == 2.0
    assert parse_duration("1.5s") == 1.5
    with pytest.raises(argparse.ArgumentTypeError):
        parse_duration("soon")
    with pytest.raises(argparse.ArgumentTypeError):
        parse_duration("0s")
    with pytest.raises(argparse.ArgumentTypeError):
        parse_duration("31s")


# ------------------------------------------------------------------ confirm gating


def test_set_without_confirm_is_refused_before_touching_a_manager() -> None:
    console, buffer = _console()
    args = argparse.Namespace(hardware_command="controls-set", confirm=False)
    assert cmd_camera_hardware(console, args) == 2
    assert "--confirm" in buffer.getvalue()


def test_restore_without_confirm_is_refused() -> None:
    console, _buffer = _console()
    args = argparse.Namespace(hardware_command="controls-restore", confirm=False)
    assert cmd_camera_hardware(console, args) == 2


def test_ptz_move_without_confirm_is_refused() -> None:
    console, _buffer = _console()
    args = argparse.Namespace(hardware_command="ptz-move", confirm=False)
    assert cmd_camera_hardware(console, args) == 2


def test_unknown_hardware_command_returns_usage_error() -> None:
    console, _buffer = _console()
    assert cmd_camera_hardware(console, argparse.Namespace()) == 2


# ------------------------------------------------------------------ scope option


def test_every_leaf_accepts_a_scope_file() -> None:
    for argv in (
        ("capabilities", "192.0.2.10"),
        ("controls", "read", "192.0.2.10"),
        ("controls", "set", "192.0.2.10", "--control", "day-night-mode", "--value", "auto"),
        ("controls", "snapshot", "192.0.2.10", "--output", "state.json"),
        ("controls", "restore", "192.0.2.10", "--snapshot", "state.json"),
        ("ptz", "status", "192.0.2.10"),
        ("ptz", "presets", "192.0.2.10"),
        ("ptz", "move", "192.0.2.10", "--direction", "left"),
        ("ptz", "stop", "192.0.2.10"),
    ):
        assert _parse(*argv, "--scope", "scope.yaml").scope == "scope.yaml"
