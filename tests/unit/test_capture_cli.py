"""Code-only tests for the capture argparse contract and handlers."""

from __future__ import annotations

import argparse
import io

import pytest
from rich.console import Console

from kamkatz.network.capture import cli as cli_module
from kamkatz.network.capture.cli import (
    _byte_size,
    _duration_seconds,
    add_parser,
    cmd_capture,
)
from kamkatz.network.capture.interfaces import InterfaceInfo
from kamkatz.network.capture.pcapng import write_pcapng


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="kamkatz")
    subparsers = parser.add_subparsers(dest="command")
    add_parser(subparsers)
    return parser


def _console() -> tuple[Console, io.StringIO]:
    buffer = io.StringIO()
    return Console(file=buffer, width=140, force_terminal=False), buffer


@pytest.mark.parametrize(
    "argv",
    [
        ["capture", "interfaces"],
        ["capture", "preflight", "192.0.2.5", "--interface", "eth0"],
        ["capture", "start", "192.0.2.5", "--interface", "eth0"],
        ["capture", "status", "cap-1"],
        ["capture", "stop", "cap-1"],
        ["capture", "list"],
        ["capture", "import", "file.pcapng"],
        ["capture", "inspect", "file.pcapng"],
    ],
)
def test_parser_accepts_every_documented_subcommand(argv):
    args = _parser().parse_args(argv)
    assert args.capture_handler == argv[1]


def test_parser_maps_start_flags():
    args = _parser().parse_args(
        [
            "capture",
            "start",
            "192.0.2.5",
            "--interface",
            "eth0",
            "--duration",
            "5m",
            "--output",
            "captures/",
            "--ring-buffer",
            "--max-size",
            "1MB",
            "--ring-files",
            "3",
            "--filter",
            "tcp port 554",
            "--asset",
            "192.0.2.6",
            "--port",
            "554",
            "--scope",
            "scope.yaml",
            "--root",
            "store",
        ]
    )
    assert args.interface == "eth0"
    assert args.duration == 300
    assert args.output == "captures/"
    assert args.ring_buffer is True
    assert args.max_size == 1024 * 1024
    assert args.ring_files == 3
    assert args.filter_expression == "tcp port 554"
    assert args.asset == ["192.0.2.6"]
    assert args.port == [554]
    assert args.scope == "scope.yaml"
    assert args.root == "store"


@pytest.mark.parametrize(
    "argv",
    [
        ["capture", "--help"],
        ["capture", "interfaces", "--help"],
        ["capture", "preflight", "--help"],
        ["capture", "start", "--help"],
        ["capture", "status", "--help"],
        ["capture", "stop", "--help"],
        ["capture", "list", "--help"],
        ["capture", "import", "--help"],
        ["capture", "inspect", "--help"],
    ],
)
def test_help_does_not_crash(argv, capsys):
    with pytest.raises(SystemExit) as excinfo:
        _parser().parse_args(argv)
    assert excinfo.value.code == 0
    assert "usage" in capsys.readouterr().out.lower()


@pytest.mark.parametrize(
    ("text", "expected"),
    [("30", 30.0), ("30s", 30.0), ("5m", 300.0), ("1h", 3600.0), ("2d", 172800.0), ("1.5m", 90.0)],
)
def test_duration_parsing(text, expected):
    assert _duration_seconds(text) == expected


@pytest.mark.parametrize("text", ["", "5x", "abc", "-5m"])
def test_duration_parsing_rejects_invalid(text):
    with pytest.raises(ValueError):
        _duration_seconds(text)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("1024", 1024),
        ("1KB", 1024),
        ("500MB", 500 * 1024 * 1024),
        ("1GiB", 1024**3),
        ("2g", 2 * 1024**3),
    ],
)
def test_size_parsing(text, expected):
    assert _byte_size(text) == expected


@pytest.mark.parametrize("text", ["", "many", "0", "12XB"])
def test_size_parsing_rejects_invalid(text):
    with pytest.raises(ValueError):
        _byte_size(text)


def test_cmd_interfaces_renders_inventory(monkeypatch):
    info = InterfaceInfo(
        stable_id="mac-aabbccddeeff",
        name="eth0",
        index=1,
        mac="aa:bb:cc:dd:ee:ff",
        addresses=("192.0.2.5",),
        is_up=True,
        is_wireless=False,
        platform="linux",
    )
    monkeypatch.setattr(cli_module, "inventory", lambda: (info,))
    console, buffer = _console()
    assert cmd_capture(console, argparse.Namespace(capture_handler="interfaces")) == 0
    output = buffer.getvalue()
    assert "eth0" in output
    assert "mac-aabbccddeeff" in output


def test_cmd_without_handler_returns_usage_error():
    console, _ = _console()
    assert cmd_capture(console, argparse.Namespace(capture_handler=None)) == 2


def test_cmd_inspect_renders_counts(tmp_path):
    capture = tmp_path / "x.pcapng"
    write_pcapng(capture, [b"one", b"two"], timestamps=[1.0, 2.0])
    console, buffer = _console()
    args = argparse.Namespace(
        capture_handler="inspect", path=str(capture), root=str(tmp_path / "store")
    )
    assert cmd_capture(console, args) == 0
    output = buffer.getvalue()
    assert "pcapng" in output
    assert "records" in output
    assert "2" in output


def test_cmd_import_invalid_file_returns_error(tmp_path):
    bad = tmp_path / "bad.pcapng"
    bad.write_bytes(b"not a capture")
    console, buffer = _console()
    args = argparse.Namespace(
        capture_handler="import", path=str(bad), asset_id=[], root=str(tmp_path / "store")
    )
    assert cmd_capture(console, args) == 1
    assert "invalid capture file" in buffer.getvalue()


def test_cmd_start_without_interface_returns_error(tmp_path):
    console, buffer = _console()
    args = argparse.Namespace(
        capture_handler="start",
        target=None,
        interface=None,
        output=None,
        duration=None,
        ring_buffer=False,
        max_size=None,
        max_packets=None,
        snaplen=0,
        buffer_size=None,
        ring_files=None,
        filter_expression="tcp",
        asset=[],
        asset_id=[],
        mac=[],
        subnet=[],
        protocol=[],
        port=[],
        source_type="interface",
        backend=None,
        scope=None,
        root=str(tmp_path / "store"),
    )
    assert cmd_capture(console, args) == 1
    assert "interface is required" in buffer.getvalue()
