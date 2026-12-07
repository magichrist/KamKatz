"""Code-only tests for the ``capture media`` argparse contract and handler."""

from __future__ import annotations

import argparse
import io
import ipaddress
import json
import struct

import pytest
from rich.console import Console

from kamkatz.network.capture import cli as capture_cli
from kamkatz.network.capture.pcapng import write_pcapng
from kamkatz.network.reconstruction.cli import add_media_command, cmd_capture_media

CAMERA = "192.168.1.10"
CLIENT = "192.168.1.50"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="kamkatz")
    subparsers = parser.add_subparsers(dest="command")
    add_media_command(capture_cli.add_parser(subparsers))
    return parser


def _console() -> tuple[Console, io.StringIO]:
    buffer = io.StringIO()
    return Console(file=buffer, width=160, force_terminal=False), buffer


def _rtp_frame(sequence: int, timestamp: int, ssrc: int, payload_type: int = 98) -> bytes:
    rtp = bytes([0x80, payload_type]) + struct.pack("!HII", sequence, timestamp, ssrc) + b"\x00\x01"
    udp = struct.pack("!HHHH", 50000, 40000, 8 + len(rtp), 0) + rtp
    ipv4 = (
        bytes([0x45, 0])
        + struct.pack("!H", 20 + len(udp))
        + b"\x00\x01\x40\x00"
        + bytes([64, 17])
        + b"\x00\x00"
        + ipaddress.IPv4Address(CAMERA).packed
        + ipaddress.IPv4Address(CLIENT).packed
        + udp
    )
    return bytes.fromhex("00112233445566778899aabb") + struct.pack("!H", 0x0800) + ipv4


def _media_capture(path) -> None:
    write_pcapng(
        path,
        [_rtp_frame(sequence, 3000 * sequence, 0xAAAA) for sequence in (1, 2, 3)],
        timestamps=[1.0, 2.0, 3.0],
    )


# ------------------------------------------------------------------ parser


def test_media_subcommand_is_registered():
    args = _parser().parse_args(
        ["capture", "media", "x.pcapng", "--stream", "stream-1", "--output", "out.ts", "--json"]
    )
    assert args.capture_handler == "media"
    assert args.capture == "x.pcapng"
    assert args.stream == "stream-1"
    assert args.output == "out.ts"
    assert args.as_json is True


def test_media_defaults():
    args = _parser().parse_args(["capture", "media", "x.pcapng"])
    assert args.stream is None
    assert args.output is None
    assert args.as_json is False


def test_media_registration_is_idempotent():
    parser = argparse.ArgumentParser(prog="kamkatz")
    subparsers = parser.add_subparsers(dest="command")
    capture_parser = capture_cli.add_parser(subparsers)
    add_media_command(capture_parser)
    add_media_command(capture_parser)
    args = parser.parse_args(["capture", "media", "x.pcapng"])
    assert args.capture_handler == "media"


def test_media_help_does_not_crash(capsys):
    with pytest.raises(SystemExit) as excinfo:
        _parser().parse_args(["capture", "media", "--help"])
    assert excinfo.value.code == 0
    assert "usage" in capsys.readouterr().out.lower()


# ------------------------------------------------------------------ handler


def test_cmd_capture_media_renders_report(tmp_path):
    capture = tmp_path / "media.pcapng"
    _media_capture(capture)
    console, buffer = _console()
    args = argparse.Namespace(capture=str(capture), stream=None, output=None, as_json=False)
    assert cmd_capture_media(console, args) == 0
    output = buffer.getvalue()
    assert "insufficient_capture" in output
    assert "not negotiated" in output


def test_cmd_capture_media_json(tmp_path):
    capture = tmp_path / "media.pcapng"
    _media_capture(capture)
    console, buffer = _console()
    args = argparse.Namespace(capture=str(capture), stream=None, output=None, as_json=True)
    assert cmd_capture_media(console, args) == 0
    payload = json.loads(buffer.getvalue())
    assert isinstance(payload, list)
    assert payload[0]["state"] == "insufficient_capture"
    assert payload[0]["capture_sha256"]


def test_cmd_capture_media_unknown_stream(tmp_path):
    capture = tmp_path / "media.pcapng"
    _media_capture(capture)
    console, buffer = _console()
    args = argparse.Namespace(capture=str(capture), stream="stream-nope", output=None, as_json=False)
    assert cmd_capture_media(console, args) == 1
    assert "no media stream" in buffer.getvalue()


def test_cmd_capture_media_without_media(tmp_path):
    capture = tmp_path / "plain.pcapng"
    write_pcapng(capture, [b"not a packet"], timestamps=[1.0])
    console, buffer = _console()
    args = argparse.Namespace(capture=str(capture), stream=None, output=None, as_json=False)
    assert cmd_capture_media(console, args) == 1
    assert "no media streams" in buffer.getvalue()


def test_cmd_capture_media_missing_capture(tmp_path):
    console, buffer = _console()
    args = argparse.Namespace(
        capture=str(tmp_path / "missing.pcapng"), stream=None, output=None, as_json=False
    )
    assert cmd_capture_media(console, args) == 1
    assert buffer.getvalue()
