"""Code-only tests for the ``traffic`` argparse contract and handlers."""

from __future__ import annotations

import argparse
import io
import ipaddress
import json
import struct

import pytest
from rich.console import Console

from kamkatz.network.analysis.cli import _parse_conversation, _parse_endpoint, add_parser, cmd_traffic
from kamkatz.network.capture.pcapng import write_pcapng
from kamkatz.network.flows.models import Endpoint


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="kamkatz")
    subparsers = parser.add_subparsers(dest="command")
    add_parser(subparsers)
    return parser


def _console() -> tuple[Console, io.StringIO]:
    buffer = io.StringIO()
    return Console(file=buffer, width=1000, force_terminal=False), buffer


def _dns_capture(path) -> None:
    question = b"\x03cam\x07example\x03com\x00" + struct.pack("!HH", 1, 1)
    payload = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + question
    udp = struct.pack("!HHHH", 40000, 53, 8 + len(payload), 0) + payload
    ip = (
        bytes([0x45, 0])
        + struct.pack("!H", 20 + len(udp))
        + b"\x00\x01"
        + b"\x40\x00"
        + bytes([64, 17])
        + b"\x00\x00"
        + ipaddress.IPv4Address("192.168.1.10").packed
        + ipaddress.IPv4Address("192.168.1.1").packed
        + udp
    )
    frame = bytes.fromhex("001122334455") + bytes.fromhex("66778899aabb") + b"\x08\x00" + ip
    write_pcapng(path, [frame], timestamps=[1.0])


@pytest.mark.parametrize("command", ["conversations", "protocols", "streams", "rtp", "findings"])
def test_parser_accepts_every_documented_subcommand(command):
    args = _parser().parse_args(["traffic", command, "capture.pcapng"])
    assert args.traffic_handler == command
    assert args.capture == "capture.pcapng"


def test_parser_maps_view_flags():
    args = _parser().parse_args(
        [
            "traffic",
            "protocols",
            "capture.pcapng",
            "--json",
            "--protocol",
            "rtsp",
            "--protocol",
            "sdp",
            "--conversation",
            "192.168.1.10:554",
            "--from",
            "1.5",
            "--to",
            "9",
            "--limit",
            "7",
        ]
    )
    assert args.as_json is True
    assert args.protocol == ["rtsp", "sdp"]
    assert args.conversation == "192.168.1.10:554"
    assert args.from_timestamp == 1.5
    assert args.to_timestamp == 9.0
    assert args.limit == 7


@pytest.mark.parametrize(
    "argv",
    [
        ["traffic", "--help"],
        ["traffic", "conversations", "--help"],
        ["traffic", "protocols", "--help"],
        ["traffic", "streams", "--help"],
        ["traffic", "rtp", "--help"],
        ["traffic", "findings", "--help"],
    ],
)
def test_help_does_not_crash(argv, capsys):
    with pytest.raises(SystemExit) as excinfo:
        _parser().parse_args(argv)
    assert excinfo.value.code == 0
    assert "usage" in capsys.readouterr().out.lower()


def test_endpoint_parsing():
    assert _parse_endpoint("192.168.1.10") == Endpoint("192.168.1.10", 0)
    assert _parse_endpoint("192.168.1.10:554") == Endpoint("192.168.1.10", 554)
    assert _parse_endpoint("[fe80::1]:554") == Endpoint("fe80::1", 554)
    assert _parse_endpoint("fe80::1") == Endpoint("fe80::1", 0)
    with pytest.raises(ValueError):
        _parse_endpoint("")


def test_conversation_parsing():
    endpoints = _parse_conversation("192.168.1.10:554,192.168.1.50")
    assert endpoints == (Endpoint("192.168.1.10", 554), Endpoint("192.168.1.50", 0))


def test_cmd_traffic_json_output(tmp_path):
    capture = tmp_path / "dns.pcapng"
    _dns_capture(capture)
    console, buffer = _console()
    args = _parser().parse_args(["traffic", "conversations", str(capture), "--json"])
    assert cmd_traffic(console, args) == 0
    payload = json.loads(buffer.getvalue())
    assert len(payload) == 1
    assert payload[0]["flow"]["protocol"] == "udp"


def test_cmd_traffic_table_output(tmp_path):
    capture = tmp_path / "dns.pcapng"
    _dns_capture(capture)
    console, buffer = _console()
    args = _parser().parse_args(["traffic", "protocols", str(capture)])
    assert cmd_traffic(console, args) == 0
    text = buffer.getvalue()
    assert "protocol observations" in text
    assert "dns" in text


def test_cmd_traffic_missing_capture():
    console, buffer = _console()
    args = _parser().parse_args(["traffic", "conversations", "does-not-exist.pcapng"])
    assert cmd_traffic(console, args) == 1
    assert buffer.getvalue()


def test_cmd_traffic_without_command():
    console, buffer = _console()
    args = _parser().parse_args(["traffic"])
    assert cmd_traffic(console, args) == 2
    assert "no traffic command" in buffer.getvalue()


def test_cmd_traffic_protocol_filter(tmp_path):
    capture = tmp_path / "dns.pcapng"
    _dns_capture(capture)
    console, buffer = _console()
    args = _parser().parse_args(["traffic", "protocols", str(capture), "--json", "--protocol", "http"])
    assert cmd_traffic(console, args) == 0
    assert json.loads(buffer.getvalue()) == []
