"""Code-only tests for the ``assets traffic-*`` argparse contract and handlers."""

from __future__ import annotations

import argparse
import io
import json
from pathlib import Path

import pytest
from rich.console import Console

from kamkatz.network.correlation.cli import (
    add_traffic_history_commands,
    cmd_traffic_history,
)
from kamkatz.network.correlation.history import DEFAULT_TRAFFIC_HISTORY_ROOT, TrafficHistoryStore
from kamkatz.network.correlation.models import TrafficRecord, traffic_record_id

SHA_A = "a" * 64
SHA_B = "b" * 64


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="kamkatz")
    sub = parser.add_subparsers(dest="command")
    assets = sub.add_parser("assets")
    assets_sub = assets.add_subparsers(dest="assets_command")
    add_traffic_history_commands(assets_sub)
    return parser


def _console() -> tuple[Console, io.StringIO]:
    buffer = io.StringIO()
    return Console(file=buffer, width=200, force_terminal=False), buffer


def _record(
    *,
    capture_id: str = "cap-1",
    sha256: str = SHA_A,
    protocols: tuple[str, ...] = ("dns",),
    observed_at: str = "2026-01-01T00:00:00Z",
) -> TrafficRecord:
    return TrafficRecord(
        record_id=traffic_record_id(sha256, ("cam-1",)),
        asset_ids=("cam-1",),
        asset_confidence={"cam-1": "operator"},
        capture_id=capture_id,
        capture_sha256=sha256,
        observed_at=observed_at,
        observation_point="interface:en0",
        protocols=protocols,
    )


def _store(tmp_path: Path, *records: TrafficRecord) -> TrafficHistoryStore:
    store = TrafficHistoryStore(tmp_path / "traffic")
    for record in records:
        store.link(record)
    return store


# ------------------------------------------------------------------ parser contract
def test_history_parser_defaults() -> None:
    args = _parser().parse_args(["assets", "traffic-history", "cam-1"])
    assert args.traffic_command == "history"
    assert args.asset == "cam-1"
    assert args.root == str(DEFAULT_TRAFFIC_HISTORY_ROOT)
    assert args.limit == 50
    assert args.as_json is False


def test_diff_parser_options() -> None:
    args = _parser().parse_args(
        [
            "assets",
            "traffic-diff",
            "cam-1",
            "cap-1",
            "cap-2",
            "--root",
            "history",
            "--json",
        ]
    )
    assert args.traffic_command == "diff"
    assert (args.asset, args.from_capture, args.to_capture) == ("cam-1", "cap-1", "cap-2")
    assert args.root == "history"
    assert args.as_json is True


def test_history_requires_an_asset() -> None:
    with pytest.raises(SystemExit):
        _parser().parse_args(["assets", "traffic-history"])


# ------------------------------------------------------------------ handlers
def test_history_handler_prints_a_table(tmp_path: Path) -> None:
    store = _store(tmp_path, _record())
    args = _parser().parse_args(["assets", "traffic-history", "cam-1"])
    args.traffic_store = store
    console, buffer = _console()
    assert cmd_traffic_history(console, args) == 0
    output = buffer.getvalue()
    assert "cap-1" in output
    assert "dns" in output


def test_history_handler_json(tmp_path: Path) -> None:
    store = _store(tmp_path, _record())
    args = _parser().parse_args(["assets", "traffic-history", "cam-1", "--json"])
    args.traffic_store = store
    console, buffer = _console()
    assert cmd_traffic_history(console, args) == 0
    payload = json.loads(buffer.getvalue())
    assert payload[0]["capture_id"] == "cap-1"
    assert payload[0]["asset_ids"] == ["cam-1"]


def test_history_handler_empty_history(tmp_path: Path) -> None:
    args = _parser().parse_args(["assets", "traffic-history", "cam-1"])
    args.traffic_store = _store(tmp_path)
    console, buffer = _console()
    assert cmd_traffic_history(console, args) == 0
    assert "no traffic history" in buffer.getvalue()


def test_diff_handler_prints_changes(tmp_path: Path) -> None:
    store = _store(
        tmp_path,
        _record(protocols=("dns",)),
        _record(
            capture_id="cap-2",
            sha256=SHA_B,
            protocols=("rtsp",),
            observed_at="2026-02-01T00:00:00Z",
        ),
    )
    args = _parser().parse_args(["assets", "traffic-diff", "cam-1", "cap-1", "cap-2"])
    args.traffic_store = store
    console, buffer = _console()
    assert cmd_traffic_history(console, args) == 0
    output = buffer.getvalue()
    assert "protocol" in output
    assert "added" in output
    assert "removed" in output


def test_diff_handler_json(tmp_path: Path) -> None:
    store = _store(
        tmp_path,
        _record(protocols=("dns",)),
        _record(capture_id="cap-2", sha256=SHA_B, protocols=("rtsp",)),
    )
    args = _parser().parse_args(
        ["assets", "traffic-diff", "cam-1", "cap-1", "cap-2", "--json"]
    )
    args.traffic_store = store
    console, buffer = _console()
    assert cmd_traffic_history(console, args) == 0
    payload = json.loads(buffer.getvalue())
    assert payload["asset_id"] == "cam-1"
    assert payload["summary"]["total"] == 2


def test_diff_handler_missing_capture_returns_one(tmp_path: Path) -> None:
    store = _store(tmp_path, _record())
    args = _parser().parse_args(["assets", "traffic-diff", "cam-1", "cap-1", "cap-x"])
    args.traffic_store = store
    console, buffer = _console()
    assert cmd_traffic_history(console, args) == 1
    assert "traffic history error" in buffer.getvalue()


def test_handler_without_subcommand_returns_two() -> None:
    console, _buffer = _console()
    assert cmd_traffic_history(console, argparse.Namespace(traffic_command=None)) == 2
