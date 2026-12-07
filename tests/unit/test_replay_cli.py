"""Code-only tests for the ``kamkatz replay`` argparse integration."""

from __future__ import annotations

import argparse
import io
import json
from datetime import datetime, timedelta, timezone

import pytest
import yaml
from rich.console import Console

from kamkatz.network.capture.manifest import hash_capture_file
from kamkatz.network.capture.pcapng import write_pcapng
from kamkatz.network.replay.cli import add_parser, cmd_replay
from kamkatz.network.replay.lab import LabProfileStore
from kamkatz.network.replay.models import (
    InterfaceExpectation,
    LabProfile,
    ReplayBudgets,
    TopologyExpectation,
    utc_now,
)
from kamkatz.network.replay.offline import OfflineResultStore


def _tcp_packet(payload: bytes, *, seq: int = 1, sport: int = 40000, dport: int = 554) -> bytes:
    eth = bytes.fromhex("001122334455") + bytes.fromhex("66778899aabb") + b"\x08\x00"
    total = 20 + 20 + len(payload)
    ip = (
        bytes([0x45, 0])
        + total.to_bytes(2, "big")
        + b"\x00\x00\x00\x00"
        + b"\x40\x06"
        + b"\x00\x00"
        + bytes((10, 55, 0, 2))
        + bytes((10, 55, 0, 50))
    )
    tcp = (
        sport.to_bytes(2, "big")
        + dport.to_bytes(2, "big")
        + seq.to_bytes(4, "big")
        + (0).to_bytes(4, "big")
        + bytes([0x50, 0x18])
        + (8192).to_bytes(2, "big")
        + b"\x00\x00"
        + b"\x00\x00"
    )
    return eth + ip + tcp + payload


def _capture(tmp_path):
    return write_pcapng(
        tmp_path / "camera.pcapng",
        [
            _tcp_packet(b"OPTIONS rtsp://10.55.0.50/ RTSP/1.0\r\nCSeq: 1\r\n\r\n"),
            _tcp_packet(b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n", seq=100, sport=554, dport=40000),
        ],
        timestamps=[1.0, 1.1],
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    add_parser(parser.add_subparsers(dest="command"))
    return parser


def _console() -> tuple[Console, io.StringIO]:
    buffer = io.StringIO()
    return Console(file=buffer, width=200), buffer


def _profile() -> LabProfile:
    return LabProfile(
        lab_id="lab-01",
        owner="ops",
        interface_stable_id="mac-001122334455",
        expected_interface=InterfaceExpectation(name="en7"),
        bridge_identity="br-lab",
        approved_targets=("10.55.0.50",),
        topology=TopologyExpectation(description="switch", permitted_directions=("egress",)),
        egress_deny_required=True,
        egress_deny_evidence=("no uplink",),
        budgets=ReplayBudgets(),
        created_at=utc_now(),
    )


def _scope_file(tmp_path):
    data = {
        "schema_version": 1,
        "scope_id": "lab-01",
        "operator": "alice",
        "engagement": "Owned camera lab",
        "authorized": ["127.0.0.1"],
        "allow_special_use": True,
        "allowed_action_classes": ["safe-read-only"],
        "allowed_ports": [80],
        "allowed_protocols": ["onvif"],
        "approvals": [{"approver": "bob", "decision": "approved"}],
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
        "max_hosts": 4,
        "max_requests": 10,
        "rate_limit": 1.0,
        "concurrency": 1,
        "max_response_bytes": 65536,
        "max_duration_seconds": 30,
    }
    path = tmp_path / "scope.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def test_registers_every_replay_command():
    parser = _parser()
    assert parser.parse_args(["replay", "inspect", "cap.pcapng"]).replay_handler == "inspect"
    assert parser.parse_args(["replay", "offline", "cap.pcapng"]).replay_handler == "offline"
    assert (
        parser.parse_args(["replay", "compare", "cap.pcapng", "--against", "id"]).replay_handler
        == "compare"
    )
    assert (
        parser.parse_args(
            [
                "replay",
                "semantic",
                "--target",
                "127.0.0.1",
                "--protocol",
                "onvif",
                "--operation",
                "get",
                "--approved-field",
                "X",
                "--field",
                "X=retained:1",
            ]
        ).replay_handler
        == "semantic"
    )
    for command in ("profiles", "validate", "plan", "run", "status", "stop", "report"):
        argv = ["replay", "network", command]
        if command in {"validate", "plan", "run"}:
            argv += ["cap.pcapng", "--profile", "lab-01"]
        if command == "run":
            argv += ["--confirm-isolated-lab", "--confirm"]
        if command in {"status", "stop", "report"}:
            argv += ["replay-20260101T000000Z-00000000"]
        namespace = parser.parse_args(argv)
        assert namespace.replay_handler == "network"
        assert namespace.network_handler == command


def test_network_run_requires_both_confirmations():
    parser = _parser()
    base = ["replay", "network", "run", "cap.pcapng", "--profile", "lab-01"]
    with pytest.raises(SystemExit):
        parser.parse_args(base)
    with pytest.raises(SystemExit):
        parser.parse_args([*base, "--confirm-isolated-lab"])
    namespace = parser.parse_args([*base, "--confirm-isolated-lab", "--confirm"])
    assert namespace.confirm_isolated_lab is True
    assert namespace.confirm is True


def test_there_is_no_force_or_bypass_flag(capsys):
    parser = _parser()
    for argv in (
        ["replay", "--help"],
        ["replay", "network", "run", "--help"],
        ["replay", "network", "validate", "--help"],
    ):
        with pytest.raises(SystemExit):
            parser.parse_args(argv)
        text = capsys.readouterr().out
        assert "--force" not in text
        assert "--bypass" not in text


def test_missing_command_returns_two():
    console, _buffer = _console()
    assert cmd_replay(console, argparse.Namespace(replay_handler=None)) == 2
    assert cmd_replay(console, argparse.Namespace(replay_handler="network", network_handler=None)) == 2


def test_inspect_command(tmp_path):
    capture = _capture(tmp_path)
    console, buffer = _console()
    assert cmd_replay(console, _parser().parse_args(["replay", "inspect", str(capture)])) == 0
    output = buffer.getvalue()
    assert "SHA-256" in output
    assert "Packets: 2" in output


def test_offline_then_compare(tmp_path):
    capture = _capture(tmp_path)
    root = tmp_path / "store"
    parser = _parser()
    console, buffer = _console()
    assert (
        cmd_replay(console, parser.parse_args(["replay", "offline", str(capture), "--root", str(root)]))
        == 0
    )
    assert "No interface was opened" in buffer.getvalue()
    ids = OfflineResultStore(root).list_ids()
    assert len(ids) == 1
    console, buffer = _console()
    assert (
        cmd_replay(
            console,
            parser.parse_args(
                ["replay", "compare", str(capture), "--against", ids[0], "--root", str(root)]
            ),
        )
        == 0
    )
    document = json.loads(buffer.getvalue())
    assert document["added"] == []
    assert document["removed"] == []


def test_semantic_requires_scope(tmp_path):
    console, buffer = _console()
    args = _parser().parse_args(
        [
            "replay",
            "semantic",
            "--target",
            "127.0.0.1",
            "--protocol",
            "onvif",
            "--operation",
            "get-device-information",
            "--approved-field",
            "Manufacturer",
            "--field",
            "Manufacturer=retained:Acme",
            "--field",
            "SessionID=regenerated",
            "--simulator",
        ]
    )
    assert cmd_replay(console, args) == 1
    assert "scope" in buffer.getvalue().lower()


def test_semantic_simulator_runs_with_scope(tmp_path):
    scope = _scope_file(tmp_path)
    console, buffer = _console()
    args = _parser().parse_args(
        [
            "replay",
            "semantic",
            "--target",
            "127.0.0.1",
            "--port",
            "80",
            "--protocol",
            "onvif",
            "--operation",
            "get-device-information",
            "--approved-field",
            "Manufacturer",
            "--field",
            "Manufacturer=retained:Acme",
            "--field",
            "SessionID=regenerated",
            "--scope",
            str(scope),
            "--simulator",
        ]
    )
    assert cmd_replay(console, args) == 0
    document = json.loads(buffer.getvalue())
    assert document["accepted"] is True
    assert document["session_id"].startswith("sim-")
    fields = {item["name"]: item for item in document["fields"]}
    assert fields["SessionID"]["disposition"] == "regenerated"
    assert fields["Manufacturer"]["value"] == "Acme"


def test_network_profiles_lists_stored_profiles(tmp_path):
    root = tmp_path / "store"
    LabProfileStore(root).save(_profile())
    console, buffer = _console()
    assert (
        cmd_replay(console, _parser().parse_args(["replay", "network", "profiles", "--root", str(root)]))
        == 0
    )
    assert "lab-01" in buffer.getvalue()


def test_network_validate_missing_profile_fails(tmp_path):
    capture = _capture(tmp_path)
    console, _buffer = _console()
    args = _parser().parse_args(
        [
            "replay",
            "network",
            "validate",
            str(capture),
            "--profile",
            "missing",
            "--expected-hash",
            hash_capture_file(capture)[0],
            "--root",
            str(tmp_path / "store"),
        ]
    )
    assert cmd_replay(console, args) == 1


def test_network_status_missing_job_fails(tmp_path):
    console, _buffer = _console()
    args = _parser().parse_args(
        [
            "replay",
            "network",
            "status",
            "replay-20260101T000000Z-00000000",
            "--root",
            str(tmp_path / "store"),
        ]
    )
    assert cmd_replay(console, args) == 1
