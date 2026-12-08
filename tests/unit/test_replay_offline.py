"""Code-only tests for offline analyzer replay: deterministic and transmit-free."""

from __future__ import annotations

import ast
import inspect
import socket

import pytest

from kamkatz.app.audit import AuditLog
from kamkatz.network.capture.pcapng import write_pcapng
from kamkatz.network.flows.models import Endpoint
from kamkatz.network.replay import offline as offline_module
from kamkatz.network.replay.models import ReplayValidationError
from kamkatz.network.replay.offline import (
    OfflineReplay,
    OfflineResultStore,
    OfflineSelection,
    parse_speed,
)


def _tcp_packet(
    payload: bytes,
    *,
    seq: int = 1,
    sport: int = 40000,
    dport: int = 554,
    src: tuple[int, int, int, int] = (10, 55, 0, 2),
    dst: tuple[int, int, int, int] = (10, 55, 0, 50),
) -> bytes:
    eth = bytes.fromhex("001122334455") + bytes.fromhex("66778899aabb") + b"\x08\x00"
    total = 20 + 20 + len(payload)
    ip = (
        bytes([0x45, 0])
        + total.to_bytes(2, "big")
        + b"\x00\x00\x00\x00"
        + b"\x40\x06"
        + b"\x00\x00"
        + bytes(src)
        + bytes(dst)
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
    request = b"OPTIONS rtsp://10.55.0.50/ RTSP/1.0\r\nCSeq: 1\r\n\r\n"
    response = b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n"
    return write_pcapng(
        tmp_path / "camera.pcapng",
        [
            _tcp_packet(request),
            _tcp_packet(
                response, seq=100, sport=554, dport=40000, src=(10, 55, 0, 50), dst=(10, 55, 0, 2)
            ),
        ],
        timestamps=[1.0, 3.0],
    )


def test_offline_replay_is_deterministic(tmp_path):
    capture = _capture(tmp_path)
    replay = OfflineReplay()
    first = replay.run(capture)
    second = replay.run(capture)
    assert first.replay_id == second.replay_id
    assert first.observation_ids == second.observation_ids
    assert first.report == second.report
    assert first.capture_sha256 == second.capture_sha256


def test_offline_selection_keeps_evidence_timestamps(tmp_path):
    capture = _capture(tmp_path)
    replay = OfflineReplay()
    full = replay.run(capture)
    selected = replay.run(
        capture, selection=OfflineSelection(from_timestamp=0.5, to_timestamp=1.5)
    )
    assert selected.first_timestamp == 1.0
    assert selected.last_timestamp == 1.0
    assert selected.selected_packets == 1
    assert selected.replay_id != full.replay_id
    schedule = replay.schedule(capture, selection=OfflineSelection(to_timestamp=1.5))
    assert [item.timestamp for item in schedule] == [1.0]


def test_speed_changes_only_the_schedule(tmp_path):
    capture = _capture(tmp_path)
    replay = OfflineReplay()
    normal = replay.run(capture, speed=1.0)
    fast = replay.run(capture, speed=2.0)
    assert fast.replay_id == normal.replay_id
    assert fast.observation_ids == normal.observation_ids
    schedule_normal = replay.schedule(capture, speed=1.0)
    schedule_fast = replay.schedule(capture, speed=2.0)
    assert [item.timestamp for item in schedule_normal] == [item.timestamp for item in schedule_fast]
    assert schedule_fast[-1].delay_seconds == pytest.approx(
        schedule_normal[-1].delay_seconds / 2
    )


def test_protocol_and_conversation_selection(tmp_path):
    capture = _capture(tmp_path)
    replay = OfflineReplay()
    rtsp = replay.run(capture, selection=OfflineSelection(protocols=frozenset({"rtsp"})))
    dns = replay.run(capture, selection=OfflineSelection(protocols=frozenset({"dns"})))
    assert rtsp.observation_ids
    assert dns.observation_ids == ()
    matching = replay.run(
        capture, selection=OfflineSelection(conversation=(Endpoint("10.55.0.2", 40000),))
    )
    non_matching = replay.run(
        capture, selection=OfflineSelection(conversation=(Endpoint("192.0.2.99", 0),))
    )
    assert matching.observation_ids
    assert non_matching.observation_ids == ()


def test_parse_speed():
    assert parse_speed("0.5x") == 0.5
    assert parse_speed("2") == 2.0
    assert parse_speed(1.5) == 1.5
    for invalid in ("0x", "-1x", "fast"):
        with pytest.raises(ReplayValidationError):
            parse_speed(invalid)


def test_invalid_time_range_rejected():
    with pytest.raises(ReplayValidationError):
        OfflineSelection(from_timestamp=5, to_timestamp=1)


def test_offline_module_cannot_reach_the_transmit_service():
    source = inspect.getsource(offline_module)
    tree = ast.parse(source)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            imported.add("." * node.level + module if node.level else module)
    assert "socket" not in imported
    assert "subprocess" not in imported
    assert ".network" not in imported
    assert not any(name.endswith("replay.network") for name in imported)
    assert "SocketTransmitBackend" not in offline_module.__dict__
    assert "TransmitBackend" not in offline_module.__dict__


def test_offline_replay_opens_no_sockets(tmp_path, monkeypatch):
    def explode(*args, **kwargs):
        raise AssertionError("offline replay must never open a socket")

    monkeypatch.setattr(socket, "socket", explode)
    monkeypatch.setattr(socket, "socketpair", explode)
    monkeypatch.setattr(socket, "create_connection", explode)
    result = OfflineReplay().run(_capture(tmp_path))
    assert result.packet_count == 2


def test_offline_replay_never_connects_or_resolves(tmp_path, monkeypatch):
    def explode(*args, **kwargs):
        raise AssertionError("offline replay must never open, connect or resolve")

    monkeypatch.setattr(socket, "socket", explode)
    monkeypatch.setattr(socket, "create_connection", explode)
    monkeypatch.setattr(socket, "getaddrinfo", explode)
    result = OfflineReplay().run(_capture(tmp_path))
    assert result.packet_count == 2


def test_offline_replay_is_audited_as_passive(tmp_path):
    audit = AuditLog()
    result = OfflineReplay(audit=audit, operator="alice").run(_capture(tmp_path))
    assert len(audit.events) == 1
    event = audit.events[0]
    assert event.action_class == "passive"
    assert event.operator == "alice"
    metadata = dict(event.metadata)
    assert metadata["capture_sha256"] == result.capture_sha256
    assert metadata["parameters"]["replay_id"] == result.replay_id
    assert metadata["parameters"]["parser_versions"] == dict(result.parser_versions)
    assert metadata["outcome"]
    assert audit.verify() is True


def test_result_store_roundtrip(tmp_path):
    capture = _capture(tmp_path)
    result = OfflineReplay().run(capture)
    store = OfflineResultStore(tmp_path / "store")
    store.save(result)
    document = store.load(result.replay_id)
    assert document["replay_id"] == result.replay_id
    assert store.list_ids() == [result.replay_id]
    with pytest.raises(ReplayValidationError):
        store.load("../escape")


def test_compare_reports_stable_and_changed_results(tmp_path):
    capture = _capture(tmp_path)
    replay = OfflineReplay()
    result = replay.run(capture)
    same = replay.compare(capture, result)
    assert same.added == ()
    assert same.removed == ()
    assert set(same.matched) == set(result.all_result_ids())
    assert same.explainable is True

    document = result.to_dict()
    document["parser_versions"] = {"rtsp": "0.0.0-old"}
    changed = replay.compare(capture, document)
    assert changed.changed_parser_versions
    assert changed.explainable is True

    document = result.to_dict()
    document["observations"] = [*document["observations"], "rtsp-removed0000"]
    stale = replay.compare(capture, document)
    assert stale.removed == ("rtsp-removed0000",)
    assert stale.explainable is False
