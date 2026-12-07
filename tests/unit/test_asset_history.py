"""Unit tests for kamkatz.storage.asset_history.

Code behavior only: no documentation files are read and no network is used.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from kamkatz.storage.asset_history import (
    AssetHistory,
    AssetSnapshot,
    pseudonymize,
)

RAW_MAC = "aa:bb:cc:dd:ee:ff"


def _snapshot(
    asset_id: str = "cam-1",
    run_id: str = "run-1",
    timestamp: float = 100.0,
    **overrides,
) -> AssetSnapshot:
    data = {
        "asset_id": asset_id,
        "run_id": run_id,
        "timestamp": timestamp,
        "identity": {"vendor": "Hikvision", "model": "DS-2CD2143", "firmware": "5.5.0"},
        "services": [{"port": 80, "protocol": "tcp"}],
        "capabilities": ["http-get", "tcp-connect"],
        "risk_posture": {"max_severity": "medium"},
    }
    data.update(overrides)
    return AssetSnapshot(**data)


# ------------------------------------------------------------------ snapshots
def test_asset_and_run_id_are_required() -> None:
    with pytest.raises(ValueError):
        AssetSnapshot(asset_id="", run_id="run-1")
    with pytest.raises(ValueError):
        AssetSnapshot(asset_id="cam-1", run_id="")


def test_private_identifiers_are_pseudonymized() -> None:
    snapshot = _snapshot(identity={"mac": RAW_MAC, "serial": "ABC123", "ip": "10.0.0.5"})
    assert snapshot.identity["mac"].startswith("mac:")
    assert RAW_MAC not in json.dumps(snapshot.to_dict())
    assert "ABC123" not in json.dumps(snapshot.to_dict())
    # pseudonymization is stable and idempotent
    assert snapshot.identity["mac"] == pseudonymize("mac", RAW_MAC)
    again = AssetSnapshot(
        asset_id="cam-1", run_id="run-1", identity={"mac": snapshot.identity["mac"]}
    )
    assert again.identity["mac"] == snapshot.identity["mac"]


def test_services_are_normalized_and_sorted() -> None:
    snapshot = _snapshot(services=[(554, "TCP"), {"port": 80}, (80, "tcp"), (554, "tcp")])
    assert snapshot.services == [
        {"port": 80, "protocol": "tcp"},
        {"port": 554, "protocol": "tcp"},
    ]


def test_from_device_extracts_identity_services_capabilities_and_risk() -> None:
    device = {
        "host": "10.0.0.9",
        "vendor": "Dahua",
        "model": "IPC-HDW1234",
        "firmware": "2.8.1",
        "serial": "SER-1",
        "services": [{"port": 80, "proto": "tcp", "name": "http"}],
        "findings": [
            {"title": "weak", "severity": "high"},
            {"title": "info", "severity": "info"},
        ],
    }
    snapshot = AssetSnapshot.from_device(device, run_id="run-7", timestamp=5.0)
    assert snapshot.asset_id == "10.0.0.9"
    assert snapshot.identity["vendor"] == "Dahua"
    assert snapshot.identity["serial"].startswith("serial:")
    assert snapshot.services == [{"port": 80, "protocol": "tcp"}]
    assert "http-get" in snapshot.capabilities
    assert snapshot.risk_posture["max_severity"] == "high"
    assert snapshot.risk_posture["finding_count"] == 2
    assert snapshot.risk_posture["by_severity"] == {"high": 1, "info": 1}


# ------------------------------------------------------------------ timeline
def test_timeline_is_sorted_by_timestamp_then_run() -> None:
    history = AssetHistory(path=None)
    history.record(_snapshot(run_id="run-b", timestamp=200.0))
    history.record(_snapshot(run_id="run-a", timestamp=100.0))
    history.record(_snapshot(run_id="run-c", timestamp=200.0))
    assert [snapshot.run_id for snapshot in history.timeline("cam-1")] == [
        "run-a",
        "run-b",
        "run-c",
    ]
    assert history.timeline("missing") == []


def test_record_dedupes_identical_snapshot() -> None:
    history = AssetHistory(path=None)
    assert history.record(_snapshot()) is True
    assert history.record(_snapshot(timestamp=999.0)) is False
    assert len(history) == 1


def test_record_replaces_changed_snapshot_for_same_run() -> None:
    history = AssetHistory(path=None)
    history.record(_snapshot())
    changed = _snapshot(identity={"vendor": "Hikvision", "firmware": "6.0.0"})
    assert history.record(changed) is True
    assert len(history) == 1
    assert history.timeline("cam-1")[0].identity["firmware"] == "6.0.0"


# ------------------------------------------------------------------ changes
def test_changes_marks_first_snapshot_as_appeared() -> None:
    history = AssetHistory(path=None)
    history.record(_snapshot())
    changes = history.changes("cam-1")
    assert len(changes) == 1
    assert changes[0].change_type == "appeared"
    assert changes[0].lifecycle == "new"
    assert changes[0].run_b == "run-1"


def test_changes_report_firmware_services_identity_and_risk() -> None:
    history = AssetHistory(path=None)
    history.record(_snapshot())
    history.record(
        _snapshot(
            run_id="run-2",
            timestamp=200.0,
            identity={"vendor": "Dahua", "model": "DS-2CD2143", "firmware": "6.0.0"},
            services=[(443, "tcp")],
            capabilities=["http-get", "tcp-connect"],
            risk_posture={"max_severity": "critical"},
        )
    )
    changes = {change.change_type: change for change in history.changes("cam-1")}
    assert set(changes) == {"appeared", "identity", "firmware", "services", "risk"}
    assert changes["firmware"].field == "firmware"
    assert changes["firmware"].old_value == "5.5.0"
    assert changes["firmware"].new_value == "6.0.0"
    assert changes["identity"].field == "vendor"
    assert changes["services"].old_value == [[80, "tcp"]]
    assert changes["services"].new_value == [[443, "tcp"]]
    assert all(
        change.lifecycle == "changed"
        for change in changes.values()
        if change.change_type != "appeared"
    )


def test_unknown_identity_lifecycle() -> None:
    history = AssetHistory(path=None)
    history.record(_snapshot(identity={}))
    assert history.lifecycle("cam-1") == "unknown"
    assert history.changes("cam-1")[0].lifecycle == "unknown"


def test_retire_and_return() -> None:
    history = AssetHistory(path=None)
    history.record(_snapshot())
    history.retire("cam-1", "run-2", timestamp=200.0)
    assert history.lifecycle("cam-1") == "retired"
    retired = [change for change in history.changes("cam-1") if change.change_type == "disappeared"]
    assert len(retired) == 1
    assert retired[0].lifecycle == "retired"
    history.record(_snapshot(run_id="run-3", timestamp=300.0))
    assert history.lifecycle("cam-1") == "known"
    appeared = [change for change in history.changes("cam-1") if change.change_type == "appeared"]
    assert len(appeared) == 2


def test_lifecycle_known_and_changed() -> None:
    history = AssetHistory(path=None)
    history.record(_snapshot())
    assert history.lifecycle("cam-1") == "new"
    history.record(_snapshot(run_id="run-2", timestamp=200.0))
    assert history.lifecycle("cam-1") == "known"
    history.record(_snapshot(run_id="run-3", timestamp=300.0, risk_posture={"max_severity": "high"}))
    assert history.lifecycle("cam-1") == "changed"


# ------------------------------------------------------------------ duplicates
def test_duplicate_detection_across_mac_is_privacy_safe(tmp_path: Path) -> None:
    path = tmp_path / "history.json"
    history = AssetHistory(path)
    history.record(_snapshot(asset_id="cam-1", identity={"mac": RAW_MAC}))
    history.record(_snapshot(asset_id="cam-2", run_id="run-2", identity={"mac": RAW_MAC}))
    groups = history.duplicate_groups()
    assert len(groups) == 1
    assert groups[0].kind == "mac"
    assert groups[0].asset_ids == ("cam-1", "cam-2")
    persisted = path.read_text(encoding="utf-8")
    assert RAW_MAC not in persisted
    assert history.aliases("cam-1") == ["cam-2"]


def test_duplicate_detection_by_vendor_and_model() -> None:
    history = AssetHistory(path=None)
    history.record(_snapshot(asset_id="cam-1", identity={"vendor": "Hikvision", "model": "DS-2CD"}))
    history.record(
        _snapshot(asset_id="cam-2", run_id="run-2", identity={"vendor": "Hikvision", "model": "DS-2CD"})
    )
    groups = history.duplicate_groups()
    assert [group.kind for group in groups] == ["model"]


def test_lifecycle_moved_when_fingerprint_reappears_under_another_id() -> None:
    history = AssetHistory(path=None)
    history.record(_snapshot(asset_id="cam-1", timestamp=100.0, identity={"mac": RAW_MAC}))
    history.record(
        _snapshot(asset_id="cam-2", run_id="run-2", timestamp=200.0, identity={"mac": RAW_MAC})
    )
    assert history.lifecycle("cam-1") == "moved"


# ------------------------------------------------------------------ persistence
def test_persistence_round_trip_and_permissions(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "history.json"
    history = AssetHistory(path)
    history.record(_snapshot())
    history.record(_snapshot(run_id="run-2", timestamp=200.0, identity={"vendor": "Dahua"}))

    reloaded = AssetHistory(path)
    assert len(reloaded) == 2
    assert [snapshot.identity.get("vendor") for snapshot in reloaded.timeline("cam-1")] == [
        "Hikvision",
        "Dahua",
    ]
    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["schema_version"] == 1
    assert document["kind"] == "asset_history"
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


def test_unsupported_schema_version_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "history.json"
    path.write_text(json.dumps({"schema_version": 99, "snapshots": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="unsupported"):
        AssetHistory(path)


def test_corrupt_document_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "history.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON"):
        AssetHistory(path)
