"""Unit tests for kamkatz.reporting.diff.

Code behavior only: no documentation files are read and no network is used.
"""

from __future__ import annotations

import json
import random

from kamkatz.reporting.diff import RunDiff, diff_runs, render_diff_markdown

TIMESTAMP_NOISE = {
    "started_at": 1000.0,
    "finished_at": 1060.0,
    "duration_sec": 60.0,
    "stats": {"by_severity": {"high": 1}, "generated_at": "2026-01-01T00:00:00Z"},
}


def _finding(
    host: str = "10.0.0.1",
    port: int | None = 80,
    title: str = "Default credentials",
    severity: str = "high",
    source: str = "default-creds",
    cve: list[str] | None = None,
    **extra,
) -> dict:
    data = {
        "host": host,
        "port": port,
        "title": title,
        "severity": severity,
        "confidence": "confirmed",
        "source": source,
        "cve": cve or [],
        "evidence": "HTTP 200 with admin:admin",
        "seen_at": 1234.5,
    }
    data.update(extra)
    return data


def _device(host: str, **overrides) -> dict:
    data = {
        "host": host,
        "vendor": "Hikvision",
        "model": "DS-2CD2143",
        "firmware": "5.5.0",
        "device_type": "camera",
        "services": [{"port": 80, "proto": "tcp", "name": "http"}],
        "findings": [],
        "max_severity": "info",
    }
    data.update(overrides)
    return data


def _report(devices: list[dict], label: str = "run", **overrides) -> dict:
    document = {
        "tool": "kamkatz",
        "run": {"operator": "alice", "label": label, "targets": ["10.0.0.0/24"]},
        **TIMESTAMP_NOISE,
        "devices": devices,
    }
    document.update(overrides)
    return document


# ------------------------------------------------------------------ empty diff
def test_identical_documents_produce_an_empty_diff() -> None:
    document = _report([_device("10.0.0.1", findings=[_finding()])])
    same = _report(
        [_device("10.0.0.1", findings=[_finding(seen_at=9999.0, evidence="same result")])],
        started_at=5000.0,
        finished_at=6000.0,
    )
    diff = diff_runs(document, same)
    assert isinstance(diff, RunDiff)
    assert diff.empty
    assert diff.new_assets == diff.removed_assets == diff.changed_assets == []
    assert diff.new_findings == diff.resolved_findings == []
    assert len(diff.unchanged_findings) == 1
    assert diff.summary["new_assets"] == 0


def test_timestamps_are_ignored() -> None:
    document = _report([_device("10.0.0.1")])
    same = _report([_device("10.0.0.1")], started_at=9.0, finished_at=10.0)
    assert diff_runs(document, same).to_dict()["changed_assets"] == []


# ------------------------------------------------------------------ assets
def test_new_and_removed_assets() -> None:
    before = _report([_device("10.0.0.1"), _device("10.0.0.2")])
    after = _report([_device("10.0.0.2"), _device("10.0.0.3")])
    diff = diff_runs(before, after)
    assert diff.new_assets == ["10.0.0.3"]
    assert diff.removed_assets == ["10.0.0.1"]
    assert diff.new_services == [{"asset": "10.0.0.3", "port": 80, "protocol": "tcp"}]
    assert diff.removed_services == [{"asset": "10.0.0.1", "port": 80, "protocol": "tcp"}]


def test_changed_asset_identity_and_services() -> None:
    before = _report([_device("10.0.0.1")])
    after = _report(
        [
            _device(
                "10.0.0.1",
                firmware="6.0.0",
                model="DS-2CD2145",
                services=[{"port": 80, "proto": "tcp"}, {"port": 554, "proto": "tcp"}],
            )
        ]
    )
    diff = diff_runs(before, after)
    assert diff.new_assets == []
    assert len(diff.changed_assets) == 1
    change = diff.changed_assets[0]
    assert change["asset"] == "10.0.0.1"
    assert {item["field"] for item in change["identity"]} == {"firmware", "model"}
    assert change["services_added"] == [{"port": 554, "protocol": "tcp"}]
    assert change["services_removed"] == []
    assert diff.new_services == [{"asset": "10.0.0.1", "port": 554, "protocol": "tcp"}]


def test_asset_key_falls_back_to_asset_id() -> None:
    before = {"devices": [{"asset_id": "cam-x", "services": []}]}
    after = {"devices": [{"asset_id": "cam-x", "vendor": "Axis"}]}
    diff = diff_runs(before, after)
    assert diff.new_assets == []
    assert diff.changed_assets[0]["asset"] == "cam-x"


def test_single_inventory_entry_is_diffable() -> None:
    before = {"asset_id": "cam-x", "host": "10.0.0.1", "firmware": "1.0"}
    after = {"asset_id": "cam-x", "host": "10.0.0.1", "firmware": "2.0"}
    diff = diff_runs(before, after)
    assert diff.changed_assets[0]["identity"] == [
        {"field": "firmware", "old": "1.0", "new": "2.0"}
    ]


def test_wrapped_report_document_is_accepted() -> None:
    before = {"report": _report([_device("10.0.0.1")])}
    after = {"report": _report([_device("10.0.0.2")])}
    diff = diff_runs(before, after)
    assert diff.new_assets == ["10.0.0.2"]
    assert diff.removed_assets == ["10.0.0.1"]


# ------------------------------------------------------------------ findings
def test_new_and_resolved_findings() -> None:
    before = _report([_device("10.0.0.1", findings=[_finding(title="old")])])
    after = _report([_device("10.0.0.1", findings=[_finding(title="fresh", port=443)])])
    diff = diff_runs(before, after)
    assert [finding["title"] for finding in diff.new_findings] == ["fresh"]
    assert [finding["title"] for finding in diff.resolved_findings] == ["old"]
    assert diff.unchanged_findings == []


def test_severity_change_is_resolved_and_new() -> None:
    before = _report([_device("10.0.0.1", findings=[_finding(severity="medium")])])
    after = _report([_device("10.0.0.1", findings=[_finding(severity="critical")])])
    diff = diff_runs(before, after)
    assert [finding["severity"] for finding in diff.resolved_findings] == ["medium"]
    assert [finding["severity"] for finding in diff.new_findings] == ["critical"]
    assert diff.unchanged_findings == []


def test_duplicate_findings_collapse_to_the_worst_entry() -> None:
    duplicate = _finding(severity="low")
    worst = _finding(severity="high", evidence="second observation")
    before = _report([_device("10.0.0.1", findings=[duplicate, worst])])
    after = _report([_device("10.0.0.1", findings=[_finding(severity="high")])])
    diff = diff_runs(before, after)
    assert diff.unchanged_findings[0]["severity"] == "high"
    assert diff.new_findings == []


# ------------------------------------------------------------------ determinism
def test_ordering_is_stable_under_input_shuffle() -> None:
    devices = [
        _device(
            f"10.0.0.{index}",
            findings=[
                _finding(host=f"10.0.0.{index}", title="alpha"),
                _finding(host=f"10.0.0.{index}", title="beta", severity="critical"),
            ],
        )
        for index in range(1, 6)
    ]
    after_devices = [
        _device(
            f"10.0.0.{index}",
            firmware="9.9.9",
            findings=[
                _finding(host=f"10.0.0.{index}", title="alpha"),
                _finding(host=f"10.0.0.{index}", title="gamma", severity="medium"),
            ],
        )
        for index in range(1, 6)
    ] + [_device("10.0.0.9", findings=[_finding(host="10.0.0.9")])]
    baseline = diff_runs(_report(devices), _report(after_devices, label="b")).to_dict()

    rng = random.Random(42)
    for _ in range(3):
        shuffled_before = devices[:]
        shuffled_after = after_devices[:]
        rng.shuffle(shuffled_before)
        rng.shuffle(shuffled_after)
        for device in shuffled_before + shuffled_after:
            rng.shuffle(device["findings"])
        candidate = diff_runs(
            _report(shuffled_before), _report(shuffled_after, label="b")
        ).to_dict()
        assert candidate == baseline


def test_to_dict_is_json_serializable_and_markdown_is_stable() -> None:
    before = _report([_device("10.0.0.1", findings=[_finding()])])
    after = _report(
        [_device("10.0.0.2", findings=[_finding(host="10.0.0.2", severity="critical")])], label="b"
    )
    diff = diff_runs(before, after)
    payload = diff.to_dict()
    assert json.loads(json.dumps(payload)) == payload
    first = render_diff_markdown(diff)
    second = render_diff_markdown(diff_runs(before, after))
    assert first == second
    assert first.startswith("# KAMKATZ run diff")
    assert "- A: `run`" in first
    assert "- B: `b`" in first
    assert "new: `10.0.0.2`" in first
    assert "removed: `10.0.0.1`" in first
    assert "[CRITICAL]" in first
