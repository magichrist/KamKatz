"""CLI tests for the Phase 11b commands: inventory diff/history, report diff,
suppress add/list/remove and export/import bundle.

Code behavior only: no documentation files are read and no network is used.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kamkatz.cli import main


def _write_report(path: Path, devices: list[dict], label: str) -> Path:
    path.write_text(
        json.dumps({"tool": "kamkatz", "run": {"label": label}, "devices": devices}),
        encoding="utf-8",
    )
    return path


def _device(host: str, **overrides) -> dict:
    data = {
        "host": host,
        "vendor": "Hikvision",
        "model": "DS-2CD2143",
        "firmware": "5.5.0",
        "services": [{"port": 80, "proto": "tcp", "name": "http"}],
        "findings": [],
        "max_severity": "info",
    }
    data.update(overrides)
    return data


def _json_output(capsys) -> object:
    return json.loads(capsys.readouterr().out)


# ------------------------------------------------------------------ inventory diff
def test_inventory_diff_json(tmp_path: Path, capsys) -> None:
    run_a = _write_report(tmp_path / "a.json", [_device("10.0.0.1")], "a")
    run_b = _write_report(
        tmp_path / "b.json",
        [_device("10.0.0.1", firmware="6.0.0"), _device("10.0.0.2")],
        "b",
    )
    assert main(["inventory", "diff", str(run_a), str(run_b), "--json"]) == 0
    diff = _json_output(capsys)
    assert diff["new_assets"] == ["10.0.0.2"]
    assert diff["changed_assets"][0]["asset"] == "10.0.0.1"
    assert diff["summary"]["new_services"] == 1


def test_inventory_diff_reads_run_directory(tmp_path: Path, capsys) -> None:
    run_a = tmp_path / "run-a"
    run_a.mkdir()
    _write_report(run_a / "report.json", [_device("10.0.0.1")], "a")
    run_b = _write_report(tmp_path / "b.json", [_device("10.0.0.2")], "b")
    assert main(["inventory", "diff", str(run_a), str(run_b), "--json"]) == 0
    diff = _json_output(capsys)
    assert diff["new_assets"] == ["10.0.0.2"]
    assert diff["removed_assets"] == ["10.0.0.1"]


def test_inventory_diff_missing_file(tmp_path: Path, capsys) -> None:
    assert main(["inventory", "diff", str(tmp_path / "nope.json"), "x"]) == 1
    assert "not found" in capsys.readouterr().out


# ------------------------------------------------------------------ report diff
def test_report_diff_markdown(tmp_path: Path, capsys) -> None:
    run_a = _write_report(tmp_path / "a.json", [_device("10.0.0.1")], "a")
    run_b = _write_report(tmp_path / "b.json", [_device("10.0.0.2")], "b")
    assert main(["report", "diff", str(run_a), str(run_b)]) == 0
    output = capsys.readouterr().out
    assert "# KAMKATZ run diff" in output
    assert "new: `10.0.0.2`" in output
    assert "removed: `10.0.0.1`" in output


def test_report_requires_a_subcommand(capsys) -> None:
    assert main(["report"]) == 2
    assert "report subcommand required" in capsys.readouterr().out


# ------------------------------------------------------------------ history
def test_inventory_diff_record_then_history(tmp_path: Path, capsys) -> None:
    run_a = _write_report(tmp_path / "a.json", [_device("10.0.0.1")], "run-a")
    run_b = _write_report(tmp_path / "b.json", [_device("10.0.0.1", firmware="6.0.0")], "run-b")
    history = tmp_path / "history.json"
    assert (
        main(
            [
                "inventory", "diff", str(run_a), str(run_b),
                "--record", "--history", str(history),
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert history.is_file()
    assert main(["inventory", "history", "10.0.0.1", "--history", str(history), "--json"]) == 0
    payload = _json_output(capsys)
    assert [entry["run_id"] for entry in payload["timeline"]] == ["run-a", "run-b"]
    assert payload["lifecycle"] == "changed"
    assert any(change["change_type"] == "firmware" for change in payload["changes"])


def test_inventory_history_unknown_asset(tmp_path: Path, capsys) -> None:
    history = tmp_path / "history.json"
    assert main(["inventory", "history", "cam-x", "--history", str(history)]) == 1
    assert "no history" in capsys.readouterr().out


# ------------------------------------------------------------------ suppression
def _add_suppression(registry: Path, *, expires: str = "30") -> None:
    assert (
        main(
            [
                "suppress", "--registry", str(registry), "add", "10.0.0.1/80/-/check",
                "--reason", "isolated lab device", "--expires", expires,
                "--operator", "alice",
            ]
        )
        == 0
    )


def test_suppress_add_list_remove(tmp_path: Path, capsys) -> None:
    registry = tmp_path / "suppressions.json"
    _add_suppression(registry)
    capsys.readouterr()
    assert registry.is_file()

    assert main(["suppress", "--registry", str(registry), "list", "--json"]) == 0
    entries = _json_output(capsys)
    assert len(entries) == 1
    assert entries[0]["operator"] == "alice"
    assert entries[0]["accepted_risk"] is True
    suppression_id = entries[0]["suppression_id"]

    assert main(["suppress", "--registry", str(registry), "remove", suppression_id]) == 0
    capsys.readouterr()
    assert main(["suppress", "--registry", str(registry), "list", "--json"]) == 0
    assert _json_output(capsys) == []
    assert main(["suppress", "--registry", str(registry), "remove", suppression_id]) == 1


def test_suppress_expired_entries_are_filtered(tmp_path: Path, capsys) -> None:
    registry = tmp_path / "suppressions.json"
    _add_suppression(registry, expires="0")
    capsys.readouterr()
    assert main(["suppress", "--registry", str(registry), "list", "--active", "--json"]) == 0
    assert _json_output(capsys) == []
    assert main(["suppress", "--registry", str(registry), "list", "--expired", "--json"]) == 0
    assert len(_json_output(capsys)) == 1


def test_suppress_add_requires_reason(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        main(["suppress", "--registry", str(tmp_path / "s.json"), "add", "a/1/-/x"])


def test_suppress_add_rejects_negative_expiry(tmp_path: Path, capsys) -> None:
    code = main(
        [
            "suppress", "--registry", str(tmp_path / "s.json"), "add", "a/1/-/x",
            "--reason", "why", "--expires", "-1",
        ]
    )
    assert code == 2
    assert "must be zero or more" in capsys.readouterr().out


# ------------------------------------------------------------------ export / import
def _bundle_fixture(tmp_path: Path) -> dict[str, Path]:
    run = _write_report(tmp_path / "report.json", [_device("10.0.0.1")], "run-1")
    inventory = tmp_path / "inventory"
    inventory.mkdir()
    (inventory / "cam-1.json").write_text(
        json.dumps({"host": "10.0.0.1", "vendor": "Hikvision"}), encoding="utf-8"
    )
    suppressions = tmp_path / "suppressions.json"
    _add_suppression(suppressions)
    evidence = tmp_path / "evidence.json"
    evidence.write_text(
        json.dumps([{"evidence_id": "ev-1", "sha256": "ab" * 32}]), encoding="utf-8"
    )
    return {
        "run": run,
        "inventory": inventory,
        "suppressions": suppressions,
        "evidence": evidence,
        "bundle": tmp_path / "bundle.json",
    }


def test_export_import_bundle(tmp_path: Path, capsys) -> None:
    paths = _bundle_fixture(tmp_path)
    capsys.readouterr()
    assert (
        main(
            [
                "export", "bundle", "--out", str(paths["bundle"]),
                "--run", str(paths["run"]),
                "--inventory", str(paths["inventory"]),
                "--suppressions", str(paths["suppressions"]),
                "--evidence", str(paths["evidence"]),
            ]
        )
        == 0
    )
    assert paths["bundle"].is_file()
    capsys.readouterr()

    assert main(["import", "bundle", str(paths["bundle"]), "--to-version", "2", "--json"]) == 0
    payload = _json_output(capsys)
    assert payload["schema_version"] == 2
    assert payload["counts"] == {"runs": 1, "assets": 1, "evidence": 1, "suppressions": 1}

    restored = tmp_path / "restored"
    assert main(["import", "bundle", str(paths["bundle"]), "--out", str(restored), "--json"]) == 0
    capsys.readouterr()
    assert list((restored / "runs").glob("*.json"))
    assert (restored / "inventory" / "cam-1.json").is_file()
    assert (restored / "suppressions.json").is_file()
    assert (restored / "evidence-manifest.json").is_file()


def test_import_rejects_tampered_bundle(tmp_path: Path, capsys) -> None:
    paths = _bundle_fixture(tmp_path)
    capsys.readouterr()
    assert (
        main(
            [
                "export", "bundle", "--out", str(paths["bundle"]),
                "--run", str(paths["run"]),
                "--inventory", str(paths["inventory"]),
                "--suppressions", str(paths["suppressions"]),
            ]
        )
        == 0
    )
    capsys.readouterr()
    document = json.loads(paths["bundle"].read_text(encoding="utf-8"))
    document["runs"][0]["run"]["label"] = "tampered"
    paths["bundle"].write_text(json.dumps(document), encoding="utf-8")
    assert main(["import", "bundle", str(paths["bundle"])]) == 1
    assert "manifest mismatch" in capsys.readouterr().out


def test_export_requires_out(capsys) -> None:
    with pytest.raises(SystemExit):
        main(["export", "bundle"])
