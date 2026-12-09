"""Behaviour of the reconciled KAMKATZ 2.0 CLI families.

The new spellings must reuse the existing machinery instead of forking it:
expansion, ``vuln`` reads the existing
knowledge base and ``assets`` delegates to the inventory and traffic-history
handlers.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kamkatz.cli import main

# ---------------------------------------------------------------- targets family


def test_targets_expand_matches_scan_expand(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", "192.0.2.0/30", "--expand"]) == 0
    scan_out = capsys.readouterr().out

    assert main(["targets", "expand", "192.0.2.0/30"]) == 0
    targets_out = capsys.readouterr().out

    assert targets_out == scan_out
    assert "192.0.2.1" in targets_out
    assert "2 host(s)" in targets_out


def test_targets_expand_reads_a_target_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target_file = tmp_path / "targets.txt"
    target_file.write_text("192.0.2.10\n192.0.2.0/31\n", encoding="utf-8")
    assert main(["targets", "expand", "-f", str(target_file)]) == 0
    out = capsys.readouterr().out
    assert "192.0.2.10" in out and "192.0.2.1" in out


def test_targets_validate_accepts_and_rejects(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["targets", "validate", "192.0.2.0/30"]) == 0
    assert "valid" in capsys.readouterr().out

    assert main(["targets", "validate", "not a target!"]) == 2
    assert "unrecognised target" in capsys.readouterr().out


# ------------------------------------------------------------------- vuln family


def test_vuln_search_finds_an_existing_entry(capsys: pytest.CaptureFixture[str]) -> None:
    from kamkatz.vuln.knowledge_base import bundled_knowledge_base

    entry = bundled_knowledge_base().all_entries()[0]
    assert main(["vuln", "search", entry.entry_id, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert entry.entry_id in [item["entry_id"] for item in payload]


def test_vuln_show_known_and_unknown(capsys: pytest.CaptureFixture[str]) -> None:
    from kamkatz.vuln.knowledge_base import bundled_knowledge_base

    entry = bundled_knowledge_base().all_entries()[0]
    assert main(["vuln", "show", entry.entry_id]) == 0
    assert entry.entry_id in capsys.readouterr().out

    assert main(["vuln", "show", "no-such-entry"]) == 2
    assert "unknown vulnerability entry" in capsys.readouterr().out


def test_vuln_list_filters_by_severity(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["vuln", "list", "--severity", "critical", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload
    assert all(item["severity"] == "critical" for item in payload)


# ------------------------------------------------------------------ assets family


def test_assets_list_reuses_inventory(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["assets", "--dir", str(tmp_path), "list"]) == 0
    assert "0 asset(s)" in capsys.readouterr().out


def test_assets_traffic_history_dispatches(monkeypatch: pytest.MonkeyPatch) -> None:
    from kamkatz.network.correlation import cli as correlation_cli

    calls: list[str | None] = []
    monkeypatch.setattr(
        correlation_cli,
        "cmd_traffic_history",
        lambda _console, args: calls.append(args.traffic_command) or 0,
    )

    assert main(["assets", "traffic-history", "cam-1"]) == 0
    assert main(["assets", "traffic-diff", "cam-1", "cap-1", "cap-2"]) == 0
    assert calls == ["history", "diff"]
