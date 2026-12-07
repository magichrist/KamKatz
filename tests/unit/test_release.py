"""Unit tests for release readiness checks.

Code only: the checks inspect the repository tree and the installed runtime, and
the CLI tests read only a temporary release-notes file.
"""

from __future__ import annotations

import json
from pathlib import Path

from kamkatz.app.release import (
    CHECKLIST_ITEMS,
    ReleaseChecklist,
    check_release,
    release_status,
)


def _confirmed_checklist() -> ReleaseChecklist:
    return ReleaseChecklist(**{name: True for name in CHECKLIST_ITEMS})


# ------------------------------------------------------------------ mechanics
def test_default_release_is_blocked_and_never_claims_all_pass() -> None:
    result = check_release()
    assert result["ready"] is False
    assert result["blocked_reasons"]
    assert set(result["items"]) == set(CHECKLIST_ITEMS)
    manual = [name for name, status in result["items"].items() if status == "manual"]
    assert len(manual) == len(CHECKLIST_ITEMS) - 1  # only the schema item is mechanical
    assert any("manual confirmation required" in reason for reason in result["blocked_reasons"])


def test_release_status_is_blocked_by_default() -> None:
    blocked, reasons = release_status()
    assert blocked is True
    assert reasons


def test_partial_confirmation_reports_only_the_missing_items() -> None:
    blocked, reasons = release_status(ReleaseChecklist(p0_gates_pass=True))
    assert blocked
    assert not any(reason.startswith("p0_gates_pass") for reason in reasons)
    assert any(reason.startswith("no_credential_leaks") for reason in reasons)


def test_missing_repository_files_block_the_release(tmp_path: Path) -> None:
    result = check_release(tmp_path, _confirmed_checklist())
    assert result["ready"] is False
    failed = {
        name for name, item in result["mechanical"].items() if item["status"] == "fail"
    }
    assert {"test_suite_present", "lock_file_present", "ci_config_present"} <= failed
    assert any("test_suite_present" in reason for reason in result["blocked_reasons"])


def test_check_release_writes_nothing(tmp_path: Path) -> None:
    before = sorted(path.name for path in tmp_path.iterdir())
    check_release(tmp_path)
    assert sorted(path.name for path in tmp_path.iterdir()) == before


# ------------------------------------------------------------------------ CLI
def test_release_cli_check_is_blocked(capsys) -> None:
    from kamkatz.cli import main

    assert main(["release", "check"]) == 1
    output = capsys.readouterr().out
    assert "mechanical checks" in output
    assert "release blocked" in output


def test_release_cli_check_json(capsys) -> None:
    from kamkatz.cli import main

    assert main(["release", "check", "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ready"] is False
    assert payload["blocked_reasons"]


def test_release_cli_notes_prints_the_file(tmp_path: Path, capsys) -> None:
    from kamkatz.cli import main

    notes = tmp_path / "notes.md"
    notes.write_text("# Notes\n\nComplete device coverage is NOT claimed.\n", encoding="utf-8")
    assert main(["release", "notes", "--path", str(notes)]) == 0
    output = capsys.readouterr().out
    assert "Notes" in output
    assert "NOT claimed" in output


def test_release_cli_notes_missing_file(tmp_path: Path, capsys) -> None:
    from kamkatz.cli import main

    assert main(["release", "notes", "--path", str(tmp_path / "absent.md")]) == 1
    assert "not found" in capsys.readouterr().out
