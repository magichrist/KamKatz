"""Code-only tests for the append-only Metasploit audit log."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import pytest

from kamkatz.integrations.metasploit.audit import (
    MsfAuditError,
    MsfAuditLog,
    MsfAuditRecord,
)

CANARY = "canary-AUDIT-TOKEN-91"


def _record(**overrides: Any) -> MsfAuditRecord:
    values: dict[str, Any] = {
        "run_id": "run-1",
        "module_path": "auxiliary/scanner/http/hikvision_probe",
        "module_hash": "a" * 64,
        "module_version": "6.4.0-dev",
        "target": "192.0.2.10",
        "operator": "alice",
        "action": "check",
        "check_code": "safe",
        "outcome": "check:safe",
    }
    values.update(overrides)
    return MsfAuditRecord(**values)


def test_record_round_trips_through_jsonl(tmp_path: Path) -> None:
    log = MsfAuditLog(tmp_path / "audit.jsonl")
    entry = _record()
    assert log.record(entry) == entry
    entries = log.entries()
    assert entries == [entry]
    assert entries[0].module_hash == "a" * 64
    assert entries[0].module_version == "6.4.0-dev"


def test_audit_file_and_directory_permissions_are_restrictive(tmp_path: Path) -> None:
    if os.name != "posix":
        pytest.skip("permission bits are only enforced on POSIX")
    path = tmp_path / "logs" / "audit.jsonl"
    MsfAuditLog(path).record(_record())
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700


def test_log_is_append_only(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = MsfAuditLog(path)
    log.record(_record(run_id="run-1"))
    first_line = path.read_text(encoding="utf-8")
    log.record(_record(run_id="run-2"))
    second_line = path.read_text(encoding="utf-8")
    assert second_line.startswith(first_line)
    assert len(second_line.splitlines()) == 2


def test_entries_filter_by_run_id(tmp_path: Path) -> None:
    log = MsfAuditLog(tmp_path / "audit.jsonl")
    log.record(_record(run_id="run-1"))
    log.record(_record(run_id="run-2"))
    log.record(_record(run_id="run-1"))
    assert [entry.run_id for entry in log.entries(run_id="run-1")] == ["run-1", "run-1"]
    assert len(log.entries()) == 3


def test_run_record_persists_approval_without_secrets(tmp_path: Path) -> None:
    log = MsfAuditLog(tmp_path / "audit.jsonl")
    log.record(
        _record(
            action="run",
            check_code="vulnerable",
            outcome="completed",
            approval={
                "module_path": "auxiliary/scanner/http/hikvision_probe",
                "module_hash": "a" * 64,
                "target": "192.0.2.10",
                "operator": "alice",
                "impact_preview_ack": True,
                "second_confirmation": True,
                "token": CANARY,
            },
        )
    )
    entry = log.entries()[0]
    assert entry.action == "run"
    assert entry.approval is not None
    assert entry.approval["impact_preview_ack"] is True
    assert entry.approval["second_confirmation"] is True
    assert CANARY not in json.dumps(entry.to_dict())
    assert entry.approval["token"] == "[REDACTED]"


def test_invalid_action_is_rejected() -> None:
    with pytest.raises(MsfAuditError):
        _record(action="execute")


def test_run_requires_operator() -> None:
    with pytest.raises(MsfAuditError):
        _record(action="run", operator="")


def test_required_fields_are_enforced() -> None:
    with pytest.raises(MsfAuditError):
        _record(run_id="")
    with pytest.raises(MsfAuditError):
        _record(module_hash="")
    with pytest.raises(MsfAuditError):
        _record(target="  ")


def test_malformed_line_raises_instead_of_being_skipped(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    path.write_text('{"run_id": "x"}\nnot json\n', encoding="utf-8")
    with pytest.raises(MsfAuditError):
        MsfAuditLog(path).entries()


def test_from_dict_reports_missing_fields() -> None:
    with pytest.raises(MsfAuditError):
        MsfAuditRecord.from_dict({"run_id": "x"})
