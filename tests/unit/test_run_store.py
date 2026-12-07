"""Unit tests for kamkatz.storage.database (immutable run records).

Code behavior only: temporary directories, no network, no subprocesses.
"""

from __future__ import annotations

import os
import stat
from dataclasses import FrozenInstanceError

import pytest

from kamkatz.storage.database import (
    RUN_SCHEMA_VERSION,
    RunConflictError,
    RunImmutableError,
    RunRecord,
    RunResult,
    RunStore,
    RunStoreIntegrityError,
    RunValidationError,
)


def _store(tmp_path) -> RunStore:
    return RunStore(tmp_path / "runs")


def _record(run_id: str = "run-1", **kwargs) -> RunRecord:
    kwargs.setdefault("started_at", "2026-01-01T00:00:00Z")
    return RunRecord(run_id=run_id, **kwargs)


def test_create_get_and_list(tmp_path) -> None:
    store = _store(tmp_path)
    record = store.create(_record("run-1"))
    assert store.get("run-1") is record
    assert store.get("missing") is None
    assert [item.run_id for item in store.list_runs()] == ["run-1"]
    assert len(store) == 1


def test_create_rejects_duplicate_id(tmp_path) -> None:
    store = _store(tmp_path)
    store.create(_record())
    with pytest.raises(RunConflictError):
        store.create(_record())


def test_finalize_freezes_the_record(tmp_path) -> None:
    store = _store(tmp_path)
    store.create(_record())
    finalized = store.finalize(
        "run-1",
        RunResult(
            status="completed",
            findings_summary={"total": 2},
            evidence_ids=("ev-1",),
            finished_at="2026-01-01T00:05:00Z",
        ),
    )
    assert finalized.status == "completed"
    assert finalized.finished_at == "2026-01-01T00:05:00Z"
    assert finalized.findings_summary == {"total": 2}
    assert finalized.evidence_ids == ("ev-1",)
    assert store.is_finalized("run-1")
    with pytest.raises(RunImmutableError):
        store.finalize("run-1", {"status": "failed"})


def test_finalize_merges_evidence_ids(tmp_path) -> None:
    store = _store(tmp_path)
    store.create(_record(evidence_ids=("ev-1",)))
    finalized = store.finalize(
        "run-1", {"status": "partial", "evidence_ids": ["ev-2", "ev-1"]}
    )
    assert finalized.evidence_ids == ("ev-1", "ev-2")


def test_finalize_rejects_running_and_unknown(tmp_path) -> None:
    store = _store(tmp_path)
    store.create(_record())
    with pytest.raises(RunValidationError):
        store.finalize("run-1", {"status": "running"})
    with pytest.raises(RunValidationError):
        store.finalize("missing", {"status": "completed"})


def test_record_is_frozen() -> None:
    record = _record()
    with pytest.raises(FrozenInstanceError):
        record.status = "failed"  # type: ignore[misc]


def test_invalid_records_are_rejected() -> None:
    with pytest.raises(RunValidationError):
        RunRecord(run_id="run-1", status="bogus")
    with pytest.raises(RunValidationError):
        # a terminal status requires finished_at
        RunRecord(run_id="run-1", status="completed")
    with pytest.raises(RunValidationError):
        RunRecord(run_id="../escape")
    with pytest.raises(RunValidationError):
        RunRecord(run_id="run-1", config_hash="not-a-hash")


def test_to_dict_from_dict_roundtrip() -> None:
    record = RunRecord(
        run_id="run-1",
        started_at="2026-01-01T00:00:00Z",
        findings_summary={"nested": {"a": [1, 2]}},
        probe_ids=("p-1", "p-2"),
    )
    data = record.to_dict()
    assert data["schema_version"] == RUN_SCHEMA_VERSION
    assert RunRecord.from_dict(data) == record
    with pytest.raises(RunValidationError):
        RunRecord.from_dict({**data, "schema_version": "9.9"})
    with pytest.raises(RunValidationError):
        RunRecord.from_dict({"schema_version": RUN_SCHEMA_VERSION})


def test_persists_across_store_instances(tmp_path) -> None:
    store = _store(tmp_path)
    store.create(_record())
    store.finalize("run-1", {"status": "completed"})
    reopened = _store(tmp_path)
    assert reopened.get("run-1").status == "completed"
    assert reopened.is_finalized("run-1")


def test_journal_is_append_only(tmp_path) -> None:
    store = _store(tmp_path)
    store.create(_record())
    before = store.journal_path.read_text(encoding="utf-8").splitlines()
    store.finalize("run-1", {"status": "completed"})
    after = store.journal_path.read_text(encoding="utf-8").splitlines()
    assert after[: len(before)] == before
    assert len(after) == 2


def test_permissions_are_private(tmp_path) -> None:
    if os.name != "posix":
        pytest.skip("POSIX permissions only")
    store = _store(tmp_path)
    store.create(_record())
    assert stat.S_IMODE(store.root.stat().st_mode) == 0o700
    assert stat.S_IMODE(store.runs_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(store.journal_path.stat().st_mode) == 0o600
    assert stat.S_IMODE((store.runs_dir / "run-1.json").stat().st_mode) == 0o600


def test_diff_is_deterministic(tmp_path) -> None:
    store = _store(tmp_path)
    store.create(
        _record("run-1", probe_ids=("p-1",), evidence_ids=("ev-1",), label="first")
    )
    store.finalize(
        "run-1",
        {
            "status": "completed",
            "findings_summary": {"stats": {"hosts": 1}},
            "evidence_ids": ["ev-2"],
        },
    )
    store.create(_record("run-2", probe_ids=("p-2",), evidence_ids=("ev-1",)))
    store.finalize(
        "run-2", {"status": "partial", "findings_summary": {"stats": {"hosts": 2}}}
    )
    diff = store.diff("run-1", "run-2")
    assert diff.status == ("completed", "partial")
    assert diff.probe_added == ("p-2",)
    assert diff.probe_removed == ("p-1",)
    assert diff.evidence_added == ()
    assert diff.evidence_removed == ("ev-2",)
    assert any(path == "stats.hosts" for path, _a, _b in diff.findings_changes)
    assert any(path == "label" for path, _a, _b in diff.metadata_changes)
    assert diff.changed
    assert diff.to_dict() == store.diff("run-1", "run-2").to_dict()
    with pytest.raises(RunValidationError):
        store.diff("run-1", "missing")


def test_corrupt_journal_is_an_integrity_error(tmp_path) -> None:
    store = _store(tmp_path)
    store.create(_record())
    with open(store.journal_path, "a", encoding="utf-8") as handle:
        handle.write("{not json\n")
    with pytest.raises(RunStoreIntegrityError):
        _store(tmp_path)
