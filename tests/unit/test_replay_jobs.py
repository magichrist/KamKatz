"""Code-only tests for persisted replay jobs and audit records."""

from __future__ import annotations

import os

import pytest

from kamkatz.app.audit import AuditLog
from kamkatz.network.replay.jobs import ReplayJobStore, record_replay_audit
from kamkatz.network.replay.models import (
    ReplayJob,
    ReplayJobError,
    ReplayMetrics,
    ReplayMode,
    ReplayState,
)


def _job(**overrides) -> ReplayJob:
    values = {
        "job_id": "replay-20260101T000000Z-abcdef12",
        "mode": ReplayMode.RAW_NETWORK,
        "source_capture_hash": "a" * 64,
        "state": ReplayState.READY_FOR_OPERATOR_CONFIRMATION,
        "profile_id": "lab-01",
        "params": {"capture_path": "capture.pcapng", "interface": "en7"},
        "operator": "alice",
    }
    values.update(overrides)
    return ReplayJob(**values)


def test_create_get_list_roundtrip(tmp_path):
    store = ReplayJobStore(tmp_path)
    job = store.create(_job())
    assert store.get(job.job_id) == job
    assert [item.job_id for item in store.list()] == [job.job_id]


def test_duplicate_job_is_refused(tmp_path):
    store = ReplayJobStore(tmp_path)
    store.create(_job())
    with pytest.raises(ReplayJobError):
        store.create(_job())


def test_missing_job_is_an_explicit_error(tmp_path):
    with pytest.raises(ReplayJobError):
        ReplayJobStore(tmp_path).get("replay-20260101T000000Z-00000000")


def test_invalid_job_id_cannot_escape_the_store(tmp_path):
    with pytest.raises(ReplayJobError):
        ReplayJobStore(tmp_path).path_for("../../etc/passwd")


@pytest.mark.skipif(os.name != "posix", reason="file modes are POSIX-only")
def test_job_records_are_private(tmp_path):
    store = ReplayJobStore(tmp_path)
    path = store.save(_job())
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700


def test_transitions_are_validated_and_recorded(tmp_path):
    store = ReplayJobStore(tmp_path)
    store.create(_job())
    running = store.transition(
        "replay-20260101T000000Z-abcdef12", ReplayState.RUNNING, note="confirmed"
    )
    assert running.state is ReplayState.RUNNING
    assert running.started_at is not None
    assert [entry.state for entry in running.history] == [
        ReplayState.READY_FOR_OPERATOR_CONFIRMATION,
        ReplayState.RUNNING,
    ]
    finished = store.transition(
        running.job_id,
        ReplayState.STOPPED_BY_BUDGET,
        note="packet budget",
        metrics=ReplayMetrics(attempted=2, transmitted=2),
        errors=("budget reached",),
    )
    assert finished.state is ReplayState.STOPPED_BY_BUDGET
    assert finished.metrics.transmitted == 2
    assert finished.errors == ("budget reached",)
    assert finished.ended_at is not None
    with pytest.raises(ReplayJobError):
        store.transition(finished.job_id, ReplayState.RUNNING, note="reopen")


def test_illegal_transition_is_refused(tmp_path):
    store = ReplayJobStore(tmp_path)
    store.create(_job())
    with pytest.raises(ReplayJobError):
        store.transition(
            "replay-20260101T000000Z-abcdef12", ReplayState.RECEIVER_OBSERVED
        )


def test_audit_records_full_replay_context():
    audit = AuditLog()
    job = _job(state=ReplayState.RUNNING, started_at="2026-01-01T00:00:01Z")
    event = record_replay_audit(
        audit,
        job=job,
        action="transmit",
        outcome="budget stop",
        target="lab-01",
        interface="en7",
        parameters={"packets": 2},
    )
    assert event is not None
    assert event.run_id == job.job_id
    assert event.operator == "alice"
    assert event.profile == "lab-01"
    assert event.action_class == "external-network"
    metadata = dict(event.metadata)
    assert metadata["capture_sha256"] == "a" * 64
    assert metadata["profile"] == "lab-01"
    assert metadata["interface"] == "en7"
    assert metadata["parameters"]["packets"] == 2
    assert metadata["operator"] == "alice"
    assert metadata["started_at"] == "2026-01-01T00:00:01Z"
    assert metadata["outcome"] == "budget stop"
    assert audit.verify() is True


def test_audit_action_class_depends_on_replay_mode():
    audit = AuditLog()
    offline = _job(mode=ReplayMode.OFFLINE, state=ReplayState.RUNNING)
    event = record_replay_audit(audit, job=offline, action="analyze", outcome="done")
    assert event is not None
    assert event.action_class == "passive"


def test_audit_is_optional():
    assert record_replay_audit(None, job=_job(), action="x", outcome="y") is None
