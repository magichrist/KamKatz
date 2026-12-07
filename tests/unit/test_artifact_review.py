"""Unit tests for the external artifact review gate.

Code only: every test builds records in a temporary directory; no documentation
is read and no external artifact is executed.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from kamkatz.app.artifact_review import (
    APPROVED,
    NEEDS_MORE_REVIEW,
    REJECTED,
    REVIEW_SCHEMA_VERSION,
    ArtifactReviewError,
    ReviewQueue,
    ReviewRecord,
    is_released,
)

SHA = "a" * 64


def _record(**overrides) -> ReviewRecord:
    values: dict = {
        "artifact_id": "msf-hikvision-probe",
        "kind": "metasploit_module",
        "source": "local:metasploit/modules/auxiliary/scanner/http/hikvision_probe",
        "sha256": SHA,
        "sandbox_required": True,
    }
    values.update(overrides)
    return ReviewRecord(**values)


# -------------------------------------------------------------------- records
def test_record_is_queued_as_needs_more_review() -> None:
    record = _record()
    assert record.decision == NEEDS_MORE_REVIEW
    assert record.reviewer == ""
    assert record.reviewed_at == ""
    assert record.sandbox_required is True
    assert record.lab_tested is False


def test_unknown_decision_fails_closed() -> None:
    record = _record(decision="auto-approved")
    assert record.decision == NEEDS_MORE_REVIEW


def test_approved_record_requires_a_reviewer() -> None:
    with pytest.raises(ArtifactReviewError):
        _record(decision=APPROVED)


def test_invalid_sha256_is_rejected() -> None:
    with pytest.raises(ArtifactReviewError):
        _record(sha256="not-a-digest")
    with pytest.raises(ArtifactReviewError):
        _record(sha256="")


def test_empty_identity_fields_are_rejected() -> None:
    with pytest.raises(ArtifactReviewError):
        _record(artifact_id="  ")
    with pytest.raises(ArtifactReviewError):
        _record(kind="")
    with pytest.raises(ArtifactReviewError):
        _record(source="")


def test_record_round_trips_through_dict() -> None:
    record = _record(notes="imported from a local mirror", lab_tested=True)
    assert ReviewRecord.from_dict(record.to_dict()) == record


# ---------------------------------------------------------------------- queue
def test_add_queues_and_persists(tmp_path: Path) -> None:
    path = tmp_path / "queue.json"
    queue = ReviewQueue(path)
    added = queue.add(_record())
    assert added.decision == NEEDS_MORE_REVIEW
    assert queue.pending() == [added]

    reloaded = ReviewQueue(path)
    assert reloaded.records() == [added]
    assert reloaded.get(added.artifact_id) == added


def test_queue_document_is_private_and_versioned(tmp_path: Path) -> None:
    path = tmp_path / "queue.json"
    ReviewQueue(path).add(_record())
    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["schema_version"] == REVIEW_SCHEMA_VERSION
    assert len(document["records"]) == 1
    if os.name == "posix":
        assert path.stat().st_mode & 0o777 == 0o600


def test_duplicate_artifact_is_rejected(tmp_path: Path) -> None:
    queue = ReviewQueue(tmp_path / "queue.json")
    queue.add(_record())
    with pytest.raises(ArtifactReviewError):
        queue.add(_record())


def test_approve_moves_the_record_out_of_pending(tmp_path: Path) -> None:
    queue = ReviewQueue(tmp_path / "queue.json")
    queue.add(_record())
    approved = queue.approve("msf-hikvision-probe", "alice", notes="reviewed the module")
    assert approved.decision == APPROVED
    assert approved.reviewer == "alice"
    assert approved.reviewed_at
    assert approved.notes == "reviewed the module"
    assert queue.pending() == []


def test_approve_requires_a_named_reviewer(tmp_path: Path) -> None:
    queue = ReviewQueue(tmp_path / "queue.json")
    queue.add(_record())
    with pytest.raises(ArtifactReviewError):
        queue.approve("msf-hikvision-probe", "  ")


def test_approve_unknown_artifact_fails(tmp_path: Path) -> None:
    with pytest.raises(ArtifactReviewError):
        ReviewQueue(tmp_path / "queue.json").approve("missing", "alice")


def test_reject_records_the_reason(tmp_path: Path) -> None:
    queue = ReviewQueue(tmp_path / "queue.json")
    queue.add(_record())
    rejected = queue.reject("msf-hikvision-probe", "module performs a destructive write")
    assert rejected.decision == REJECTED
    assert "destructive write" in rejected.notes
    assert rejected.reviewed_at
    assert queue.pending() == []


def test_reject_requires_a_reason(tmp_path: Path) -> None:
    queue = ReviewQueue(tmp_path / "queue.json")
    queue.add(_record())
    with pytest.raises(ArtifactReviewError):
        queue.reject("msf-hikvision-probe", "  ")


def test_decisions_survive_a_reload(tmp_path: Path) -> None:
    path = tmp_path / "queue.json"
    queue = ReviewQueue(path)
    queue.add(_record(artifact_id="one"))
    queue.add(_record(artifact_id="two"))
    queue.approve("one", "alice")
    queue.reject("two", "not applicable")

    reloaded = ReviewQueue(path)
    assert reloaded.get("one") is not None and reloaded.get("one").decision == APPROVED
    assert reloaded.get("two") is not None and reloaded.get("two").decision == REJECTED
    assert [record.artifact_id for record in reloaded.records()] == ["one", "two"]


def test_unsupported_schema_version_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "queue.json"
    path.write_text(
        json.dumps({"schema_version": 99, "records": []}), encoding="utf-8"
    )
    with pytest.raises(ArtifactReviewError):
        ReviewQueue(path)


def test_malformed_records_are_skipped_not_trusted(tmp_path: Path) -> None:
    path = tmp_path / "queue.json"
    valid = _record().to_dict()
    path.write_text(
        json.dumps(
            {
                "schema_version": REVIEW_SCHEMA_VERSION,
                "records": [
                    valid,
                    {"artifact_id": "broken", "sha256": "nope"},
                    "not-a-record",
                ],
            }
        ),
        encoding="utf-8",
    )
    queue = ReviewQueue(path)
    assert [record.artifact_id for record in queue.records()] == ["msf-hikvision-probe"]


# ------------------------------------------------------------------- release
def test_release_requires_an_approved_review() -> None:
    reviewed = _record(decision=NEEDS_MORE_REVIEW, lab_tested=True)
    assert not is_released(reviewed)


def test_release_requires_a_lab_test_when_the_sandbox_is_required() -> None:
    approved = _record(decision=APPROVED, reviewer="alice", sandbox_required=True, lab_tested=False)
    assert not is_released(approved)
    tested = _record(decision=APPROVED, reviewer="alice", sandbox_required=True, lab_tested=True)
    assert is_released(tested)


def test_declarative_artifact_is_released_after_approval() -> None:
    approved = _record(
        decision=APPROVED, reviewer="alice", sandbox_required=False, lab_tested=False
    )
    assert is_released(approved)


def test_rejected_artifact_is_never_released() -> None:
    rejected = _record(decision=REJECTED, sandbox_required=False, lab_tested=True)
    assert not is_released(rejected)


def test_is_released_rejects_non_records() -> None:
    with pytest.raises(TypeError):
        is_released("msf-hikvision-probe")  # type: ignore[arg-type]
