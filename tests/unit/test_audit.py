"""Code-only tests for immutable audit events, redaction and the hash chain."""

from __future__ import annotations

import json
from dataclasses import FrozenInstanceError
from types import MappingProxyType

import pytest

from kamkatz.app.audit import (
    GENESIS_HASH,
    AuditChainError,
    AuditDecision,
    AuditEvent,
    AuditLog,
    AuditValidationError,
)
from kamkatz.evidence import REDACTED, Redactor
from kamkatz.scope.models import ActionClass

CANARY = "canary-AUDIT-SECRET-77"
STAMP = "2030-01-01T00:00:00.000000Z"


def _event(**overrides: object) -> AuditEvent:
    values: dict[str, object] = {
        "run_id": "run-1",
        "sequence": 1,
        "timestamp": STAMP,
        "operator": "alice",
        "scope_id": "lab-01",
        "profile": "safe",
        "action_class": ActionClass.SAFE_READ_ONLY,
        "target": "192.0.2.10",
        "decision": AuditDecision.ALLOW,
        "reason": "scope allows safe read-only probes",
        "metadata": {"probe": "onvif-info", "detail": "ok"},
    }
    values.update(overrides)
    return AuditEvent(**values)  # type: ignore[arg-type]


def test_event_is_immutable_and_metadata_is_read_only() -> None:
    event = _event()
    with pytest.raises(FrozenInstanceError):
        event.reason = "changed"  # type: ignore[misc]
    assert isinstance(event.metadata, MappingProxyType)
    with pytest.raises(TypeError):
        event.metadata["probe"] = "changed"  # type: ignore[index]
    assert event.to_dict()["action_class"] == "safe-read-only"
    assert event.to_dict()["decision"] == "allow"


def test_event_redacts_canaries_in_metadata_at_construction() -> None:
    source = {"password": CANARY, "note": f"value={CANARY}"}
    event = _event(metadata=source)
    assert CANARY not in repr(event)
    assert event.metadata["password"] == REDACTED
    # Structural redaction happens at construction; canaries registered later
    # are applied on serialization.
    assert event.metadata["note"] == f"value={CANARY}"
    assert source["password"] == CANARY
    assert CANARY not in json.dumps(event.to_dict(Redactor([CANARY])))


def test_event_validates_its_fields() -> None:
    with pytest.raises(AuditValidationError, match="sequence"):
        _event(sequence=0)
    with pytest.raises(AuditValidationError, match="action_class"):
        _event(action_class="guess-everything")
    with pytest.raises(AuditValidationError, match="decision"):
        _event(decision="maybe")
    with pytest.raises(AuditValidationError, match="operator"):
        _event(operator=None)
    with pytest.raises(AuditValidationError, match="metadata"):
        _event(metadata=[CANARY])


def test_record_assigns_sequences_and_stores_immutable_copies() -> None:
    log = AuditLog()
    first = log.record(
        run_id="run-1",
        timestamp=STAMP,
        operator="alice",
        scope_id="lab-01",
        profile="safe",
        action_class=ActionClass.SAFE_READ_ONLY,
        target="192.0.2.10",
        decision=AuditDecision.DENY,
        reason="out of scope",
        metadata={"probe": "tcp"},
    )
    second = log.record(run_id="run-1", timestamp=STAMP)
    assert [event.sequence for event in log.events] == [1, 2]
    assert first.decision == "deny"
    assert first is not log.events[0]
    assert second.sequence == log.next_sequence - 1
    assert len(log) == 2
    assert list(log) == list(log.events)


def test_append_rejects_non_events_and_sequence_gaps() -> None:
    log = AuditLog()
    with pytest.raises(AuditValidationError):
        log.append({"run_id": "run-1"})  # type: ignore[arg-type]
    with pytest.raises(AuditChainError, match="expected sequence 1"):
        log.append(_event(sequence=2))


def test_jsonl_export_is_deterministic_and_chained() -> None:
    def build() -> AuditLog:
        log = AuditLog()
        log.record(
            run_id="run-1",
            timestamp=STAMP,
            operator="alice",
            profile="safe",
            action_class=ActionClass.PASSIVE,
            target="192.0.2.10",
            reason="parsed supplied data",
        )
        log.record(
            run_id="run-1",
            timestamp=STAMP,
            decision=AuditDecision.DENY,
            reason="blocked",
            metadata={"attempt": 1},
        )
        return log

    first = build().export_jsonl()
    second = build().export_jsonl()
    assert first == second
    lines = [json.loads(line) for line in first.splitlines()]
    assert len(lines) == 2
    assert lines[0]["prev_hash"] == GENESIS_HASH
    assert lines[1]["prev_hash"] == lines[0]["hash"]
    assert all(len(line["hash"]) == 64 for line in lines)
    assert build().verify() is True


def test_load_jsonl_round_trip_and_tamper_detection() -> None:
    log = AuditLog()
    log.record(run_id="run-1", timestamp=STAMP, operator="alice", reason="first")
    log.record(run_id="run-1", timestamp=STAMP, decision=AuditDecision.SKIP, reason="skipped")
    exported = log.export_jsonl()
    restored = AuditLog.load_jsonl(exported)
    assert restored.export_jsonl() == exported
    assert restored.verify() is True
    assert AuditLog.verify_jsonl(exported) is True

    records = [json.loads(line) for line in exported.splitlines()]
    records[1]["reason"] = "tampered"
    tampered = "".join(f"{json.dumps(record, sort_keys=True)}\n" for record in records)
    assert AuditLog.verify_jsonl(tampered) is False
    with pytest.raises(AuditChainError, match="hash mismatch"):
        AuditLog.load_jsonl(tampered)

    broken = records[0]["hash"] + "0"
    records[0]["hash"] = broken
    with pytest.raises(AuditChainError):
        AuditLog.load_jsonl("".join(f"{json.dumps(r, sort_keys=True)}\n" for r in records))


def test_serials_are_rejected() -> None:
    with pytest.raises(AuditChainError):
        AuditLog.load_jsonl("not json\n")
    with pytest.raises(AuditValidationError):
        AuditLog.load_jsonl(None)  # type: ignore[arg-type]
    assert AuditLog().verify() is True


def test_secrets_registered_after_recording_still_cannot_leak() -> None:
    log = AuditLog()
    log.record(
        run_id="run-1",
        timestamp=STAMP,
        target=f"http://admin:{CANARY}@192.0.2.10/?token={CANARY}",
        reason=f"used {CANARY}",
        metadata={"authorization": f"Basic {CANARY}", "note": CANARY},
    )
    log.add_secret(CANARY)
    exported = log.export_jsonl()
    assert CANARY not in exported
    assert exported.count(REDACTED) >= 4
    assert log.verify() is True
    assert "192.0.2.10" in exported


def test_empty_log_exports_empty_jsonl() -> None:
    assert AuditLog().export_jsonl() == ""
