"""Unit tests for the declared execution policy.

Nothing here runs an artifact: the policy layer only answers whether a fully
reviewed, lab-tested artifact could ever be executed, and the preview renders
the command without building a process.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from kamkatz.poc.execution_policy import (
    EXECUTION_IMPLEMENTED,
    Approval,
    ExecutionPolicy,
    execution_preview,
    is_execution_allowed,
)

SHA = "a" * 64


def _artifact(**overrides):
    artifact = {
        "artifact_id": "poc-0001",
        "kind": "poc",
        "source": {"sha256": SHA, "uri": "local:/tmp/poc.py"},
        "execution": {
            "language": "python",
            "requires_network": True,
            "destinations": ["10.0.0.5:80"],
        },
        "trust": {
            "status": "declarative-safe-candidate",
            "reviewed_by": "alice",
            "reviewed_at": "2026-01-02T10:00:00Z",
            "static_analysis": "passed",
            "lab_test": "passed",
            "sandbox_required": True,
        },
    }
    artifact.update(overrides)
    return artifact


def _policy(**overrides) -> ExecutionPolicy:
    data = ExecutionPolicy.strict(
        allowed_runtimes=("python",), allowed_destinations=("10.0.0.5:80",)
    ).to_dict()
    data.update(overrides)
    data["allowed_runtimes"] = tuple(data["allowed_runtimes"])
    data["allowed_destinations"] = tuple(data["allowed_destinations"])
    return ExecutionPolicy(**data)


def _approval(**overrides) -> Approval:
    approval = Approval(
        artifact_id="poc-0001",
        operator="alice",
        approved=True,
        artifact_hash=SHA,
    )
    return Approval(**{**approval.to_dict(), **overrides})


def test_execution_is_not_implemented_in_this_phase() -> None:
    assert EXECUTION_IMPLEMENTED is False


def test_fully_reviewed_artifact_with_approval_is_allowed() -> None:
    allowed, reason = is_execution_allowed(_artifact(), _policy(), _approval())
    assert allowed is True, reason
    assert "alice" in reason


@pytest.mark.parametrize(
    "status",
    ["untrusted-executable", "review-required", "blocked", "deprecated", "unknown"],
)
def test_unreviewed_artifact_is_never_allowed(status: str) -> None:
    artifact = _artifact()
    artifact["trust"]["status"] = status
    allowed, reason = is_execution_allowed(artifact, _policy(), _approval())
    assert allowed is False
    assert "trust status" in reason


def test_missing_trust_record_is_never_allowed() -> None:
    artifact = _artifact()
    del artifact["trust"]
    allowed, _ = is_execution_allowed(artifact, _policy(), _approval())
    assert allowed is False


def test_missing_approval_denies() -> None:
    allowed, reason = is_execution_allowed(_artifact(), _policy(), None)
    assert allowed is False
    assert "approval" in reason


def test_approval_must_name_the_artifact() -> None:
    allowed, reason = is_execution_allowed(
        _artifact(), _policy(), _approval(artifact_id="poc-0002")
    )
    assert allowed is False
    assert "does not name" in reason


def test_approval_hash_must_match() -> None:
    allowed, reason = is_execution_allowed(
        _artifact(), _policy(), _approval(artifact_hash="b" * 64)
    )
    assert allowed is False
    assert "hash" in reason


def test_approval_needs_an_operator() -> None:
    allowed, _ = is_execution_allowed(_artifact(), _policy(), _approval(operator=""))
    assert allowed is False


def test_lab_test_must_pass() -> None:
    artifact = _artifact()
    artifact["trust"]["lab_test"] = "pending"
    allowed, reason = is_execution_allowed(artifact, _policy(), _approval())
    assert allowed is False
    assert "lab test" in reason


def test_static_analysis_must_pass() -> None:
    artifact = _artifact()
    artifact["trust"]["static_analysis"] = "pending"
    allowed, reason = is_execution_allowed(artifact, _policy(), _approval())
    assert allowed is False
    assert "static analysis" in reason


def test_reviewer_and_timestamp_are_required() -> None:
    artifact = _artifact()
    artifact["trust"]["reviewed_by"] = None
    assert is_execution_allowed(artifact, _policy(), _approval())[0] is False

    artifact = _artifact()
    artifact["trust"]["reviewed_at"] = None
    assert is_execution_allowed(artifact, _policy(), _approval())[0] is False


def test_default_policy_approves_nothing() -> None:
    allowed, reason = is_execution_allowed(_artifact(), ExecutionPolicy(), _approval())
    assert allowed is False
    assert "operator approval" in reason or "runtimes" in reason


def test_policy_cannot_disable_the_sandbox() -> None:
    allowed, reason = is_execution_allowed(
        _artifact(), _policy(sandbox_required=False), _approval()
    )
    assert allowed is False
    assert "sandbox" in reason


def test_policy_cannot_make_the_filesystem_writable() -> None:
    allowed, reason = is_execution_allowed(
        _artifact(), _policy(read_only_filesystem=False), _approval()
    )
    assert allowed is False
    assert "read-only" in reason


def test_policy_cannot_enable_default_egress() -> None:
    allowed, reason = is_execution_allowed(
        _artifact(), _policy(no_default_internet_egress=False), _approval()
    )
    assert allowed is False
    assert "egress" in reason


def test_policy_must_have_complete_limits() -> None:
    allowed, reason = is_execution_allowed(
        _artifact(), _policy(memory_mb=0), _approval()
    )
    assert allowed is False
    assert "limits" in reason


def test_runtime_must_be_allowlisted() -> None:
    allowed, reason = is_execution_allowed(
        _artifact(), _policy(allowed_runtimes=("ruby",)), _approval()
    )
    assert allowed is False
    assert "runtime" in reason


def test_destination_must_be_allowlisted() -> None:
    allowed, reason = is_execution_allowed(
        _artifact(), _policy(allowed_destinations=("10.0.0.6:80",)), _approval()
    )
    assert allowed is False
    assert "destination" in reason


def test_network_artifact_without_destinations_is_denied() -> None:
    artifact = _artifact()
    artifact["execution"]["destinations"] = []
    allowed, reason = is_execution_allowed(artifact, _policy(), _approval())
    assert allowed is False
    assert "destination" in reason


def test_wildcard_destination_allowlist() -> None:
    artifact = _artifact()
    artifact["execution"]["destinations"] = ["10.0.0.7:80"]
    allowed, _ = is_execution_allowed(
        artifact, _policy(allowed_destinations=("10.0.0.*",)), _approval()
    )
    assert allowed is True


def test_duck_typed_artifact_objects_are_supported() -> None:
    from types import SimpleNamespace

    artifact = SimpleNamespace(
        artifact_id="poc-0001",
        kind="poc",
        source=SimpleNamespace(sha256=SHA),
        execution=SimpleNamespace(
            language="python", requires_network=False, destinations=[]
        ),
        trust=SimpleNamespace(
            status="declarative-safe-candidate",
            reviewed_by="alice",
            reviewed_at="2026-01-02",
            static_analysis="passed",
            lab_test="passed",
            sandbox_required=True,
        ),
    )
    allowed, reason = is_execution_allowed(artifact, _policy(), _approval())
    assert allowed is True, reason


def test_approval_mapping_is_supported() -> None:
    allowed, _ = is_execution_allowed(
        _artifact(),
        _policy(),
        {"artifact_id": "poc-0001", "operator": "alice", "approved": True},
    )
    assert allowed is True


def test_preview_is_rendered_but_never_executed(tmp_path: Path) -> None:
    artifact = _artifact()
    artifact["execution"]["entrypoint"] = "poc.py --check"
    preview = execution_preview(artifact, _policy())

    assert "EXECUTION PREVIEW" in preview
    assert "nothing is executed" in preview
    assert "python poc.py --check" in preview
    assert "read-only" in preview
    assert "no default egress" in preview
    assert list(tmp_path.iterdir()) == []


def test_preview_shows_invalid_policy_fields() -> None:
    preview = execution_preview(_artifact(), ExecutionPolicy())
    assert "NOT REQUIRED (invalid)" not in preview  # sandbox_required still defaults to True
    assert "approval: NOT CONFIGURED" in preview
    assert "limits: cpu=0s memory=0MB pids=0 time=0.0s" in preview


def test_policy_from_dict_round_trips() -> None:
    policy = _policy()
    assert ExecutionPolicy.from_dict(policy.to_dict()) == policy
