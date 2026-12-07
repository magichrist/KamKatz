"""Unit tests for trust classification, quarantine and the execution gate."""

from __future__ import annotations

from kamkatz.poc.metadata import ArtifactKind, PoCArtifact, TrustMetadata, TrustStatus
from kamkatz.poc.sandbox_policy import SandboxPolicy
from kamkatz.poc.static_inspection import InspectionReport
from kamkatz.poc.trust import (
    classify_trust,
    eligible_for_execution,
    is_quarantined,
    quarantine,
)


def _artifact(
    kind: ArtifactKind = ArtifactKind.POC,
    language: str = "python",
    status: TrustStatus | None = None,
) -> PoCArtifact:
    artifact = PoCArtifact(
        artifact_id="fixture",
        kind=kind,
        execution=_execution(language),
        trust=TrustMetadata(),
    )
    if status is not None:
        artifact.trust.status = status
    return artifact


def _execution(language: str):
    from kamkatz.poc.metadata import ExecutionMetadata

    return ExecutionMetadata(language=language)


def _report(language: str = "python", **kwargs) -> InspectionReport:
    return InspectionReport(language=language, **kwargs)


# ----------------------------------------------------------------- classification
def test_executable_content_defaults_to_untrusted() -> None:
    artifact = _artifact(language="python")
    assert classify_trust(artifact, _report()) is TrustStatus.UNTRUSTED_EXECUTABLE


def test_unknown_language_fails_closed_to_untrusted() -> None:
    artifact = _artifact(language="unknown")
    assert classify_trust(artifact, _report(language="unknown")) is TrustStatus.UNTRUSTED_EXECUTABLE


def test_data_only_yaml_template_is_a_safe_candidate() -> None:
    artifact = _artifact(kind=ArtifactKind.KAMKATZ_TEMPLATE, language="yaml")
    assert (
        classify_trust(artifact, _report(language="yaml"))
        is TrustStatus.DECLARATIVE_SAFE_CANDIDATE
    )


def test_intrusive_template_is_review_required() -> None:
    artifact = _artifact(kind=ArtifactKind.KAMKATZ_TEMPLATE, language="yaml")
    report = _report(language="yaml", dangerous_calls=["template tag: intrusive"])
    assert classify_trust(artifact, report) is TrustStatus.REVIEW_REQUIRED


def test_template_with_code_block_is_not_a_safe_candidate() -> None:
    artifact = _artifact(kind=ArtifactKind.NUCLEI_TEMPLATE, language="yaml")
    report = _report(language="yaml", subprocess_calls=["template code block"])
    assert classify_trust(artifact, report) is TrustStatus.REVIEW_REQUIRED


def test_markdown_is_review_required() -> None:
    artifact = _artifact(language="markdown")
    assert classify_trust(artifact, _report(language="markdown")) is TrustStatus.REVIEW_REQUIRED


def test_destructive_plus_persistence_is_blocked() -> None:
    artifact = _artifact(language="shell")
    report = _report(
        language="shell",
        destructive_operations=["recursive delete"],
        persistence_hints=["crontab"],
    )
    assert classify_trust(artifact, report) is TrustStatus.BLOCKED


def test_high_risk_is_blocked() -> None:
    artifact = _artifact(language="shell")
    assert classify_trust(artifact, _report(language="shell", risk_score=95)) is TrustStatus.BLOCKED


def test_human_set_sticky_statuses_are_never_downgraded() -> None:
    for status in (TrustStatus.BLOCKED, TrustStatus.DEPRECATED):
        artifact = _artifact(language="python", status=status)
        assert classify_trust(artifact, _report()) is status


# --------------------------------------------------------------------- quarantine
def test_quarantine_marks_untrusted_and_sandboxed() -> None:
    artifact = _artifact(language="markdown", status=TrustStatus.REVIEW_REQUIRED)
    returned = quarantine(artifact)
    assert returned is artifact
    assert artifact.trust.status is TrustStatus.UNTRUSTED_EXECUTABLE
    assert artifact.trust.sandbox_required is True
    assert is_quarantined(artifact) is True


def test_quarantine_keeps_a_human_block() -> None:
    artifact = _artifact(language="shell", status=TrustStatus.BLOCKED)
    quarantine(artifact)
    assert artifact.trust.status is TrustStatus.BLOCKED
    assert is_quarantined(artifact) is True


def test_safe_candidate_is_not_quarantined() -> None:
    artifact = _artifact(kind=ArtifactKind.KAMKATZ_TEMPLATE, language="yaml")
    artifact.trust.status = TrustStatus.DECLARATIVE_SAFE_CANDIDATE
    assert is_quarantined(artifact) is False


# ------------------------------------------------------------------ execution gate
def _reviewed_artifact() -> PoCArtifact:
    artifact = _artifact(kind=ArtifactKind.KAMKATZ_TEMPLATE, language="yaml")
    artifact.trust = TrustMetadata(
        status=TrustStatus.DECLARATIVE_SAFE_CANDIDATE,
        reviewed_by="alice",
        reviewed_at="2026-01-01T00:00:00+00:00",
        static_analysis="passed",
        lab_test="passed",
        sandbox_required=True,
    )
    artifact.execution.destinations = ["http://10.0.0.5:80"]
    artifact.execution.requires_network = True
    return artifact


def _policy(**kwargs) -> SandboxPolicy:
    kwargs.setdefault("allowed_destinations", ["10.0.0.5"])
    return SandboxPolicy(**kwargs)


def test_unreviewed_is_never_eligible() -> None:
    artifact = _artifact(language="python")
    assert eligible_for_execution(artifact) is False
    assert eligible_for_execution(artifact, _policy()) is False


def test_no_policy_means_no_execution() -> None:
    assert eligible_for_execution(_reviewed_artifact()) is False


def test_incomplete_review_is_never_eligible() -> None:
    artifact = _reviewed_artifact()
    artifact.trust.lab_test = "pending"
    assert eligible_for_execution(artifact, _policy()) is False


def test_untrusted_status_is_never_eligible_even_when_reviewed() -> None:
    artifact = _reviewed_artifact()
    artifact.trust.status = TrustStatus.UNTRUSTED_EXECUTABLE
    assert eligible_for_execution(artifact, _policy()) is False


def test_invalid_policy_blocks_eligibility() -> None:
    artifact = _reviewed_artifact()
    assert eligible_for_execution(artifact, _policy(no_host_credentials=False)) is False


def test_unallowlisted_destination_blocks_eligibility() -> None:
    artifact = _reviewed_artifact()
    assert eligible_for_execution(artifact, _policy(allowed_destinations=["10.9.9.9"])) is False


def test_fully_reviewed_with_approved_policy_is_eligible() -> None:
    assert eligible_for_execution(_reviewed_artifact(), _policy()) is True
