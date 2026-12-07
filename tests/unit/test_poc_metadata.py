"""Unit tests for the versioned PoC artifact metadata schema."""

from __future__ import annotations

import pytest

from kamkatz.poc.metadata import (
    SCHEMA_VERSION,
    Applicability,
    ArtifactKind,
    ExecutionMetadata,
    FileMetadata,
    PoCArtifact,
    SourceMetadata,
    TrustMetadata,
    TrustStatus,
    build_manifest,
    validate_artifact,
)


def _full_artifact() -> PoCArtifact:
    return PoCArtifact(
        artifact_id="CVE-2017-7921--hikvision-poc",
        kind=ArtifactKind.POC,
        source=SourceMetadata(
            uri="https://example.test/poc",
            revision="deadbeef",
            sha256="a" * 64,
            license="MIT",
            author="alice",
        ),
        applicability=Applicability(
            vendors=["Hikvision"],
            brands=["Hikvision"],
            models=["DS-2CD2143"],
            firmware_ranges=["5.4.x"],
            cves=["CVE-2017-7921"],
            services=["http"],
        ),
        execution=ExecutionMetadata(
            language="python",
            requires_network=True,
            destinations=["http://10.0.0.1:80"],
            state_change="likely",
            privilege_required="root",
            side_effects=["writes files"],
            check_only=False,
            dependencies=["requests"],
        ),
        trust=TrustMetadata(
            status=TrustStatus.UNTRUSTED_EXECUTABLE,
            reviewed_by="bob",
            reviewed_at="2026-01-01T00:00:00+00:00",
            static_analysis="passed",
            lab_test="passed",
            sandbox_required=True,
        ),
        file=FileMetadata(
            path="pocs/exploit.py",
            size_bytes=128,
            mtime="2026-01-01T00:00:00+00:00",
            file_type="py",
        ),
    )


def test_schema_version_is_pinned() -> None:
    assert SCHEMA_VERSION == 1
    assert PoCArtifact().schema_version == SCHEMA_VERSION


def test_round_trip_preserves_every_field() -> None:
    artifact = _full_artifact()
    restored = PoCArtifact.from_dict(artifact.to_dict())
    assert restored == artifact
    assert restored.to_dict() == artifact.to_dict()


def test_defaults_are_conservative() -> None:
    artifact = PoCArtifact()
    assert artifact.kind is ArtifactKind.POC
    assert artifact.trust.status is TrustStatus.UNTRUSTED_EXECUTABLE
    assert artifact.trust.sandbox_required is True
    assert artifact.trust.reviewed_by is None
    assert artifact.execution.check_only is False


def test_unknown_kind_and_trust_fall_back_safely() -> None:
    restored = PoCArtifact.from_dict(
        {"artifact_id": "x", "kind": "teleporter", "trust": {"status": "totally-safe"}}
    )
    assert restored.kind is ArtifactKind.POC
    assert restored.trust.status is TrustStatus.UNTRUSTED_EXECUTABLE


def test_unsupported_schema_version_is_rejected() -> None:
    with pytest.raises(ValueError, match="unsupported artifact schema_version"):
        PoCArtifact.from_dict({"schema_version": 99, "artifact_id": "x"})


def test_invalid_enum_values_normalize_to_unknown() -> None:
    execution = ExecutionMetadata.from_dict(
        {"state_change": "probably", "privilege_required": "god-mode"}
    )
    assert execution.state_change == "unknown"
    assert execution.privilege_required == "unknown"


def test_trust_status_values_match_the_spec() -> None:
    assert {status.value for status in TrustStatus} == {
        "declarative-safe-candidate",
        "review-required",
        "untrusted-executable",
        "blocked",
        "deprecated",
    }


def test_build_manifest_is_versioned_and_counts() -> None:
    manifest = build_manifest([_full_artifact(), PoCArtifact(artifact_id="second")])
    assert manifest["schema_version"] == SCHEMA_VERSION
    assert manifest["artifact_count"] == 2
    assert len(manifest["artifacts"]) == 2


def test_validate_artifact_accepts_a_complete_record() -> None:
    assert validate_artifact(_full_artifact()) == []


def test_validate_artifact_flags_bad_hash_and_review_pairing() -> None:
    artifact = _full_artifact()
    artifact.source.sha256 = "not-a-hash"
    artifact.trust.reviewed_at = None
    problems = validate_artifact(artifact)
    assert any("sha256" in problem for problem in problems)
    assert any("reviewed_at" in problem for problem in problems)


def test_validate_artifact_requires_a_sandbox_for_untrusted_records() -> None:
    artifact = _full_artifact()
    artifact.trust.sandbox_required = False
    assert any("sandbox" in problem for problem in validate_artifact(artifact))


def test_validate_artifact_flags_empty_id() -> None:
    assert any("artifact_id" in problem for problem in validate_artifact(PoCArtifact()))
