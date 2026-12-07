"""Unit tests for proof-carrying confidence.

The invariant that matters: a version-only proof is never confirmed, no matter what
confidence the check author declared.
"""

from __future__ import annotations

from kamkatz.checks.confidence import (
    CHECK_VERSION,
    FindingProof,
    confidence_enum_from_proof,
    confidence_from_proof,
    proof_confidence_from_proof,
)
from kamkatz.core.models import Confidence
from kamkatz.vuln.models import FindingConfidence


def _proof(**overrides: object) -> FindingProof:
    data: dict = {
        "check_id": "demo-check",
        "check_version": CHECK_VERSION,
        "proof_criteria": "the check observes something decisive",
    }
    data.update(overrides)
    return FindingProof(**data)


def test_proof_extra_records_criteria_versions_and_derived_levels() -> None:
    proof = _proof(observed_evidence="GET /x returned 200 with a user list")
    extra = proof.to_extra()
    assert extra["check_id"] == "demo-check"
    assert extra["check_version"] == CHECK_VERSION
    assert extra["proof_criteria"]
    assert extra["observed_evidence"]
    assert extra["version_only"] is False
    assert extra["declared_confidence"] == "possible"
    assert extra["proof_confidence"] == "confirmed"
    assert extra["derived_confidence"] == "confirmed"


def test_version_only_is_never_confirmed_even_when_declared_confirmed() -> None:
    proof = _proof(
        version_only=True,
        confidence=FindingConfidence.CONFIRMED,
        inferred_evidence="firmware V5.4.0 is inside the affected range",
    )
    assert proof_confidence_from_proof(proof) is FindingConfidence.POSSIBLE
    assert confidence_from_proof(proof) == "possible"


def test_version_only_caps_even_when_some_observed_text_is_present() -> None:
    # A version comparison plus a supporting line of text is still a version match.
    proof = _proof(
        version_only=True,
        observed_evidence="banner says V5.4.0",
        inferred_evidence="V5.4.0 is in 5.2.0 - 5.4.41",
        confidence=FindingConfidence.CONFIRMED,
    )
    assert confidence_from_proof(proof) == "possible"


def test_observed_evidence_is_confirmed() -> None:
    proof = _proof(observed_evidence="anonymous GET returned the configuration file")
    assert confidence_from_proof(proof) == "confirmed"
    assert confidence_enum_from_proof(proof) is Confidence.CONFIRMED


def test_inferred_evidence_is_at_most_likely() -> None:
    proof = _proof(inferred_evidence="Server: GoAhead-Webs", confidence=FindingConfidence.CONFIRMED)
    assert proof_confidence_from_proof(proof) is FindingConfidence.STRONGLY_INDICATED
    assert confidence_from_proof(proof) == "likely"
    assert confidence_enum_from_proof(proof) is not Confidence.CONFIRMED


def test_no_evidence_is_possible() -> None:
    assert confidence_from_proof(_proof()) == "possible"


def test_declared_confidence_never_raises_the_derived_level() -> None:
    for declared in FindingConfidence:
        proof = _proof(confidence=declared, inferred_evidence="a banner matched")
        assert confidence_from_proof(proof) != "confirmed"


def test_declared_confidence_is_preserved_in_extra_for_audit() -> None:
    proof = _proof(confidence=FindingConfidence.INCONCLUSIVE)
    assert proof.to_extra()["declared_confidence"] == "inconclusive"
    # but it does not lower or raise the evidence-derived result
    assert proof.to_extra()["derived_confidence"] == "possible"


def test_all_confidence_enum_values_are_existing_finding_values() -> None:
    valid = {c.value for c in Confidence}
    assert {confidence_from_proof(_proof(observed_evidence="x"))} <= valid
    assert {confidence_from_proof(_proof(inferred_evidence="x"))} <= valid
    assert {confidence_from_proof(_proof(version_only=True))} <= valid
