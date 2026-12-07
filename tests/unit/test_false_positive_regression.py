"""False-positive regression corpus.

Loads ``tests/fixtures/regression/proof_cases.yaml`` and asserts the confidence ladder:
version-only cases are never confirmed and inference without observation is never
confirmed, while technically verified cases are.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from kamkatz.checks.confidence import (
    CHECK_VERSION,
    FindingProof,
    confidence_from_proof,
    proof_confidence_from_proof,
)
from kamkatz.core.models import Confidence
from kamkatz.vuln.models import FindingConfidence

_CORPUS = Path(__file__).resolve().parents[1] / "fixtures" / "regression" / "proof_cases.yaml"


def _cases() -> list[dict]:
    data = yaml.safe_load(_CORPUS.read_text(encoding="utf-8"))
    return list(data.get("cases") or [])


CASES = _cases()
IDS = [str(case.get("id")) for case in CASES]


def _proof(case: dict) -> FindingProof:
    return FindingProof(
        check_id=str(case.get("check_id") or "regression"),
        check_version=CHECK_VERSION,
        proof_criteria=str(case.get("proof_criteria") or ""),
        observed_evidence=str(case.get("observed_evidence") or ""),
        inferred_evidence=str(case.get("inferred_evidence") or ""),
        version_only=bool(case.get("version_only", False)),
        confidence=FindingConfidence(str(case.get("declared_confidence") or "possible")),
    )


def test_corpus_is_well_formed() -> None:
    assert CASES, "the regression corpus must not be empty"
    assert len(IDS) == len(set(IDS)), "case ids must be unique"
    kinds = {case.get("kind") for case in CASES}
    assert "false-positive" in kinds
    assert "true-positive" in kinds
    for case in CASES:
        assert case.get("expected_confidence") in {c.value for c in Confidence}


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_case_expectation(case: dict) -> None:
    assert confidence_from_proof(_proof(case)) == case["expected_confidence"]


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_version_only_is_never_confirmed(case: dict) -> None:
    if not case.get("version_only"):
        pytest.skip("not a version-only case")
    proof = _proof(case)
    assert proof_confidence_from_proof(proof) is not FindingConfidence.CONFIRMED
    assert confidence_from_proof(proof) != "confirmed"


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_inference_without_observation_is_never_confirmed(case: dict) -> None:
    if case.get("observed_evidence"):
        pytest.skip("case carries observed evidence")
    proof = _proof(case)
    assert proof_confidence_from_proof(proof) is not FindingConfidence.CONFIRMED
    assert confidence_from_proof(proof) != "confirmed"


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_true_positive_cases_are_confirmed(case: dict) -> None:
    if case.get("kind") != "true-positive":
        pytest.skip("not a true-positive case")
    assert case.get("observed_evidence")
    assert confidence_from_proof(_proof(case)) == "confirmed"


# ----------------------------------------------------------------- camera corpus
_CAMERA_CORPUS = (
    Path(__file__).resolve().parents[1] / "fixtures" / "regression" / "camera_cases.yaml"
)


def _camera_cases() -> list[dict]:
    data = yaml.safe_load(_CAMERA_CORPUS.read_text(encoding="utf-8"))
    return list(data.get("cases") or [])


CAMERA_CASES = _camera_cases()
CAMERA_IDS = [str(case.get("id")) for case in CAMERA_CASES]


def test_camera_corpus_is_well_formed() -> None:
    assert CAMERA_CASES, "the camera corpus must not be empty"
    assert len(CAMERA_IDS) == len(set(CAMERA_IDS)), "camera case ids must be unique"
    kinds = {case.get("kind") for case in CAMERA_CASES}
    assert "false-positive" in kinds
    assert "true-positive" in kinds
    for case in CAMERA_CASES:
        assert case.get("expected_confidence") in {c.value for c in Confidence}


@pytest.mark.parametrize("case", CAMERA_CASES, ids=CAMERA_IDS)
def test_camera_case_expectation(case: dict) -> None:
    assert confidence_from_proof(_proof(case)) == case["expected_confidence"]


@pytest.mark.parametrize("case", CAMERA_CASES, ids=CAMERA_IDS)
def test_camera_version_only_is_never_confirmed(case: dict) -> None:
    if not case.get("version_only"):
        pytest.skip("not a version-only case")
    assert confidence_from_proof(_proof(case)) != "confirmed"


@pytest.mark.parametrize("case", CAMERA_CASES, ids=CAMERA_IDS)
def test_camera_alias_only_never_claims_an_oem(case: dict) -> None:
    if not case.get("alias_only"):
        pytest.skip("not an alias-only case")
    assert case.get("expected_oem") is None
    assert confidence_from_proof(_proof(case)) != "confirmed"


@pytest.mark.parametrize("case", CAMERA_CASES, ids=CAMERA_IDS)
def test_camera_shared_page_is_never_confirmed(case: dict) -> None:
    if not case.get("shared_page"):
        pytest.skip("not a shared-page case")
    assert confidence_from_proof(_proof(case)) != "confirmed"


@pytest.mark.parametrize("case", CAMERA_CASES, ids=CAMERA_IDS)
def test_camera_true_positives_are_confirmed(case: dict) -> None:
    if case.get("kind") != "true-positive":
        pytest.skip("not a true-positive case")
    assert case.get("observed_evidence")
    assert confidence_from_proof(_proof(case)) == "confirmed"
