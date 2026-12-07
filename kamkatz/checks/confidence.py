"""Proof-carrying confidence for findings.

A finding's confidence must describe what was actually established, not what the
device looks like.  Version and banner matches are inferences: they can never be
``CONFIRMED``, because nothing on the device was exercised.  A proof record keeps the
criteria, the observed evidence and the inferred evidence together so a reviewer can
re-derive the confidence instead of trusting it.

The proof-level ladder is :class:`kamkatz.vuln.models.FindingConfidence` (shared
with the vulnerability-intelligence layer).  Findings still carry the smaller
:class:`kamkatz.core.models.Confidence` enum, so the two are mapped explicitly:
``confirmed -> confirmed``, ``strongly-indicated -> likely`` and everything weaker
-> ``possible``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..core.models import Confidence
from ..vuln.models import FindingConfidence

#: bump when the meaning of a check's proof changes, so old results stay interpretable
CHECK_VERSION = "1"

#: proof-level confidence -> the enum findings actually carry
_FINDING_CONFIDENCE: dict[FindingConfidence, Confidence] = {
    FindingConfidence.CONFIRMED: Confidence.CONFIRMED,
    FindingConfidence.STRONGLY_INDICATED: Confidence.LIKELY,
    FindingConfidence.POSSIBLE: Confidence.POSSIBLE,
    FindingConfidence.INCONCLUSIVE: Confidence.POSSIBLE,
    FindingConfidence.UNSUPPORTED: Confidence.POSSIBLE,
    FindingConfidence.NOT_AFFECTED: Confidence.POSSIBLE,
}


@dataclass(slots=True)
class FindingProof:
    """What one check established, and how.

    ``confidence`` is the check author's declared level, kept for auditability;
    :func:`proof_confidence_from_proof` and :func:`confidence_from_proof` derive the
    reportable level from the evidence and are authoritative.
    """

    check_id: str
    check_version: str
    proof_criteria: str
    observed_evidence: str = ""
    inferred_evidence: str = ""
    version_only: bool = False
    confidence: FindingConfidence = FindingConfidence.POSSIBLE

    def to_extra(self) -> dict[str, Any]:
        """Machine-readable proof block for ``Finding.extra``."""
        derived = proof_confidence_from_proof(self)
        return {
            "check_id": self.check_id,
            "check_version": self.check_version,
            "proof_criteria": self.proof_criteria,
            "observed_evidence": self.observed_evidence,
            "inferred_evidence": self.inferred_evidence,
            "version_only": self.version_only,
            "declared_confidence": self.confidence.value,
            "proof_confidence": derived.value,
            "derived_confidence": _FINDING_CONFIDENCE[derived].value,
        }


def proof_confidence_from_proof(proof: FindingProof) -> FindingConfidence:
    """Derive the proof-level confidence the evidence actually supports.

    * a version-only proof is always ``POSSIBLE`` - a version string is not a test;
    * observed evidence (something the device returned or negotiated) is ``CONFIRMED``;
    * inferred evidence (banner, shared OEM page, feature hint) is ``STRONGLY_INDICATED``;
    * nothing at all is ``POSSIBLE``.

    The declared ``proof.confidence`` never raises the result: a check that claims
    ``CONFIRMED`` while holding only a version match still comes back ``POSSIBLE``.
    """
    if proof.version_only:
        return FindingConfidence.POSSIBLE
    if proof.observed_evidence.strip():
        return FindingConfidence.CONFIRMED
    if proof.inferred_evidence.strip():
        return FindingConfidence.STRONGLY_INDICATED
    return FindingConfidence.POSSIBLE


def confidence_from_proof(proof: FindingProof) -> str:
    """The finding-level confidence value (``confirmed`` / ``likely`` / ``possible``)."""
    return _FINDING_CONFIDENCE[proof_confidence_from_proof(proof)].value


def confidence_enum_from_proof(proof: FindingProof) -> Confidence:
    """Same as :func:`confidence_from_proof`, as the enum findings carry."""
    return _FINDING_CONFIDENCE[proof_confidence_from_proof(proof)]
