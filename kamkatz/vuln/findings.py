"""Finding states and the full finding record (v3 plan §6).

A finding keeps the technical applicability state separate from an operator's
``mitigated`` / ``accepted_risk`` overlay, and always carries the rationale,
evidence links, severity provenance, confidence with its uncertainty, a safe
validation method, remediation, false-positive considerations and
first/last-seen timestamps.

The confidence rules are deliberately conservative:

* only a validated check can produce :attr:`FindingState.CONFIRMED`;
* a product/vendor/service string match alone caps at
  :attr:`FindingState.POSSIBLE`;
* a proven version exclusion with a strong identity yields
  :attr:`FindingState.NOT_APPLICABLE`;
* a weak keyword hit is a discovery hint and yields
  :attr:`FindingState.UNKNOWN`.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

from ..core.models import Severity
from .matching import (
    AdvisorySpec,
    AssetSpec,
    MatchStage,
    StagedMatchResult,
    StageOutcome,
)


class FindingState(str, Enum):
    """The seven states from the v3 plan §6."""

    CONFIRMED = "confirmed"
    LIKELY = "likely"
    POSSIBLE = "possible"
    NOT_APPLICABLE = "not_applicable"
    UNKNOWN = "unknown"
    MITIGATED = "mitigated"
    ACCEPTED_RISK = "accepted_risk"


#: States that describe technical applicability (the operator overlay is separate).
TECHNICAL_STATES: frozenset[FindingState] = frozenset(
    {
        FindingState.CONFIRMED,
        FindingState.LIKELY,
        FindingState.POSSIBLE,
        FindingState.NOT_APPLICABLE,
        FindingState.UNKNOWN,
    }
)

#: Rank used for display only; it never upgrades a state.
def state_rank(state: FindingState) -> int:
    """Display ordering for finding states; it never changes a state."""
    return {
        FindingState.CONFIRMED: 5,
        FindingState.LIKELY: 4,
        FindingState.POSSIBLE: 3,
        FindingState.NOT_APPLICABLE: 2,
        FindingState.UNKNOWN: 1,
        FindingState.MITIGATED: 0,
        FindingState.ACCEPTED_RISK: 0,
    }[state]



def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass(frozen=True, slots=True)
class ConfidenceAssessment:
    """A confidence band plus the uncertainty that limits it."""

    band: str
    uncertainty: str
    rationale: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "band": self.band,
            "uncertainty": self.uncertainty,
            "rationale": self.rationale,
        }


@dataclass(frozen=True, slots=True)
class SeverityProvenance:
    """Where a severity value came from."""

    source: str = ""
    score: float | None = None
    vector: str = ""
    label: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "source": self.source,
            "score": self.score,
            "vector": self.vector,
            "label": self.label,
        }


@dataclass(slots=True)
class Finding:
    """One advisory correlated to one asset/component, with full context."""

    finding_id: str
    asset_ref: str
    advisory_refs: list[str]
    state: FindingState
    technical_state: FindingState
    applicability_rationale: str
    evidence_links: list[str]
    confidence: ConfidenceAssessment
    severity: Severity
    severity_provenance: SeverityProvenance
    match_basis: list[str]
    safe_validation_method: str
    remediation: str
    false_positive_considerations: list[str]
    first_seen: str
    last_seen: str
    component_ref: str = ""
    kev: bool = False
    kev_due_date: str = ""
    epss: float | None = None
    epss_retrieved_at: str = ""
    intel_retrieved_at: str = ""
    stage_details: list[dict[str, object]] = field(default_factory=list)

    @property
    def applicable(self) -> bool:
        """True when the technical state still claims the asset is affected."""
        return self.technical_state in (
            FindingState.CONFIRMED,
            FindingState.LIKELY,
            FindingState.POSSIBLE,
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "finding_id": self.finding_id,
            "asset_ref": self.asset_ref,
            "component_ref": self.component_ref,
            "advisory_refs": list(self.advisory_refs),
            "state": self.state.value,
            "technical_state": self.technical_state.value,
            "applicable": self.applicable,
            "applicability_rationale": self.applicability_rationale,
            "evidence_links": list(self.evidence_links),
            "confidence": self.confidence.to_dict(),
            "severity": self.severity.value,
            "severity_provenance": self.severity_provenance.to_dict(),
            "match_basis": list(self.match_basis),
            "safe_validation_method": self.safe_validation_method,
            "remediation": self.remediation,
            "false_positive_considerations": list(self.false_positive_considerations),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "kev": self.kev,
            "kev_due_date": self.kev_due_date,
            "epss": self.epss,
            "epss_retrieved_at": self.epss_retrieved_at,
            "intel_retrieved_at": self.intel_retrieved_at,
            "stage_details": list(self.stage_details),
        }


def _unique(values) -> list[str]:
    out: list[str] = []
    for value in values:
        text = str(value or "")
        if text and text not in out:
            out.append(text)
    return out


def _strong_identity(result: StagedMatchResult) -> bool:
    for item in result.matches:
        if item.outcome is not StageOutcome.MATCH:
            continue
        if item.stage is MatchStage.CPE and item.version_state in ("match", "wildcard"):
            return True
        if item.stage is MatchStage.COMPONENT_SBOM:
            return True
        if item.stage is MatchStage.EXACT_IDENTIFIER and item.basis in ("model", "product"):
            return True
    return False


def _derive_technical_state(
    result: StagedMatchResult, *, validated: bool
) -> tuple[FindingState, str]:
    """Compute the technical applicability state and its rationale."""
    positives = result.positive_matches
    stages = {item.stage for item in positives}
    strong_identity = _strong_identity(result)

    if validated:
        return FindingState.CONFIRMED, "an approved validation check exercised the weakness"

    cpe_excluded = any(
        item.stage is MatchStage.CPE and item.outcome is StageOutcome.EXCLUDED
        for item in result.matches
    )
    if (
        (result.has_range_exclusion or cpe_excluded)
        and strong_identity
        and not result.has_range_in_range
    ):
        return (
            FindingState.NOT_APPLICABLE,
            "a strong product identity is paired with a proven version exclusion",
        )

    if not positives:
        if result.hint_only:
            return (
                FindingState.UNKNOWN,
                "only weak keyword similarity matched; that is a discovery hint, not applicability evidence",
            )
        return FindingState.UNKNOWN, "no matching product, component or version evidence was found"

    if result.has_range_in_range and (
        MatchStage.CPE in stages or MatchStage.COMPONENT_SBOM in stages
    ) and len(stages) >= 2:
        return (
            FindingState.LIKELY,
            "the asset version is inside the affected range and an independent "
            "product/component signal agrees",
        )
    if result.has_range_in_range:
        return (
            FindingState.POSSIBLE,
            "the asset version is inside the affected range, but no independent "
            "product identity corroborates it",
        )
    if stages <= {MatchStage.EXACT_IDENTIFIER, MatchStage.SERVICE_SIGNATURE}:
        return (
            FindingState.POSSIBLE,
            "a product or service string matched; a string match alone never proves vulnerability",
        )
    if strong_identity and len(stages) >= 2:
        return (
            FindingState.LIKELY,
            "multiple independent product/component signals agree, but nothing was exercised",
        )
    return FindingState.POSSIBLE, "product evidence exists but version applicability is unproven"


def _confidence(state: FindingState, result: StagedMatchResult) -> ConfidenceAssessment:
    band = {
        FindingState.CONFIRMED: "high",
        FindingState.LIKELY: "medium",
        FindingState.POSSIBLE: "low",
        FindingState.NOT_APPLICABLE: "medium",
        FindingState.UNKNOWN: "unknown",
        FindingState.MITIGATED: "medium",
        FindingState.ACCEPTED_RISK: "medium",
    }[state]
    if result.has_range_unknown:
        uncertainty = (
            "the affected-version range could not be evaluated because the firmware "
            "version was unknown or ambiguous"
        )
    elif result.has_range_in_range:
        uncertainty = "the version is inside the declared range, but no safe check was run"
    elif state is FindingState.NOT_APPLICABLE:
        uncertainty = "exclusion rests on parsed version/product data, not on device inspection"
    elif state is FindingState.UNKNOWN:
        uncertainty = "insufficient evidence to decide applicability"
    else:
        uncertainty = "no technical validation was performed; confidence is evidence-based only"
    return ConfidenceAssessment(band=band, uncertainty=uncertainty)


def _default_false_positives(result: StagedMatchResult) -> list[str]:
    items = [
        "Vendor, product or banner similarity does not identify the exact firmware or hardware revision.",
        "Retail brands may rebrand the same OEM platform, so a vendor mismatch alone is not proof of safety.",
        "A CPE entry can describe a product family rather than the exact model.",
    ]
    if result.has_range_unknown:
        items.append(
            "The firmware version was unknown or ambiguous, so affected-range membership was not proven."
        )
    if not result.has_range_in_range:
        items.append("No version range placed the asset inside the affected window.")
    return items


_DEFAULT_VALIDATION = (
    "Read-only: query the authenticated version/identity endpoint (ONVIF device info or "
    "HTTP(S) banner) and compare it with the vendor advisory. Do not run intrusive checks "
    "without scope approval."
)


def _slug(text: str) -> str:
    return "-".join(part for part in re.split(r"[^a-z0-9]+", str(text).lower()) if part)


def build_finding(
    result: StagedMatchResult,
    advisory: AdvisorySpec,
    asset: AssetSpec,
    *,
    severity: Severity = Severity.INFO,
    severity_source: str = "",
    severity_score: float | None = None,
    severity_vector: str = "",
    severity_label: str = "",
    validated: bool = False,
    mitigated: bool = False,
    accepted_risk: bool = False,
    remediation: str = "",
    safe_validation_method: str = "",
    false_positive_considerations: Sequence[str] | None = None,
    first_seen: str = "",
    last_seen: str = "",
    component_ref: str = "",
    kev: bool = False,
    kev_due_date: str = "",
    epss: float | None = None,
    epss_retrieved_at: str = "",
    intel_retrieved_at: str = "",
) -> Finding:
    """Assemble a :class:`Finding` from a staged match and its context."""
    technical_state, state_rationale = _derive_technical_state(result, validated=validated)

    if mitigated:
        state = FindingState.MITIGATED
    elif accepted_risk:
        state = FindingState.ACCEPTED_RISK
    else:
        state = technical_state

    rationale_parts = [state_rationale]
    for item in result.positive_matches:
        rationale_parts.append(f"{item.stage.value}/{item.basis}: {item.detail}")
    if result.has_range_exclusion and not result.has_range_in_range:
        for item in result.exclusions:
            if item.stage is MatchStage.VENDOR_ADVISORY_RANGE:
                rationale_parts.append(f"range exclusion: {item.detail}")
    if result.hints and not result.positive_matches:
        rationale_parts.append("keyword hits are discovery hints only")

    advisory_refs = _unique(
        [advisory.advisory_id, advisory.cve, *advisory.references]
    )
    evidence = _unique(
        link for item in result.matches for link in item.evidence
    )
    basis = _unique(
        f"{item.stage.value}:{item.basis}" for item in result.positive_matches
    )
    timestamp = last_seen or _utc_now()
    id_parts = [advisory.advisory_id, asset.asset_id, component_ref]
    finding_id = ":".join(_slug(part) for part in id_parts if part)

    return Finding(
        finding_id=finding_id,
        asset_ref=asset.asset_id,
        component_ref=component_ref,
        advisory_refs=advisory_refs,
        state=state,
        technical_state=technical_state,
        applicability_rationale="; ".join(rationale_parts),
        evidence_links=evidence,
        confidence=_confidence(technical_state, result),
        severity=severity,
        severity_provenance=SeverityProvenance(
            source=severity_source,
            score=severity_score,
            vector=severity_vector,
            label=severity_label,
        ),
        match_basis=basis,
        safe_validation_method=safe_validation_method or _DEFAULT_VALIDATION,
        remediation=remediation,
        false_positive_considerations=list(
            false_positive_considerations
            if false_positive_considerations is not None
            else _default_false_positives(result)
        ),
        first_seen=first_seen or timestamp,
        last_seen=timestamp,
        kev=kev,
        kev_due_date=kev_due_date,
        epss=epss,
        epss_retrieved_at=epss_retrieved_at,
        intel_retrieved_at=intel_retrieved_at,
        stage_details=[item.to_dict() for item in result.matches],
    )
