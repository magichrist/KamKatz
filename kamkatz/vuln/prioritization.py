"""Multi-signal prioritization for vulnerability findings (v3 plan §9).

Prioritization is deliberately explainable: :func:`prioritize` returns the
inputs it used, every signal that moved the priority band and a human-readable
explanation.  There is no single opaque risk number.

The signals are independent:

* severity (with its source),
* exploitation signal - CISA KEV and/or EPSS - always with retrieval freshness,
* asset exposure and role,
* applicability confidence,
* evidence quality,
* business criticality when the operator supplies it,
* remediation availability.

Missing data is never invented: an absent EPSS score stays ``None`` and an
unknown KEV/EPSS retrieval timestamp is reported as ``missing`` freshness.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum

from ..core.models import Severity
from .findings import Finding, FindingState
from .records import VulnerabilityRecord


class PriorityBand(str, Enum):
    """Human-readable priority band, ordered low to high."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


#: Ordering of the bands, weakest first.
BAND_ORDER: tuple[PriorityBand, ...] = (
    PriorityBand.INFORMATIONAL,
    PriorityBand.LOW,
    PriorityBand.MEDIUM,
    PriorityBand.HIGH,
    PriorityBand.CRITICAL,
)


class FreshnessStatus(str, Enum):
    """Whether a piece of intelligence is fresh, stale or simply absent."""

    FRESH = "fresh"
    STALE = "stale"
    MISSING = "missing"
    UNKNOWN = "unknown"


def _parse_timestamp(value: str) -> datetime | None:
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _human_age(seconds: float) -> str:
    if seconds < 90:
        return f"{seconds:.0f} seconds"
    minutes = seconds / 60
    if minutes < 90:
        return f"{minutes:.0f} minutes"
    hours = minutes / 60
    if hours < 48:
        return f"{hours:.1f} hours"
    return f"{hours / 24:.1f} days"


@dataclass(frozen=True, slots=True)
class Freshness:
    """How old one intelligence value is, or why that cannot be said."""

    status: FreshnessStatus
    retrieved_at: str = ""
    age_seconds: float | None = None
    max_age_seconds: float | None = None
    note: str = ""

    @property
    def stale(self) -> bool:
        return self.status is FreshnessStatus.STALE

    def to_dict(self) -> dict[str, object]:
        return {
            "status": self.status.value,
            "retrieved_at": self.retrieved_at,
            "age_seconds": self.age_seconds,
            "max_age_seconds": self.max_age_seconds,
            "note": self.note,
        }


def _missing_freshness(label: str) -> Freshness:
    return Freshness(FreshnessStatus.MISSING, note=f"no {label} retrieval timestamp")


def assess_freshness(
    retrieved_at: str,
    *,
    now: datetime | None = None,
    max_age_seconds: float | None = None,
    label: str = "intelligence",
) -> Freshness:
    """Assess one retrieval timestamp without guessing a missing one."""
    if not str(retrieved_at or "").strip():
        return _missing_freshness(label)
    parsed = _parse_timestamp(retrieved_at)
    if parsed is None:
        return Freshness(
            FreshnessStatus.UNKNOWN,
            retrieved_at=retrieved_at,
            note=f"{label} retrieval timestamp {retrieved_at!r} is unparseable",
        )
    current = now or datetime.now(timezone.utc)
    age = max(0.0, (current - parsed).total_seconds())
    if max_age_seconds is not None and age > max_age_seconds:
        status = FreshnessStatus.STALE
    else:
        status = FreshnessStatus.FRESH
    note = f"{label} retrieved {retrieved_at} ({_human_age(age)} ago)"
    if status is FreshnessStatus.STALE and max_age_seconds is not None:
        note += f"; older than {_human_age(max_age_seconds)} freshness window"
    return Freshness(
        status=status,
        retrieved_at=retrieved_at,
        age_seconds=age,
        max_age_seconds=max_age_seconds,
        note=note,
    )


@dataclass(frozen=True, slots=True)
class ExploitationSignal:
    """KEV/EPSS exploitation evidence, each with retrieval freshness."""

    kev: bool = False
    kev_due_date: str = ""
    kev_freshness: Freshness = field(default_factory=lambda: _missing_freshness("KEV"))
    epss: float | None = None
    epss_freshness: Freshness = field(default_factory=lambda: _missing_freshness("EPSS"))

    @classmethod
    def from_record(
        cls,
        record: VulnerabilityRecord,
        *,
        now: datetime | None = None,
        max_age_seconds: float | None = None,
    ) -> ExploitationSignal:
        """Read KEV/EPSS from a normalized record, keeping only real values."""
        epss = record.epss
        epss_note = ""
        if epss is not None and not 0.0 <= float(epss) <= 1.0:
            epss_note = f"ignored invalid EPSS value {epss!r} (must be 0..1)"
            epss = None
        if epss is None:
            epss_freshness = Freshness(
                FreshnessStatus.MISSING,
                note=epss_note or "no EPSS score was available",
            )
        else:
            epss_freshness = assess_freshness(
                record.epss_retrieved_at or record.retrieved_at,
                now=now,
                max_age_seconds=max_age_seconds,
                label="EPSS",
            )
        kev_freshness = (
            assess_freshness(
                record.retrieved_at or record.source_timestamp,
                now=now,
                max_age_seconds=max_age_seconds,
                label="KEV",
            )
            if record.kev
            else _missing_freshness("KEV")
        )
        return cls(
            kev=record.kev,
            kev_due_date=record.kev_due_date,
            kev_freshness=kev_freshness,
            epss=epss,
            epss_freshness=epss_freshness,
        )

    def notes(self) -> list[str]:
        """Human-readable lines; freshness is always shown with KEV/EPSS data."""
        lines: list[str] = []
        if self.kev:
            due = f" (due {self.kev_due_date})" if self.kev_due_date else ""
            lines.append(f"CISA KEV lists this as exploited in the wild{due}; {self.kev_freshness.note}")
        else:
            lines.append("CISA KEV: no known-exploited listing was provided")
        if self.epss is not None:
            lines.append(f"EPSS {self.epss:.4f}; {self.epss_freshness.note}")
        else:
            lines.append(f"EPSS: not available ({self.epss_freshness.note}); no score was assumed")
        return lines

    def to_dict(self) -> dict[str, object]:
        return {
            "kev": self.kev,
            "kev_due_date": self.kev_due_date,
            "kev_freshness": self.kev_freshness.to_dict(),
            "epss": self.epss,
            "epss_freshness": self.epss_freshness.to_dict(),
            "notes": self.notes(),
        }


@dataclass(frozen=True, slots=True)
class AssetContext:
    """Exposure, role and optional operator-supplied business criticality."""

    exposure: str = "unknown"        # internet / internal / isolated / unknown
    role: str = "unknown"            # camera / nvr / dvr / vms / ...
    business_criticality: str | None = None  # low / medium / high / critical


@dataclass(frozen=True, slots=True)
class ApplicabilitySignal:
    """The finding state and confidence band feeding prioritization."""

    state: FindingState
    confidence: str = ""

    def to_dict(self) -> dict[str, str]:
        return {"state": self.state.value, "confidence": self.confidence}


@dataclass(frozen=True, slots=True)
class EvidenceQuality:
    """How much independent evidence backs the finding."""

    band: str = "unknown"            # strong / moderate / weak / unknown
    sources: tuple[str, ...] = ()
    note: str = ""

    def to_dict(self) -> dict[str, object]:
        return {"band": self.band, "sources": list(self.sources), "note": self.note}


@dataclass(frozen=True, slots=True)
class RemediationAvailability:
    """Whether a fix or workaround is known."""

    available: bool = False
    fixed_version: str = ""
    workaround: bool = False
    note: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "available": self.available,
            "fixed_version": self.fixed_version,
            "workaround": self.workaround,
            "note": self.note,
        }


@dataclass(frozen=True, slots=True)
class PrioritizationInput:
    """Every independent signal, exactly as supplied."""

    severity: Severity
    severity_source: str = ""
    severity_score: float | None = None
    exploitation: ExploitationSignal = field(default_factory=ExploitationSignal)
    asset: AssetContext = field(default_factory=AssetContext)
    applicability: ApplicabilitySignal = field(
        default_factory=lambda: ApplicabilitySignal(FindingState.UNKNOWN)
    )
    evidence: EvidenceQuality = field(default_factory=EvidenceQuality)
    remediation: RemediationAvailability = field(default_factory=RemediationAvailability)

    def to_dict(self) -> dict[str, object]:
        return {
            "severity": self.severity.value,
            "severity_source": self.severity_source,
            "severity_score": self.severity_score,
            "exploitation": self.exploitation.to_dict(),
            "asset": {
                "exposure": self.asset.exposure,
                "role": self.asset.role,
                "business_criticality": self.asset.business_criticality,
            },
            "applicability": self.applicability.to_dict(),
            "evidence": self.evidence.to_dict(),
            "remediation": self.remediation.to_dict(),
        }


@dataclass(frozen=True, slots=True)
class PrioritizedItem:
    """The band plus the signals and reasoning that produced it."""

    band: PriorityBand
    inputs: PrioritizationInput
    contributing: tuple[str, ...] = ()
    explanation: tuple[str, ...] = ()
    caveats: tuple[str, ...] = ()

    @property
    def rank(self) -> int:
        return BAND_ORDER.index(self.band)

    def to_dict(self) -> dict[str, object]:
        return {
            "band": self.band.value,
            "inputs": self.inputs.to_dict(),
            "contributing": list(self.contributing),
            "explanation": list(self.explanation),
            "caveats": list(self.caveats),
        }


_APPLICABLE_STATES = frozenset(
    {FindingState.CONFIRMED, FindingState.LIKELY, FindingState.POSSIBLE}
)


def _base_index(severity: Severity) -> int:
    return {
        Severity.CRITICAL: BAND_ORDER.index(PriorityBand.HIGH),
        Severity.HIGH: BAND_ORDER.index(PriorityBand.MEDIUM),
        Severity.MEDIUM: BAND_ORDER.index(PriorityBand.LOW),
        Severity.LOW: BAND_ORDER.index(PriorityBand.INFORMATIONAL),
        Severity.INFO: BAND_ORDER.index(PriorityBand.INFORMATIONAL),
    }[severity]


def _max_index(index: int, target: PriorityBand) -> int:
    return max(index, BAND_ORDER.index(target))


def _min_index(index: int, target: PriorityBand) -> int:
    return min(index, BAND_ORDER.index(target))


def prioritize(data: PrioritizationInput) -> PrioritizedItem:
    """Combine every signal into an explained priority band."""
    reasons: list[str] = []
    caveats: list[str] = []
    contributing: list[str] = []
    index = _base_index(data.severity)

    score_text = f" ({data.severity_score:g})" if data.severity_score is not None else ""
    source_text = f" from {data.severity_source}" if data.severity_source else ""
    reasons.append(
        f"Severity {data.severity.value}{score_text}{source_text} sets the baseline at "
        f"{BAND_ORDER[index].value}."
    )

    state = data.applicability.state
    applicable = state in _APPLICABLE_STATES
    reasons.append(
        f"Applicability is {state.value}"
        + (f" (confidence {data.applicability.confidence})" if data.applicability.confidence else "")
        + "."
    )

    exploitation = data.exploitation
    if applicable and exploitation.kev:
        target = (
            PriorityBand.CRITICAL
            if data.severity.rank >= Severity.HIGH.rank
            else PriorityBand.HIGH
        )
        new_index = _max_index(index, target)
        if new_index != index:
            contributing.append("kev")
            index = new_index
        reasons.append("CISA KEV exploitation signal raised the band.")
    elif exploitation.kev:
        caveats.append("KEV lists the CVE, but applicability is not established for this asset.")
    reasons.extend(exploitation.notes())

    if applicable and exploitation.epss is not None:
        if exploitation.epss >= 0.5:
            new_index = _max_index(index, PriorityBand.HIGH)
            if new_index != index:
                contributing.append("epss")
                index = new_index
            reasons.append(f"EPSS {exploitation.epss:.4f} is high and raised the band.")
        elif exploitation.epss >= 0.1:
            new_index = _max_index(index, PriorityBand.MEDIUM)
            if new_index != index:
                contributing.append("epss")
                index = new_index
            reasons.append(f"EPSS {exploitation.epss:.4f} is moderate.")

    if applicable and str(data.asset.exposure).lower() == "internet":
        new_index = min(len(BAND_ORDER) - 1, index + 1)
        if new_index != index:
            contributing.append("exposure")
            index = new_index
        reasons.append("The asset is internet-exposed; raised one band.")
    else:
        reasons.append(f"Asset exposure is {data.asset.exposure} (role {data.asset.role}).")

    criticality = (data.asset.business_criticality or "").lower()
    if criticality in ("critical", "high") and applicable:
        target = PriorityBand.HIGH if criticality == "critical" else PriorityBand.MEDIUM
        new_index = _max_index(index, target)
        if new_index != index:
            contributing.append("business-criticality")
            index = new_index
        reasons.append(f"Operator-supplied business criticality is {criticality}.")

    remediation = data.remediation
    if remediation.available:
        fixed = f" (fixed in {remediation.fixed_version})" if remediation.fixed_version else ""
        reasons.append(f"A remediation is available{fixed}.")
    elif remediation.workaround:
        reasons.append("No fixed release is known, but a workaround exists.")
    else:
        caveats.append("No remediation or workaround is known.")
        reasons.append("No remediation or workaround is known.")

    evidence = data.evidence
    if evidence.band in ("strong", "moderate") and applicable:
        reasons.append(
            f"Evidence quality is {evidence.band}"
            + (f" from {', '.join(evidence.sources)}" if evidence.sources else "")
            + "."
        )
    elif evidence.band == "weak":
        caveats.append("Evidence quality is weak; treat the match as a lead.")

    # Applicability caps come last so a KEV hit cannot outrank unknown applicability.
    if state is FindingState.NOT_APPLICABLE:
        index = BAND_ORDER.index(PriorityBand.INFORMATIONAL)
        reasons.append("Applicability is not-applicable; the item is informational.")
    elif state is FindingState.UNKNOWN:
        index = _min_index(index, PriorityBand.LOW)
        caveats.append("Applicability is unknown, so the priority is capped at low.")
    elif state is FindingState.POSSIBLE:
        index = _min_index(index, PriorityBand.MEDIUM)
        caveats.append("Applicability is only possible, so the priority is capped at medium.")
    elif state is FindingState.MITIGATED:
        index = _min_index(index, PriorityBand.LOW)
        reasons.append("The finding is mitigated.")
    elif state is FindingState.ACCEPTED_RISK:
        caveats.append("The operator accepted this risk; the band is kept for tracking.")

    return PrioritizedItem(
        band=BAND_ORDER[index],
        inputs=data,
        contributing=tuple(contributing),
        explanation=tuple(reasons),
        caveats=tuple(caveats),
    )


def prioritization_input_from_finding(
    finding: Finding,
    *,
    asset: AssetContext | None = None,
    remediation: RemediationAvailability | None = None,
    now: datetime | None = None,
    max_age_seconds: float | None = None,
) -> PrioritizationInput:
    """Build prioritization inputs from a :class:`Finding`.

    KEV/EPSS freshness is assessed from the finding's stored retrieval
    timestamps; a missing timestamp becomes ``missing`` freshness rather than a
    guessed one.
    """
    exploitation = ExploitationSignal(
        kev=finding.kev,
        kev_due_date=finding.kev_due_date,
        kev_freshness=(
            assess_freshness(
                finding.intel_retrieved_at,
                now=now,
                max_age_seconds=max_age_seconds,
                label="KEV",
            )
            if finding.kev
            else _missing_freshness("KEV")
        ),
        epss=finding.epss,
        epss_freshness=(
            assess_freshness(
                finding.epss_retrieved_at or finding.intel_retrieved_at,
                now=now,
                max_age_seconds=max_age_seconds,
                label="EPSS",
            )
            if finding.epss is not None
            else _missing_freshness("EPSS")
        ),
    )
    strong = len(finding.match_basis)
    evidence = EvidenceQuality(
        band="strong" if strong >= 3 else "moderate" if strong == 2 else "weak" if strong == 1 else "unknown",
        sources=tuple(finding.match_basis),
        note=f"{strong} independent match basis entries",
    )
    return PrioritizationInput(
        severity=finding.severity,
        severity_source=finding.severity_provenance.source,
        severity_score=finding.severity_provenance.score,
        exploitation=exploitation,
        asset=asset or AssetContext(),
        applicability=ApplicabilitySignal(
            state=finding.technical_state, confidence=finding.confidence.band
        ),
        evidence=evidence,
        remediation=remediation or RemediationAvailability(),
    )
