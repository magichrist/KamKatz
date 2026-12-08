"""Evidence-based vendor/OEM identity graph.

The graph connects the identity dimensions that used to live in flat vendor
lists: retail brand, legal manufacturer, OEM/ODM platform, firmware family,
SoC family and protocol family.  Every edge is a *hypothesis* carrying the
evidence that supports it, the evidence that contradicts it, a confidence
band, the rule that produced it, when it was last observed and its review
status.

Two honesty rules are enforced structurally, not by convention:

* **Weak evidence never becomes identity.**  A chipset (SoC) observation can
  support ``uses_soc`` but contributes nothing to ``manufactured_by``,
  ``uses_firmware_family`` or ``rebranded_from``.  A similar chipset can
  therefore never create a ``same_firmware`` relationship.
* **No false precision.**  Hypotheses expose a calibrated confidence *band*
  (``unknown``/``low``/``medium``/``high``/``confirmed``), never a bare
  percentage.  Weights rank evidence; they are not probabilities.

Evidence is graded by kind.  A relationship type only accepts the evidence
kinds that can actually speak to it (see :data:`RELATIONSHIP_EVIDENCE_POLICY`);
evidence of an irrelevant kind is recorded but does not raise confidence.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

# --------------------------------------------------------------------------- vocabulary

#: Relationship types from the vendor/OEM intelligence plan (§5).
RELATIONSHIP_TYPES: tuple[str, ...] = (
    "retail_brand_of",
    "manufactured_by",
    "platform_by",
    "uses_soc",
    "uses_firmware_family",
    "shares_protocol_family",
    "compatible_with",
    "rebranded_from",
    "successor_to",
    "operated_by",
)

#: Relationships that assert lineage/identity.  They need identity-grade
#: evidence; weak indicators alone can never promote them to an edge.
IDENTITY_RELATIONSHIPS: frozenset[str] = frozenset(
    {
        "retail_brand_of",
        "manufactured_by",
        "platform_by",
        "rebranded_from",
        "successor_to",
        "operated_by",
    }
)

#: Relationships about technical composition/behaviour rather than identity.
TECHNICAL_RELATIONSHIPS: frozenset[str] = frozenset(
    {"uses_soc", "uses_firmware_family", "shares_protocol_family", "compatible_with"}
)

#: Predicates that must never be created as graph edges at all.  ``same_firmware``
#: is the classic weak-evidence trap: a shared chipset is not shared firmware.
FORBIDDEN_PREDICATES: frozenset[str] = frozenset(
    {"same_firmware", "identical_firmware", "same_hardware", "same_brand", "same_device"}
)

#: Evidence kinds an observation can carry.
EVIDENCE_KINDS: tuple[str, ...] = (
    "authoritative_field",       # ONVIF manufacturer/model/firmware + serial
    "manufacturer_documentation",
    "firmware_string",
    "model_string",
    "onvif_field",
    "tls_certificate",
    "protocol_behavior",
    "http_body",
    "http_header",
    "ssdp",
    "mdns",
    "snmp",
    "mac_oui",
    "port",
    "chipset",                   # SoC / chipset hint
    "alias",                     # name only, a lookup convenience
)

#: Evidence kinds that describe a name or a very generic signal.  Alone they
#: can only ever produce a ``low`` band.
WEAK_EVIDENCE_KINDS: frozenset[str] = frozenset(
    {"mac_oui", "port", "alias", "http_header", "ssdp", "mdns", "snmp", "chipset"}
)

#: Evidence kinds that can carry authoritative identity when the source is.
AUTHORITATIVE_EVIDENCE_KINDS: frozenset[str] = frozenset(
    {"authoritative_field", "manufacturer_documentation"}
)

#: Which evidence kinds may speak to each relationship.  A kind absent from a
#: relationship's set is recorded for audit but contributes zero confidence.
RELATIONSHIP_EVIDENCE_POLICY: dict[str, frozenset[str]] = {
    "retail_brand_of": frozenset(
        {"authoritative_field", "manufacturer_documentation", "tls_certificate", "onvif_field"}
    ),
    "manufactured_by": frozenset(
        {
            "authoritative_field",
            "manufacturer_documentation",
            "firmware_string",
            "tls_certificate",
            "onvif_field",
        }
    ),
    "platform_by": frozenset(
        {"authoritative_field", "manufacturer_documentation", "firmware_string", "onvif_field"}
    ),
    "uses_soc": frozenset({"chipset", "firmware_string", "authoritative_field", "model_string"}),
    "uses_firmware_family": frozenset(
        {"firmware_string", "authoritative_field", "manufacturer_documentation", "model_string"}
    ),
    "shares_protocol_family": frozenset(
        {"protocol_behavior", "http_header", "http_body", "onvif_field", "ssdp", "mdns", "port"}
    ),
    "compatible_with": frozenset(
        {"protocol_behavior", "onvif_field", "http_body", "http_header", "ssdp", "mdns", "port"}
    ),
    "rebranded_from": frozenset(
        {"authoritative_field", "manufacturer_documentation", "firmware_string", "tls_certificate"}
    ),
    "successor_to": frozenset(
        {"authoritative_field", "manufacturer_documentation", "model_string", "firmware_string"}
    ),
    "operated_by": frozenset(
        {"authoritative_field", "manufacturer_documentation", "protocol_behavior", "tls_certificate"}
    ),
}

#: Rule identifiers and versions, so a hypothesis can cite how it was made.
RULE_IDENTITY_AUTHORITATIVE = "oem.identity.authoritative"
RULE_IDENTITY_SPECIFIC = "oem.identity.specific"
RULE_TECHNICAL_CHIPSET = "oem.tech.soc"
RULE_TECHNICAL_PROTOCOL = "oem.tech.protocol"
RULE_TECHNICAL_FIRMWARE = "oem.tech.firmware"
RULE_VERSION = 1


class ConfidenceBand(str, Enum):
    """Calibrated confidence labels - deliberately not percentages."""

    UNKNOWN = "unknown"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CONFIRMED = "confirmed"

    @property
    def rank(self) -> int:
        return _BAND_RANK[self]


_BAND_RANK: dict[ConfidenceBand, int] = {
    ConfidenceBand.UNKNOWN: 0,
    ConfidenceBand.LOW: 1,
    ConfidenceBand.MEDIUM: 2,
    ConfidenceBand.HIGH: 3,
    ConfidenceBand.CONFIRMED: 4,
}

REVIEW_STATUSES: tuple[str, ...] = ("unreviewed", "provisional", "reviewed", "rejected", "deprecated")


# --------------------------------------------------------------------------- evidence


@dataclass(frozen=True, slots=True)
class EvidenceItem:
    """One observation supporting or contradicting a relationship.

    ``polarity`` is ``+1`` for support and ``-1`` for contradiction.  ``weight``
    ranks the evidence; it is never rendered as a probability.
    """

    kind: str
    value: str
    weight: float = 0.5
    source: str = ""
    observed_at: str | None = None
    polarity: int = 1
    note: str = ""

    def __post_init__(self) -> None:
        if self.kind not in EVIDENCE_KINDS:
            raise ValueError(f"unknown evidence kind: {self.kind!r}")
        if isinstance(self.weight, bool) or not 0.0 <= float(self.weight) <= 1.0:
            raise ValueError(f"evidence weight out of range: {self.weight!r}")
        if self.polarity not in (1, -1):
            raise ValueError("evidence polarity must be +1 or -1")

    @property
    def supports(self) -> bool:
        return self.polarity > 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "value": self.value,
            "weight": self.weight,
            "source": self.source,
            "observed_at": self.observed_at,
            "polarity": self.polarity,
            "note": self.note,
        }


@dataclass(frozen=True, slots=True)
class ValidityInterval:
    """When a relationship claim is believed to hold (open-ended when null)."""

    valid_from: str | None = None
    valid_to: str | None = None

    def is_active(self, on: str | None = None) -> bool:
        if on is None:
            return self.valid_to is None
        if self.valid_from and on < self.valid_from:
            return False
        return not (self.valid_to and on > self.valid_to)

    def to_dict(self) -> dict[str, Any]:
        return {"valid_from": self.valid_from, "valid_to": self.valid_to}


@dataclass(frozen=True, slots=True)
class OverrideRecord:
    """One manual correction applied to a hypothesis."""

    actor: str
    at: str
    previous_band: ConfidenceBand
    new_band: ConfidenceBand
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "actor": self.actor,
            "at": self.at,
            "previous_band": self.previous_band.value,
            "new_band": self.new_band.value,
            "reason": self.reason,
        }


# --------------------------------------------------------------------------- confidence


def _kind_strength(predicate: str, kind: str) -> int:
    """How specific ``kind`` is for ``predicate`` (0 = irrelevant, 1..3).

    This is where the "chipset is not firmware" rule lives: ``chipset`` is a
    strong signal for ``uses_soc`` and scores zero for every identity
    relationship and for ``uses_firmware_family``.
    """
    if kind not in RELATIONSHIP_EVIDENCE_POLICY.get(predicate, frozenset()):
        return 0
    if kind in AUTHORITATIVE_EVIDENCE_KINDS:
        return 3
    if predicate == "uses_soc" and kind == "chipset":
        # Specific to a SoC claim, but not authoritative identity evidence.
        return 2
    if kind == "firmware_string":
        return 3
    if kind in {"model_string", "onvif_field", "tls_certificate", "protocol_behavior", "http_body"}:
        return 2
    return 1


def assess_confidence(
    predicate: str,
    evidence: Iterable[EvidenceItem],
    *,
    contradictions: Iterable[EvidenceItem] = (),
) -> tuple[ConfidenceBand, str]:
    """Return ``(band, rationale)`` for one relationship hypothesis.

    The rationale explains *why* the band was assigned in terms of evidence
    kinds and counts.  No numeric probability is produced or implied.
    """
    if predicate in FORBIDDEN_PREDICATES:
        return ConfidenceBand.UNKNOWN, f"{predicate} is never asserted from indirect evidence"

    items = list(evidence)
    supporting = [item for item in items if item.supports]
    against = [item for item in items if not item.supports] + list(contradictions)

    if not supporting:
        return ConfidenceBand.UNKNOWN, "no supporting evidence"

    effective = [item for item in supporting if _kind_strength(predicate, item.kind) > 0]
    if not effective:
        kinds = ", ".join(sorted({item.kind for item in supporting}))
        if predicate == "uses_firmware_family":
            # A shared chipset is not shared firmware: this stays unknown.
            return (
                ConfidenceBand.UNKNOWN,
                f"evidence kinds [{kinds}] cannot establish firmware identity",
            )
        if all(item.kind in WEAK_EVIDENCE_KINDS for item in supporting):
            return (
                ConfidenceBand.LOW,
                f"generic indicators only [{kinds}]; not identity evidence",
            )
        return (
            ConfidenceBand.UNKNOWN,
            f"evidence kinds [{kinds}] cannot speak to {predicate}",
        )

    support_weight = sum(float(item.weight) for item in effective)
    against_weight = sum(float(item.weight) for item in against)
    strengths = [_kind_strength(predicate, item.kind) for item in effective]
    distinct_kinds = len({item.kind for item in effective})
    strong = max(strengths)

    # Contradiction dominates: never report a positive band over louder against.
    if against and against_weight >= support_weight:
        return (
            ConfidenceBand.UNKNOWN,
            f"contradictory evidence ({against_weight:.2f}) outweighs support "
            f"({support_weight:.2f})",
        )

    if strong >= 3 and distinct_kinds >= 2:
        band = ConfidenceBand.CONFIRMED
        rationale = "authoritative evidence plus independent corroboration"
    elif strong >= 3:
        band = ConfidenceBand.HIGH
        rationale = "single authoritative observation"
    elif strong >= 2 and distinct_kinds >= 2:
        band = ConfidenceBand.HIGH
        rationale = "multiple independent specific indicators"
    elif strong >= 2 or distinct_kinds >= 2:
        band = ConfidenceBand.MEDIUM
        rationale = "compatible but non-unique indicators"
    else:
        band = ConfidenceBand.LOW
        rationale = "generic indicator only"

    if against:
        # Downgrade one band and say so; conflicts are never hidden.
        downgraded = _downgrade(band)
        return (
            downgraded,
            f"{rationale}; downgraded from {band.value} by conflicting evidence "
            f"({against_weight:.2f} < support {support_weight:.2f})",
        )
    return band, rationale


def _downgrade(band: ConfidenceBand) -> ConfidenceBand:
    order = [
        ConfidenceBand.CONFIRMED,
        ConfidenceBand.HIGH,
        ConfidenceBand.MEDIUM,
        ConfidenceBand.LOW,
        ConfidenceBand.UNKNOWN,
    ]
    index = order.index(band)
    return order[min(index + 1, len(order) - 1)]


def _rule_for(predicate: str, band: ConfidenceBand) -> str:
    if predicate in IDENTITY_RELATIONSHIPS:
        return (
            RULE_IDENTITY_AUTHORITATIVE
            if band in (ConfidenceBand.CONFIRMED, ConfidenceBand.HIGH)
            else RULE_IDENTITY_SPECIFIC
        )
    if predicate == "uses_soc":
        return RULE_TECHNICAL_CHIPSET
    if predicate == "uses_firmware_family":
        return RULE_TECHNICAL_FIRMWARE
    return RULE_TECHNICAL_PROTOCOL


# --------------------------------------------------------------------------- hypothesis


@dataclass(slots=True)
class RelationshipHypothesis:
    """A candidate relationship plus everything needed to audit it."""

    subject_id: str
    predicate: str
    object_id: str
    evidence: list[EvidenceItem] = field(default_factory=list)
    contradictory: list[EvidenceItem] = field(default_factory=list)
    band: ConfidenceBand = ConfidenceBand.UNKNOWN
    rationale: str = ""
    rule_id: str = ""
    rule_version: int = RULE_VERSION
    last_observed: str | None = None
    alternatives: list[RelationshipHypothesis] = field(default_factory=list)
    override_history: list[OverrideRecord] = field(default_factory=list)
    review_status: str = "unreviewed"
    validity: ValidityInterval = field(default_factory=ValidityInterval)
    source: str = ""

    @classmethod
    def build(
        cls,
        subject_id: str,
        predicate: str,
        object_id: str,
        evidence: Iterable[EvidenceItem],
        *,
        contradictions: Iterable[EvidenceItem] = (),
        last_observed: str | None = None,
        review_status: str = "unreviewed",
        validity: ValidityInterval | None = None,
        source: str = "",
    ) -> RelationshipHypothesis:
        """Assess ``evidence`` and return a fully populated hypothesis."""
        items = list(evidence)
        against = list(contradictions)
        band, rationale = assess_confidence(predicate, items, contradictions=against)
        observed = [item.observed_at for item in items + against if item.observed_at]
        if last_observed is None and observed:
            last_observed = max(observed)
        return cls(
            subject_id=subject_id,
            predicate=predicate,
            object_id=object_id,
            evidence=items,
            contradictory=against,
            band=band,
            rationale=rationale,
            rule_id=_rule_for(predicate, band),
            rule_version=RULE_VERSION,
            last_observed=last_observed,
            review_status=review_status if review_status in REVIEW_STATUSES else "unreviewed",
            validity=validity or ValidityInterval(),
            source=source,
        )

    # ------------------------------------------------------------------ properties
    @property
    def key(self) -> tuple[str, str, str]:
        return (self.subject_id, self.predicate, self.object_id)

    @property
    def supported_by(self) -> list[EvidenceItem]:
        return [item for item in self.evidence if item.supports]

    @property
    def conflicts(self) -> list[EvidenceItem]:
        return [item for item in self.evidence if not item.supports] + list(self.contradictory)

    @property
    def is_identity(self) -> bool:
        return self.predicate in IDENTITY_RELATIONSHIPS

    @property
    def is_promotable(self) -> bool:
        """Whether this hypothesis may become a graph edge.

        Identity relationships require at least ``medium`` confidence;
        technical relationships may be promoted from ``low``.  Forbidden
        predicates are never promotable.
        """
        if self.predicate in FORBIDDEN_PREDICATES or self.band is ConfidenceBand.UNKNOWN:
            return False
        if self.is_identity:
            return self.band.rank >= ConfidenceBand.MEDIUM.rank
        return True

    # ------------------------------------------------------------------ mutation
    def apply_override(
        self, band: ConfidenceBand, *, actor: str, at: str, reason: str = ""
    ) -> None:
        """Record and apply a manual override (the history is preserved)."""
        self.override_history.append(
            OverrideRecord(
                actor=actor,
                at=at,
                previous_band=self.band,
                new_band=band,
                reason=reason,
            )
        )
        self.band = band
        self.rationale = f"manual override by {actor}: {reason or 'no reason given'}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject_id": self.subject_id,
            "predicate": self.predicate,
            "object_id": self.object_id,
            "confidence_band": self.band.value,
            "rationale": self.rationale,
            "evidence": [item.to_dict() for item in self.evidence],
            "contradictory_evidence": [item.to_dict() for item in self.contradictory],
            "rule_id": self.rule_id,
            "rule_version": self.rule_version,
            "last_observed": self.last_observed,
            "alternatives": [
                {
                    "object_id": alt.object_id,
                    "confidence_band": alt.band.value,
                    "rationale": alt.rationale,
                }
                for alt in self.alternatives
            ],
            "override_history": [record.to_dict() for record in self.override_history],
            "review_status": self.review_status,
            "validity": self.validity.to_dict(),
            "source": self.source,
        }


# --------------------------------------------------------------------------- graph


@dataclass(slots=True)
class OEMGraph:
    """Directed multi-graph of vendor/OEM identity hypotheses.

    Hypotheses are always retained (``hypotheses``); only those that clear
    :attr:`RelationshipHypothesis.is_promotable` become edges (``edges``).
    Rejected proposals stay queryable so a reviewer can see what evidence was
    considered insufficient.
    """

    _hypotheses: dict[tuple[str, str, str], RelationshipHypothesis] = field(default_factory=dict)
    _edges: dict[tuple[str, str, str], RelationshipHypothesis] = field(default_factory=dict)

    # ------------------------------------------------------------------ adding
    def propose(self, hypothesis: RelationshipHypothesis) -> bool:
        """Record ``hypothesis``; return whether it was promoted to an edge."""
        if hypothesis.predicate not in RELATIONSHIP_TYPES and (
            hypothesis.predicate not in FORBIDDEN_PREDICATES
        ):
            raise ValueError(f"unknown relationship type: {hypothesis.predicate!r}")
        self._hypotheses[hypothesis.key] = hypothesis
        if hypothesis.is_promotable:
            self._edges[hypothesis.key] = hypothesis
        else:
            self._edges.pop(hypothesis.key, None)
        self._refresh_alternatives()
        return hypothesis.key in self._edges

    def add_edge(self, hypothesis: RelationshipHypothesis) -> bool:
        """Alias for :meth:`propose` kept for readable call sites."""
        return self.propose(hypothesis)

    def reject(self, key: tuple[str, str, str], *, reason: str = "") -> None:
        """Drop an edge but keep the hypothesis for the audit trail."""
        self._edges.pop(key, None)
        hypothesis = self._hypotheses.get(key)
        if hypothesis is not None and reason:
            hypothesis.rationale = f"rejected: {reason}"

    # ------------------------------------------------------------------ querying
    def hypotheses(
        self,
        subject: str | None = None,
        predicate: str | None = None,
    ) -> list[RelationshipHypothesis]:
        return [
            hyp
            for key, hyp in sorted(self._hypotheses.items())
            if (subject is None or key[0] == subject)
            and (predicate is None or key[1] == predicate)
        ]

    def edges(
        self,
        subject: str | None = None,
        predicate: str | None = None,
    ) -> list[RelationshipHypothesis]:
        return [
            hyp
            for key, hyp in sorted(self._edges.items())
            if (subject is None or key[0] == subject)
            and (predicate is None or key[1] == predicate)
        ]

    def rejected(
        self,
        subject: str | None = None,
        predicate: str | None = None,
    ) -> list[RelationshipHypothesis]:
        return [
            hyp
            for key, hyp in sorted(self._hypotheses.items())
            if key not in self._edges
            and (subject is None or key[0] == subject)
            and (predicate is None or key[1] == predicate)
        ]

    def neighbors(self, node: str, predicate: str | None = None) -> list[str]:
        """Objects reachable from ``node`` over promoted edges."""
        found: list[str] = []
        for (subject, _pred, obj), _hyp in sorted(self._edges.items()):
            if subject == node and (predicate is None or _pred == predicate) and obj not in found:
                found.append(obj)
        return found

    def conflicts(self) -> list[dict[str, Any]]:
        """Subject/predicate pairs with more than one promoted object.

        Conflicting indicators are surfaced, never silently resolved.
        """
        grouped: dict[tuple[str, str], list[RelationshipHypothesis]] = {}
        for (subject, predicate, _obj), hyp in self._edges.items():
            grouped.setdefault((subject, predicate), []).append(hyp)
        out: list[dict[str, Any]] = []
        for (subject, predicate), hyps in sorted(grouped.items()):
            if len(hyps) < 2:
                continue
            out.append(
                {
                    "subject_id": subject,
                    "predicate": predicate,
                    "candidates": [
                        {"object_id": h.object_id, "confidence_band": h.band.value}
                        for h in sorted(hyps, key=lambda h: (-h.band.rank, h.object_id))
                    ],
                }
            )
        return out

    def _refresh_alternatives(self) -> None:
        grouped: dict[tuple[str, str], list[RelationshipHypothesis]] = {}
        for (subject, predicate, _obj), hyp in self._hypotheses.items():
            grouped.setdefault((subject, predicate), []).append(hyp)
        for group in grouped.values():
            ranked = sorted(group, key=lambda h: (-h.band.rank, h.object_id))
            for hyp in group:
                hyp.alternatives = [other for other in ranked if other is not hyp][:4]

    def to_dict(self) -> dict[str, Any]:
        return {
            "edges": [hyp.to_dict() for hyp in self.edges()],
            "hypotheses": [hyp.to_dict() for hyp in self.hypotheses()],
            "rejected": [hyp.to_dict() for hyp in self.rejected()],
            "conflicts": self.conflicts(),
        }

    def __len__(self) -> int:
        return len(self._edges)


def build_graph(hypotheses: Iterable[RelationshipHypothesis]) -> OEMGraph:
    """Convenience: propose many hypotheses into a fresh graph."""
    graph = OEMGraph()
    for hypothesis in hypotheses:
        graph.propose(hypothesis)
    return graph
