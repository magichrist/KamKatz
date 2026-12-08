"""Unit tests for the evidence-based OEM identity graph.

The central honesty rule: weak evidence (a shared chipset, an OUI, a port) may
never be promoted to an identity relationship or to a firmware-identity claim.
"""

from __future__ import annotations

import pytest

from kamkatz.fingerprint.oem_graph import (
    FORBIDDEN_PREDICATES,
    RELATIONSHIP_TYPES,
    ConfidenceBand,
    EvidenceItem,
    OEMGraph,
    RelationshipHypothesis,
    ValidityInterval,
    assess_confidence,
    build_graph,
)


def _evidence(kind: str, value: str = "x", weight: float = 0.6, **kwargs) -> EvidenceItem:
    return EvidenceItem(kind=kind, value=value, weight=weight, source="test:fixture", **kwargs)


# --------------------------------------------------------------------- vocabulary


def test_relationship_vocabulary_matches_the_plan() -> None:
    assert set(RELATIONSHIP_TYPES) == {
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
    }
    assert "same_firmware" in FORBIDDEN_PREDICATES


def test_evidence_kind_and_weight_are_validated() -> None:
    with pytest.raises(ValueError):
        EvidenceItem(kind="made-up", value="x")
    with pytest.raises(ValueError):
        EvidenceItem(kind="chipset", value="x", weight=1.5)
    with pytest.raises(ValueError):
        EvidenceItem(kind="chipset", value="x", polarity=0)


# --------------------------------------------------------------------- weak evidence


def test_chipset_alone_can_never_create_a_firmware_identity() -> None:
    band, rationale = assess_confidence("uses_firmware_family", [_evidence("chipset", "Hi3516")])
    assert band is ConfidenceBand.UNKNOWN
    assert "firmware identity" in rationale

    graph = OEMGraph()
    promoted = graph.propose(
        RelationshipHypothesis.build(
            "vendor-a", "uses_firmware_family", "vendor-b", [_evidence("chipset", "Hi3516")]
        )
    )
    assert promoted is False
    assert graph.edges() == []
    assert len(graph.rejected()) == 1


def test_chipset_alone_can_never_create_same_firmware() -> None:
    graph = OEMGraph()
    promoted = graph.propose(
        RelationshipHypothesis.build(
            "vendor-a", "same_firmware", "vendor-b", [_evidence("chipset", "Hi3516")]
        )
    )
    assert promoted is False
    assert graph.edges() == []
    assert graph.hypotheses()[0].band is ConfidenceBand.UNKNOWN


def test_chipset_alone_never_confirms_identity() -> None:
    band, _ = assess_confidence("manufactured_by", [_evidence("chipset", "Hi3516")])
    assert band is not ConfidenceBand.CONFIRMED
    assert band.rank <= ConfidenceBand.LOW.rank
    graph = build_graph(
        [
            RelationshipHypothesis.build(
                "brand-x", "manufactured_by", "oem-y", [_evidence("chipset", "Hi3516")]
            )
        ]
    )
    assert graph.edges() == []


def test_alias_alone_never_confirms_identity() -> None:
    band, _ = assess_confidence("platform_by", [_evidence("alias", "RetailX")])
    assert band.rank <= ConfidenceBand.LOW.rank
    graph = build_graph(
        [RelationshipHypothesis.build("retailx", "platform_by", "xiongmai", [_evidence("alias")])]
    )
    assert graph.edges() == []


def test_chipset_is_valid_evidence_for_uses_soc() -> None:
    band, _ = assess_confidence("uses_soc", [_evidence("chipset", "Hi3516", 0.7)])
    assert band is ConfidenceBand.MEDIUM
    graph = build_graph(
        [RelationshipHypothesis.build("cam", "uses_soc", "hisilicon", [_evidence("chipset")])]
    )
    assert graph.neighbors("cam") == ["hisilicon"]


# --------------------------------------------------------------------- confidence bands


def test_authoritative_field_plus_corroboration_is_confirmed() -> None:
    band, rationale = assess_confidence(
        "manufactured_by",
        [
            _evidence("authoritative_field", "ONVIF Manufacturer=Acme", 0.9),
            _evidence("onvif_field", "Model ACME-1", 0.6),
        ],
    )
    assert band is ConfidenceBand.CONFIRMED
    assert "corroboration" in rationale


def test_single_authoritative_observation_is_high_not_confirmed() -> None:
    band, _ = assess_confidence("manufactured_by", [_evidence("authoritative_field", weight=0.9)])
    assert band is ConfidenceBand.HIGH


def test_generic_indicator_is_low() -> None:
    band, _ = assess_confidence("compatible_with", [_evidence("port", "80")])
    assert band is ConfidenceBand.LOW


def test_generic_identity_indicator_is_not_promoted() -> None:
    hypothesis = RelationshipHypothesis.build(
        "a", "manufactured_by", "b", [_evidence("port", "80")]
    )
    assert hypothesis.band is ConfidenceBand.LOW
    assert hypothesis.is_promotable is False


# --------------------------------------------------------------------- conflicts


def test_contradictory_evidence_downgrades_and_is_surfaced() -> None:
    hypothesis = RelationshipHypothesis.build(
        "brand-x",
        "manufactured_by",
        "oem-a",
        [
            _evidence("authoritative_field", "manufacturer=OEM-A", 0.9),
            _evidence("onvif_field", "model=A", 0.6),
        ],
        contradictions=[_evidence("manufacturer_documentation", "actually OEM-B", 0.4)],
    )
    assert hypothesis.band is ConfidenceBand.HIGH  # downgraded from confirmed
    assert hypothesis.rationale.startswith("authoritative evidence")
    assert "conflicting evidence" in hypothesis.rationale
    assert len(hypothesis.conflicts) == 1
    payload = hypothesis.to_dict()
    assert payload["contradictory_evidence"][0]["value"] == "actually OEM-B"


def test_outweighing_contradiction_yields_unknown() -> None:
    hypothesis = RelationshipHypothesis.build(
        "brand-x",
        "manufactured_by",
        "oem-a",
        [_evidence("onvif_field", "A", 0.3)],
        contradictions=[_evidence("manufacturer_documentation", "B", 0.9)],
    )
    assert hypothesis.band is ConfidenceBand.UNKNOWN
    assert hypothesis.is_promotable is False


def test_graph_surfaces_conflicting_edges_between_candidates() -> None:
    graph = build_graph(
        [
            RelationshipHypothesis.build(
                "brand-x", "manufactured_by", "oem-a", [_evidence("authoritative_field", "A", 0.9)]
            ),
            RelationshipHypothesis.build(
                "brand-x", "manufactured_by", "oem-b", [_evidence("onvif_field", "B", 0.7)]
            ),
        ]
    )
    conflicts = graph.conflicts()
    assert len(conflicts) == 1
    assert conflicts[0]["subject_id"] == "brand-x"
    assert {c["object_id"] for c in conflicts[0]["candidates"]} == {"oem-a", "oem-b"}


# --------------------------------------------------------------------- alternatives / audit


def test_alternatives_are_ranked_per_subject_and_predicate() -> None:
    graph = build_graph(
        [
            RelationshipHypothesis.build(
                "brand-x", "manufactured_by", "oem-a", [_evidence("authoritative_field", "A", 0.9)]
            ),
            RelationshipHypothesis.build(
                "brand-x", "manufactured_by", "oem-b", [_evidence("onvif_field", "B", 0.7)]
            ),
        ]
    )
    primary = graph.hypotheses("brand-x", "manufactured_by")[0]
    assert [alt.object_id for alt in primary.alternatives] == ["oem-b"]


def test_hypothesis_carries_rule_metadata_and_no_percentage() -> None:
    hypothesis = RelationshipHypothesis.build(
        "a",
        "manufactured_by",
        "b",
        [_evidence("authoritative_field", "x", 0.9, observed_at="2026-01-02")],
        source="docs:manufacturer",
    )
    payload = hypothesis.to_dict()
    assert payload["confidence_band"] == "high"
    assert payload["rule_id"].startswith("oem.identity.")
    assert payload["rule_version"] >= 1
    assert payload["last_observed"] == "2026-01-02"
    assert payload["source"] == "docs:manufacturer"
    assert not any("probability" in key or key == "score" for key in payload)


def test_manual_override_is_applied_but_history_is_kept() -> None:
    hypothesis = RelationshipHypothesis.build(
        "a", "manufactured_by", "b", [_evidence("port", "80")]
    )
    assert hypothesis.band is ConfidenceBand.LOW
    hypothesis.apply_override(
        ConfidenceBand.MEDIUM, actor="analyst", at="2026-12-08", reason="bench photo"
    )
    assert hypothesis.band is ConfidenceBand.MEDIUM
    assert hypothesis.override_history[0].previous_band is ConfidenceBand.LOW
    assert "analyst" in hypothesis.rationale


def test_validity_interval_gates_edges_in_time() -> None:
    interval = ValidityInterval(valid_from="2025-01-01", valid_to="2025-12-31")
    assert interval.is_active("2025-06-01")
    assert not interval.is_active("2026-01-01")
    assert ValidityInterval().is_active("2030-01-01")


def test_forbidden_predicate_is_never_promoted_even_with_strong_evidence() -> None:
    graph = build_graph(
        [
            RelationshipHypothesis.build(
                "a",
                "identical_firmware",
                "b",
                [_evidence("authoritative_field", "same build string", 0.9)],
            )
        ]
    )
    assert graph.edges() == []
    assert graph.hypotheses()[0].band is ConfidenceBand.UNKNOWN


def test_unknown_relationship_type_is_rejected() -> None:
    graph = OEMGraph()
    with pytest.raises(ValueError):
        graph.propose(RelationshipHypothesis.build("a", "not_a_relation", "b", []))


def test_graph_serializes_edges_hypotheses_and_rejected() -> None:
    graph = build_graph(
        [
            RelationshipHypothesis.build(
                "a", "manufactured_by", "b", [_evidence("authoritative_field", "A", 0.9)]
            ),
            RelationshipHypothesis.build("a", "uses_firmware_family", "c", [_evidence("chipset")]),
        ]
    )
    payload = graph.to_dict()
    assert len(payload["edges"]) == 1
    assert len(payload["hypotheses"]) == 2
    assert len(payload["rejected"]) == 1
    assert len(graph) == 1
