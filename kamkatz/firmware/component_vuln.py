"""Correlate firmware SBOM components to vulnerabilities via the vuln engine.

This module is the bridge between the firmware SBOM and the normalized
vulnerability engine (:mod:`kamkatz.vuln.matching`,
:mod:`kamkatz.vuln.findings`, :mod:`kamkatz.vuln.version_match`).  It does not
re-implement matching and it never declares a component vulnerable on its own.

The rules it enforces:

* only a component whose version is *exactly* established takes part - a
  filename-derived or otherwise uncertain version is recorded as uncertain and
  produces no finding at all;
* a correlation is emitted only when version-bearing evidence
  (``purl`` or ``component-version``) matched, so a name-only or fuzzy string
  hit can never become a vulnerability claim;
* the vulnerability engine's conservative finding state is preserved verbatim;
* ``present-unused`` (the vulnerable code exists in the image but no observed
  service starts it) is tracked separately from ``reachable``;
* affected/fixed status is recorded with its uncertainty, because a version
  string cannot prove that a vendor did or did not backport a patch.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..vuln.findings import build_finding
from ..vuln.matching import (
    AdvisorySpec,
    AssetSpec,
    ComponentSpec,
    MatchStage,
    run_staged_match,
)
from ..vuln.version_match import VersionState, evaluate_range
from .inventory import FirmwareInventory
from .sbom import SBOMComponent

#: Where the vulnerable code sits relative to the running image.
EXPOSURE_REACHABLE = "reachable"
EXPOSURE_PRESENT_UNUSED = "present-unused"

#: Version-bearing component bases: only these prove applicability.
_VERSION_BASES = frozenset({"purl", "component-version"})

_FIXED_BACKPORT_NOTE = (
    "the version is at or above the declared fixed release, but vendor backports are "
    "not visible in version strings - verify the patch, not just the version"
)
_AFFECTED_BACKPORT_NOTE = (
    "the version is inside the declared affected range; a vendor backport could still "
    "have fixed it, so treat this as an upper bound on exposure"
)
_UNKNOWN_RANGE_NOTE = "the component version could not be ordered against the advisory range"
_NO_RANGE_NOTE = "the advisory declares no affected-version range"


@dataclass(frozen=True, slots=True)
class ComponentCorrelation:
    """One advisory correlated to one SBOM component, with its limits."""

    component_name: str
    component_version: str
    evidence_path: str
    detection_method: str
    version_confidence: str
    advisory_id: str
    cve: str
    finding_state: str
    exposure: str
    fixed_version_state: str
    fixed_version_note: str
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "component_name": self.component_name,
            "component_version": self.component_version,
            "evidence_path": self.evidence_path,
            "detection_method": self.detection_method,
            "version_confidence": self.version_confidence,
            "advisory_id": self.advisory_id,
            "cve": self.cve,
            "finding_state": self.finding_state,
            "exposure": self.exposure,
            "fixed_version_state": self.fixed_version_state,
            "fixed_version_note": self.fixed_version_note,
            "rationale": self.rationale,
        }


@dataclass(frozen=True, slots=True)
class ComponentVulnReport:
    """Correlated components split by exposure, plus the ones left uncertain."""

    source_sha256: str = ""
    correlations: tuple[ComponentCorrelation, ...] = ()
    reachable: tuple[ComponentCorrelation, ...] = ()
    present_unused: tuple[ComponentCorrelation, ...] = ()
    uncertain: tuple[SBOMComponent, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_sha256": self.source_sha256,
            "correlations": [item.to_dict() for item in self.correlations],
            "reachable": [item.to_dict() for item in self.reachable],
            "present_unused": [item.to_dict() for item in self.present_unused],
            "uncertain": [component.to_dict() for component in self.uncertain],
        }


def correlate_components(
    components: tuple[SBOMComponent, ...] | list[SBOMComponent],
    advisories: tuple[AdvisorySpec, ...] | list[AdvisorySpec],
    *,
    reachable_names: tuple[str, ...] | set[str] | frozenset[str] = (),
    source_sha256: str = "",
) -> ComponentVulnReport:
    """Correlate exact-version components to advisories through the vuln engine."""
    reachable = {str(name).strip().lower() for name in reachable_names if str(name).strip()}
    correlations: dict[tuple[str, str], ComponentCorrelation] = {}
    uncertain: dict[tuple[str, str, str], SBOMComponent] = {}

    for component in sorted(
        components,
        key=lambda item: (item.name.lower(), item.version, item.evidence_path),
    ):
        if not component.version or component.version_confidence != "exact":
            uncertain[(component.name.lower(), component.version, component.evidence_path)] = component
            continue
        spec = ComponentSpec(
            name=component.name,
            version=component.version,
            purl=component.identifier,
        )
        asset = AssetSpec(
            asset_id=source_sha256 or "firmware",
            components=(spec,),
        )
        for advisory in sorted(advisories, key=lambda item: item.advisory_id):
            result = run_staged_match(asset, advisory)
            version_evidence = [
                match
                for match in result.positive_matches
                if match.stage is MatchStage.COMPONENT_SBOM and match.basis in _VERSION_BASES
            ]
            if not version_evidence:
                continue
            finding = build_finding(
                result,
                advisory,
                asset,
                component_ref=component.identifier,
            )
            fixed_state, fixed_note = _fixed_version_state(component.version, advisory)
            exposure = (
                EXPOSURE_REACHABLE
                if component.name.strip().lower() in reachable
                else EXPOSURE_PRESENT_UNUSED
            )
            correlation = ComponentCorrelation(
                component_name=component.name,
                component_version=component.version,
                evidence_path=component.evidence_path,
                detection_method=component.detection_method,
                version_confidence=component.version_confidence,
                advisory_id=advisory.advisory_id,
                cve=advisory.cve,
                finding_state=finding.technical_state.value,
                exposure=exposure,
                fixed_version_state=fixed_state,
                fixed_version_note=fixed_note,
                rationale=finding.applicability_rationale,
            )
            correlations.setdefault((component.name.lower(), advisory.advisory_id), correlation)

    ordered = tuple(
        sorted(
            correlations.values(),
            key=lambda item: (
                item.component_name.lower(),
                item.advisory_id,
                item.component_version,
            ),
        )
    )
    return ComponentVulnReport(
        source_sha256=source_sha256,
        correlations=ordered,
        reachable=tuple(item for item in ordered if item.exposure == EXPOSURE_REACHABLE),
        present_unused=tuple(item for item in ordered if item.exposure == EXPOSURE_PRESENT_UNUSED),
        uncertain=tuple(
            sorted(
                uncertain.values(),
                key=lambda item: (item.name.lower(), item.version, item.evidence_path),
            )
        ),
    )


def correlate_inventory(
    inventory: FirmwareInventory,
    advisories: tuple[AdvisorySpec, ...] | list[AdvisorySpec],
) -> ComponentVulnReport:
    """Correlate an inventory's components, treating network-facing servers as reachable."""
    reachable = set(inventory.network_component_names())
    reachable.update(name.lower() for name in inventory.services)
    return correlate_components(
        inventory.components,
        advisories,
        reachable_names=reachable,
        source_sha256=inventory.source_sha256,
    )


def _fixed_version_state(version: str, advisory: AdvisorySpec) -> tuple[str, str]:
    """Classify ``version`` against the advisory's ranges without guessing."""
    if not advisory.version_ranges:
        return "not-declared", _NO_RANGE_NOTE
    states: list[VersionState] = []
    for spec in advisory.version_ranges:
        evaluation = evaluate_range(
            version,
            scheme=spec.scheme or None,
            affected_from=spec.affected_from,
            affected_to=spec.affected_to,
            fixed_from=spec.fixed_from,
        )
        states.append(evaluation.state)
    if VersionState.IN_RANGE in states:
        return "affected", _AFFECTED_BACKPORT_NOTE
    if VersionState.FIXED in states:
        return "fixed", _FIXED_BACKPORT_NOTE
    if VersionState.UNKNOWN in states:
        return "unknown", _UNKNOWN_RANGE_NOTE
    return "not-affected", "the version is provably outside the declared affected window"


__all__ = [
    "EXPOSURE_PRESENT_UNUSED",
    "EXPOSURE_REACHABLE",
    "ComponentCorrelation",
    "ComponentVulnReport",
    "correlate_components",
    "correlate_inventory",
]
