"""Staged product/version correlation pipeline (v3 plan §5).

The pipeline tries, in order:

1. exact vendor/model/product identifier
2. CPE match
3. vendor advisory affected-version range
4. firmware build identifier
5. component/SBOM match
6. service/product signature
7. weak keyword similarity - a **discovery hint only**

Every stage that produces evidence appends a :class:`StageMatch` recording the
stage, a granular basis, the outcome and the evidence it used, so a downstream
finding can explain *why* it exists.  Weak keyword similarity can never make an
advisory applicable: it is recorded with :attr:`StageOutcome.HINT` and excluded
from :attr:`StagedMatchResult.positive_matches`.

A product-string match alone is not proof of vulnerability.  This module only
reports applicability signals; :mod:`kamkatz.vuln.findings` turns them into a
conservative finding state.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum

from ..firmware.version_parser import (
    parse_dahua_firmware,
    parse_hikvision_firmware,
)
from .cpe import CPEVersionState, match_cpe
from .version_match import (
    VersionScheme,
    VersionState,
    detect_scheme,
    evaluate_range,
)


class MatchStage(str, Enum):
    """The seven ordered correlation stages."""

    EXACT_IDENTIFIER = "exact-identifier"
    CPE = "cpe"
    VENDOR_ADVISORY_RANGE = "vendor-advisory-range"
    FIRMWARE_BUILD = "firmware-build"
    COMPONENT_SBOM = "component-sbom"
    SERVICE_SIGNATURE = "service-signature"
    KEYWORD_HINT = "keyword-hint"

    @property
    def order(self) -> int:
        return STAGE_ORDER.index(self)

    @property
    def is_hint(self) -> bool:
        return self is MatchStage.KEYWORD_HINT


#: Stages from strongest/most specific to weakest.
STAGE_ORDER: tuple[MatchStage, ...] = (
    MatchStage.EXACT_IDENTIFIER,
    MatchStage.CPE,
    MatchStage.VENDOR_ADVISORY_RANGE,
    MatchStage.FIRMWARE_BUILD,
    MatchStage.COMPONENT_SBOM,
    MatchStage.SERVICE_SIGNATURE,
    MatchStage.KEYWORD_HINT,
)


class StageOutcome(str, Enum):
    """What one stage concluded."""

    MATCH = "match"
    EXCLUDED = "excluded"
    UNKNOWN = "unknown"
    HINT = "hint"


def _norm_name(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(text or "").lower())


def _tokens(text: str) -> set[str]:
    return {token for token in re.findall(r"[a-z0-9]+", str(text or "").lower()) if len(token) >= 3}


@dataclass(frozen=True, slots=True)
class ComponentSpec:
    """One software component from an SBOM or an advisory."""

    name: str
    version: str = ""
    purl: str = ""

    def to_dict(self) -> dict[str, str]:
        return {"name": self.name, "version": self.version, "purl": self.purl}


@dataclass(frozen=True, slots=True)
class VersionRangeSpec:
    """An affected-version window with an explicit (or auto-detected) scheme."""

    affected_from: str = ""
    affected_to: str = ""
    fixed_from: str = ""
    scheme: str = ""
    source: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "affected_from": self.affected_from,
            "affected_to": self.affected_to,
            "fixed_from": self.fixed_from,
            "scheme": self.scheme,
            "source": self.source,
        }


@dataclass(frozen=True, slots=True)
class AssetSpec:
    """What the assessment knows about one asset, as identity facts only."""

    asset_id: str
    vendor: str = ""
    model: str = ""
    product: str = ""
    firmware: str = ""
    hardware_revision: str = ""
    cpes: tuple[str, ...] = ()
    components: tuple[ComponentSpec, ...] = ()
    services: tuple[str, ...] = ()
    text: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "asset_id": self.asset_id,
            "vendor": self.vendor,
            "model": self.model,
            "product": self.product,
            "firmware": self.firmware,
            "hardware_revision": self.hardware_revision,
            "cpes": list(self.cpes),
            "components": [item.to_dict() for item in self.components],
            "services": list(self.services),
        }


@dataclass(frozen=True, slots=True)
class AdvisorySpec:
    """The matching-relevant projection of one advisory or catalog entry."""

    advisory_id: str
    cve: str = ""
    vendor: str = ""
    product: str = ""
    models: tuple[str, ...] = ()
    cpes: tuple[str, ...] = ()
    version_ranges: tuple[VersionRangeSpec, ...] = ()
    firmware_builds: tuple[str, ...] = ()
    components: tuple[ComponentSpec, ...] = ()
    service_signatures: tuple[str, ...] = ()
    keywords: tuple[str, ...] = ()
    references: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        return {
            "advisory_id": self.advisory_id,
            "cve": self.cve,
            "vendor": self.vendor,
            "product": self.product,
            "models": list(self.models),
            "cpes": list(self.cpes),
            "version_ranges": [item.to_dict() for item in self.version_ranges],
            "firmware_builds": list(self.firmware_builds),
            "components": [item.to_dict() for item in self.components],
            "service_signatures": list(self.service_signatures),
            "keywords": list(self.keywords),
            "references": list(self.references),
        }


@dataclass(frozen=True, slots=True)
class StageMatch:
    """One explainable piece of evidence produced by one stage."""

    stage: MatchStage
    basis: str
    outcome: StageOutcome
    detail: str
    evidence: tuple[str, ...] = ()
    version_state: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "stage": self.stage.value,
            "basis": self.basis,
            "outcome": self.outcome.value,
            "detail": self.detail,
            "evidence": list(self.evidence),
            "version_state": self.version_state,
        }


@dataclass(slots=True)
class StagedMatchResult:
    """Every stage result for one advisory/asset pair."""

    advisory_id: str
    asset_id: str
    matches: list[StageMatch] = field(default_factory=list)

    # -- views --------------------------------------------------------------
    @property
    def positive_matches(self) -> list[StageMatch]:
        """Real matches, excluding discovery-only keyword hints."""
        return [
            item
            for item in self.matches
            if item.outcome is StageOutcome.MATCH and not item.stage.is_hint
        ]

    @property
    def hints(self) -> list[StageMatch]:
        return [item for item in self.matches if item.outcome is StageOutcome.HINT]

    @property
    def exclusions(self) -> list[StageMatch]:
        return [item for item in self.matches if item.outcome is StageOutcome.EXCLUDED]

    @property
    def unknowns(self) -> list[StageMatch]:
        return [item for item in self.matches if item.outcome is StageOutcome.UNKNOWN]

    @property
    def stages(self) -> list[MatchStage]:
        return [item.stage for item in self.positive_matches]

    @property
    def best_stage(self) -> MatchStage | None:
        positive = self.positive_matches
        if not positive:
            return None
        return min((item.stage for item in positive), key=lambda stage: stage.order)

    @property
    def hint_only(self) -> bool:
        """True when the only evidence is weak keyword similarity."""
        return bool(self.hints) and not self.positive_matches

    @property
    def matched(self) -> bool:
        return bool(self.positive_matches)

    @property
    def has_range_unknown(self) -> bool:
        return any(
            item.stage is MatchStage.VENDOR_ADVISORY_RANGE
            and item.outcome is StageOutcome.UNKNOWN
            for item in self.matches
        )

    @property
    def has_range_in_range(self) -> bool:
        return any(
            item.stage is MatchStage.VENDOR_ADVISORY_RANGE
            and item.outcome is StageOutcome.MATCH
            for item in self.matches
        )

    @property
    def has_range_exclusion(self) -> bool:
        return any(
            item.stage is MatchStage.VENDOR_ADVISORY_RANGE
            and item.outcome is StageOutcome.EXCLUDED
            for item in self.matches
        )

    def to_dict(self) -> dict[str, object]:
        return {
            "advisory_id": self.advisory_id,
            "asset_id": self.asset_id,
            "matched": self.matched,
            "hint_only": self.hint_only,
            "best_stage": self.best_stage.value if self.best_stage else None,
            "matches": [item.to_dict() for item in self.matches],
        }


# ------------------------------------------------------------------- stages
def _add(
    matches: list[StageMatch],
    stage: MatchStage,
    basis: str,
    outcome: StageOutcome,
    detail: str,
    *,
    evidence: tuple[str, ...] = (),
    version_state: str = "",
) -> None:
    key = (stage, basis, outcome, detail)
    for existing in matches:
        if (existing.stage, existing.basis, existing.outcome, existing.detail) == key:
            return
    matches.append(
        StageMatch(
            stage=stage,
            basis=basis,
            outcome=outcome,
            detail=detail,
            evidence=evidence,
            version_state=version_state,
        )
    )


def _stage_exact(asset: AssetSpec, advisory: AdvisorySpec, matches: list[StageMatch]) -> None:
    if advisory.vendor and asset.vendor and _norm_name(advisory.vendor) == _norm_name(asset.vendor):
        _add(
            matches,
            MatchStage.EXACT_IDENTIFIER,
            "vendor",
            StageOutcome.MATCH,
            f"vendor {asset.vendor!r} equals advisory vendor {advisory.vendor!r}",
            evidence=(f"asset:vendor={asset.vendor}",),
        )
    for model in advisory.models:
        if asset.model and _norm_name(model) == _norm_name(asset.model):
            _add(
                matches,
                MatchStage.EXACT_IDENTIFIER,
                "model",
                StageOutcome.MATCH,
                f"model {asset.model!r} equals advisory model {model!r}",
                evidence=(f"asset:model={asset.model}",),
            )
    if advisory.product and asset.product and _norm_name(advisory.product) == _norm_name(asset.product):
        _add(
            matches,
            MatchStage.EXACT_IDENTIFIER,
            "product",
            StageOutcome.MATCH,
            f"product {asset.product!r} equals advisory product {advisory.product!r}",
            evidence=(f"asset:product={asset.product}",),
        )


def _stage_cpe(asset: AssetSpec, advisory: AdvisorySpec, matches: list[StageMatch]) -> None:
    if not advisory.cpes:
        return
    if not asset.cpes:
        _add(
            matches,
            MatchStage.CPE,
            "cpe",
            StageOutcome.UNKNOWN,
            "advisory declares CPE identifiers but the asset has none",
        )
        return
    for pattern in advisory.cpes:
        for candidate in asset.cpes:
            result = match_cpe(pattern, candidate)
            if result.matched:
                _add(
                    matches,
                    MatchStage.CPE,
                    "cpe",
                    StageOutcome.MATCH,
                    f"CPE {pattern} matches {candidate}: {result.detail}",
                    evidence=(f"asset:cpe={candidate}", f"advisory:cpe={pattern}"),
                    version_state=result.version_state.value,
                )
            elif result.product_match and result.version_state is CPEVersionState.MISMATCH:
                _add(
                    matches,
                    MatchStage.CPE,
                    "cpe-version",
                    StageOutcome.EXCLUDED,
                    f"CPE product matches {pattern} but version differs: {result.detail}",
                    evidence=(f"asset:cpe={candidate}",),
                    version_state=result.version_state.value,
                )
            elif result.product_match and result.version_state is CPEVersionState.UNKNOWN:
                _add(
                    matches,
                    MatchStage.CPE,
                    "cpe-version",
                    StageOutcome.UNKNOWN,
                    f"CPE product matches {pattern} but version is unknown: {result.detail}",
                    evidence=(f"asset:cpe={candidate}",),
                    version_state=result.version_state.value,
                )


def _firmware_build(text: str, vendor: str) -> str:
    scheme = detect_scheme(text, vendor)
    if scheme is VersionScheme.HIKVISION:
        version = parse_hikvision_firmware(text)
    elif scheme is VersionScheme.DAHUA:
        version = parse_dahua_firmware(text)
    else:
        return ""
    return version.build if version is not None else ""


def _stage_vendor_range(asset: AssetSpec, advisory: AdvisorySpec, matches: list[StageMatch]) -> None:
    for spec in advisory.version_ranges:
        if not asset.firmware:
            _add(
                matches,
                MatchStage.VENDOR_ADVISORY_RANGE,
                "vendor-range",
                StageOutcome.UNKNOWN,
                f"advisory declares a range ({spec.source or 'vendor'}) but asset firmware is unknown",
            )
            continue
        evaluation = evaluate_range(
            asset.firmware,
            scheme=spec.scheme or None,
            vendor=asset.vendor,
            affected_from=spec.affected_from,
            affected_to=spec.affected_to,
            fixed_from=spec.fixed_from,
        )
        evidence = (
            f"asset:firmware={asset.firmware}",
            f"advisory:range={spec.affected_from}..{spec.affected_to}"
            + (f" fixed {spec.fixed_from}" if spec.fixed_from else ""),
        )
        if evaluation.state is VersionState.IN_RANGE:
            _add(
                matches,
                MatchStage.VENDOR_ADVISORY_RANGE,
                "vendor-range",
                StageOutcome.MATCH,
                evaluation.rationale,
                evidence=evidence,
                version_state=evaluation.state.value,
            )
        elif evaluation.excluded:
            _add(
                matches,
                MatchStage.VENDOR_ADVISORY_RANGE,
                "vendor-range",
                StageOutcome.EXCLUDED,
                evaluation.rationale,
                evidence=evidence,
                version_state=evaluation.state.value,
            )
        elif evaluation.state is VersionState.UNKNOWN:
            _add(
                matches,
                MatchStage.VENDOR_ADVISORY_RANGE,
                "vendor-range",
                StageOutcome.UNKNOWN,
                evaluation.rationale,
                evidence=evidence,
                version_state=evaluation.state.value,
            )


def _stage_firmware_build(asset: AssetSpec, advisory: AdvisorySpec, matches: list[StageMatch]) -> None:
    if not advisory.firmware_builds:
        return
    build = _firmware_build(asset.firmware, asset.vendor)
    for expected in advisory.firmware_builds:
        if not build:
            _add(
                matches,
                MatchStage.FIRMWARE_BUILD,
                "firmware-build",
                StageOutcome.UNKNOWN,
                f"advisory names build {expected!r} but the asset firmware build is unknown",
                evidence=(f"asset:firmware={asset.firmware}",),
            )
        elif _norm_name(build) == _norm_name(expected):
            _add(
                matches,
                MatchStage.FIRMWARE_BUILD,
                "firmware-build",
                StageOutcome.MATCH,
                f"firmware build {build!r} equals advisory build {expected!r}",
                evidence=(f"asset:firmware={asset.firmware}",),
            )
        else:
            _add(
                matches,
                MatchStage.FIRMWARE_BUILD,
                "firmware-build",
                StageOutcome.UNKNOWN,
                f"firmware build {build!r} differs from advisory build {expected!r}",
                evidence=(f"asset:firmware={asset.firmware}",),
            )


def _stage_component(asset: AssetSpec, advisory: AdvisorySpec, matches: list[StageMatch]) -> None:
    for wanted in advisory.components:
        for actual in asset.components:
            purl_match = bool(
                wanted.purl and actual.purl and wanted.purl.lower() == actual.purl.lower()
            )
            name_match = bool(
                wanted.name and actual.name and _norm_name(wanted.name) == _norm_name(actual.name)
            )
            if not (purl_match or name_match):
                continue
            if purl_match:
                _add(
                    matches,
                    MatchStage.COMPONENT_SBOM,
                    "purl",
                    StageOutcome.MATCH,
                    f"component purl {actual.purl!r} matches advisory purl",
                    evidence=(f"asset:component={actual.name}",),
                )
            if not name_match:
                continue
            if not wanted.version:
                _add(
                    matches,
                    MatchStage.COMPONENT_SBOM,
                    "component-name",
                    StageOutcome.MATCH,
                    f"component {actual.name!r} matches advisory component (version not specified)",
                    evidence=(f"asset:component={actual.name}",),
                )
            elif not actual.version:
                _add(
                    matches,
                    MatchStage.COMPONENT_SBOM,
                    "component-version",
                    StageOutcome.UNKNOWN,
                    f"component {actual.name!r} matches but its version is unknown",
                    evidence=(f"asset:component={actual.name}",),
                )
            elif _norm_name(actual.version) == _norm_name(wanted.version):
                _add(
                    matches,
                    MatchStage.COMPONENT_SBOM,
                    "component-version",
                    StageOutcome.MATCH,
                    f"component {actual.name!r} version {actual.version!r} matches advisory",
                    evidence=(f"asset:component={actual.name}",),
                )
            else:
                _add(
                    matches,
                    MatchStage.COMPONENT_SBOM,
                    "component-version",
                    StageOutcome.EXCLUDED,
                    f"component {actual.name!r} version {actual.version!r} differs "
                    f"from advisory {wanted.version!r}",
                    evidence=(f"asset:component={actual.name}",),
                )


def _stage_service(asset: AssetSpec, advisory: AdvisorySpec, matches: list[StageMatch]) -> None:
    service_text = " ".join(asset.services)
    for signature in advisory.service_signatures:
        needle = _norm_name(signature)
        if needle and (needle in _norm_name(service_text) or needle in _norm_name(asset.text)):
            _add(
                matches,
                MatchStage.SERVICE_SIGNATURE,
                "service-signature",
                StageOutcome.MATCH,
                f"service signature {signature!r} observed",
                evidence=(f"asset:service={signature}",),
            )
    if advisory.product:
        needle = _norm_name(advisory.product)
        if needle and needle in _norm_name(service_text):
            _add(
                matches,
                MatchStage.SERVICE_SIGNATURE,
                "service-product",
                StageOutcome.MATCH,
                f"product {advisory.product!r} appears in the observed service banner",
                evidence=(f"asset:service={advisory.product}",),
            )


def _stage_keyword(asset: AssetSpec, advisory: AdvisorySpec, matches: list[StageMatch]) -> None:
    if not advisory.keywords:
        return
    haystack = " ".join(
        [
            asset.vendor,
            asset.model,
            asset.product,
            asset.firmware,
            asset.text,
            " ".join(asset.services),
            " ".join(component.name for component in asset.components),
        ]
    )
    observed = _tokens(haystack)
    hits = sorted({token for keyword in advisory.keywords for token in _tokens(keyword) & observed})
    if hits:
        _add(
            matches,
            MatchStage.KEYWORD_HINT,
            "keyword",
            StageOutcome.HINT,
            "weak keyword similarity (discovery hint only): " + ", ".join(hits),
            evidence=tuple(f"asset:keyword={hit}" for hit in hits),
        )


# ---------------------------------------------------------------- pipeline
def run_staged_match(asset: AssetSpec, advisory: AdvisorySpec) -> StagedMatchResult:
    """Run every stage in order and return the explainable result."""
    matches: list[StageMatch] = []
    _stage_exact(asset, advisory, matches)
    _stage_cpe(asset, advisory, matches)
    _stage_vendor_range(asset, advisory, matches)
    _stage_firmware_build(asset, advisory, matches)
    _stage_component(asset, advisory, matches)
    _stage_service(asset, advisory, matches)
    _stage_keyword(asset, advisory, matches)
    return StagedMatchResult(advisory_id=advisory.advisory_id, asset_id=asset.asset_id, matches=matches)
