"""Unit tests for the seven-stage correlation pipeline."""

from __future__ import annotations

from kamkatz.vuln.matching import (
    STAGE_ORDER,
    AdvisorySpec,
    AssetSpec,
    ComponentSpec,
    MatchStage,
    StageOutcome,
    VersionRangeSpec,
    run_staged_match,
)

SEMVER_RANGE = VersionRangeSpec(
    affected_from="1.0.0",
    affected_to="1.4.2",
    fixed_from="1.4.3",
    scheme="semver",
    source="vendor-advisory",
)


def _asset(**overrides: object) -> AssetSpec:
    base: dict = {
        "asset_id": "10.0.0.5",
        "vendor": "ACME",
        "model": "ACME-100",
        "product": "ACME Camera",
        "firmware": "1.2.0",
        "cpes": ("cpe:2.3:a:acme:acme_camera:1.2.0:*:*:*:*:*:*:*",),
        "components": (ComponentSpec("openssl", "1.0.1"),),
        "services": ("ACME Web/2.5",),
        "text": "ACME camera auth bypass",
    }
    base.update(overrides)
    return AssetSpec(**base)  # type: ignore[arg-type]


def _advisory(**overrides: object) -> AdvisorySpec:
    base: dict = {
        "advisory_id": "adv-1",
        "cve": "CVE-2021-12345",
        "vendor": "ACME",
        "product": "ACME Camera",
        "models": ("ACME-100",),
        "cpes": ("cpe:2.3:a:acme:acme_camera:1.2.0:*:*:*:*:*:*:*",),
        "version_ranges": (SEMVER_RANGE,),
        "firmware_builds": (),
        "components": (ComponentSpec("openssl", "1.0.1"),),
        "service_signatures": ("ACME Web",),
        "keywords": ("camera", "bypass"),
    }
    base.update(overrides)
    return AdvisorySpec(**base)  # type: ignore[arg-type]


def _stages(result) -> list[MatchStage]:
    return [item.stage for item in result.matches]


# ------------------------------------------------------------ stage evidence
def test_exact_identifier_records_model_basis() -> None:
    result = run_staged_match(_asset(cpes=(), components=(), services=(), text=""), _advisory(
        cpes=(), components=(), service_signatures=(), keywords=()
    ))
    stage = next(
        item
        for item in result.matches
        if item.stage is MatchStage.EXACT_IDENTIFIER and item.basis == "model"
    )
    assert stage.outcome is StageOutcome.MATCH


def test_cpe_stage_records_version_state() -> None:
    result = run_staged_match(_asset(), _advisory())
    stage = next(item for item in result.matches if item.stage is MatchStage.CPE)
    assert stage.outcome is StageOutcome.MATCH
    assert stage.version_state == "match"


def test_cpe_version_mismatch_is_exclusion() -> None:
    asset = _asset(cpes=("cpe:2.3:a:acme:acme_camera:2.0.0:*:*:*:*:*:*:*",))
    result = run_staged_match(asset, _advisory())
    excluded = [item for item in result.matches if item.outcome is StageOutcome.EXCLUDED]
    assert excluded and excluded[0].basis == "cpe-version"


def test_vendor_range_in_range_recorded() -> None:
    result = run_staged_match(_asset(), _advisory())
    stage = next(item for item in result.matches if item.stage is MatchStage.VENDOR_ADVISORY_RANGE)
    assert stage.outcome is StageOutcome.MATCH
    assert stage.version_state == "in-range"


def test_ambiguous_firmware_makes_range_unknown() -> None:
    result = run_staged_match(_asset(firmware="1.2"), _advisory())
    stage = next(item for item in result.matches if item.stage is MatchStage.VENDOR_ADVISORY_RANGE)
    assert stage.outcome is StageOutcome.UNKNOWN
    assert result.has_range_unknown is True


def test_firmware_build_identifier_match() -> None:
    asset = _asset(
        vendor="Hikvision",
        model="DS-2CD",
        product="IP Camera",
        firmware="V5.5.82 build 230906",
        cpes=(),
        components=(),
        services=(),
        text="",
    )
    advisory = _advisory(
        vendor="Hikvision",
        product="IP Camera",
        models=("DS-2CD",),
        cpes=(),
        version_ranges=(),
        firmware_builds=("230906",),
        components=(),
        service_signatures=(),
        keywords=(),
    )
    result = run_staged_match(asset, advisory)
    stage = next(item for item in result.matches if item.stage is MatchStage.FIRMWARE_BUILD)
    assert stage.outcome is StageOutcome.MATCH
    assert stage.basis == "firmware-build"


def test_component_sbom_match_and_version_mismatch() -> None:
    matched = run_staged_match(_asset(), _advisory())
    assert any(
        item.stage is MatchStage.COMPONENT_SBOM and item.outcome is StageOutcome.MATCH
        for item in matched.matches
    )
    mismatched = run_staged_match(
        _asset(components=(ComponentSpec("openssl", "3.0.0"),)),
        _advisory(
            version_ranges=(),
            cpes=(),
            models=(),
            vendor="",
            product="",
            service_signatures=(),
            keywords=(),
        ),
    )
    assert any(
        item.stage is MatchStage.COMPONENT_SBOM and item.outcome is StageOutcome.EXCLUDED
        for item in mismatched.matches
    )


def test_service_signature_stage() -> None:
    result = run_staged_match(
        _asset(),
        _advisory(version_ranges=(), cpes=(), models=(), vendor="", product="", components=(), keywords=()),
    )
    stage = next(item for item in result.matches if item.stage is MatchStage.SERVICE_SIGNATURE)
    assert stage.outcome is StageOutcome.MATCH


def test_keyword_is_hint_only() -> None:
    result = run_staged_match(
        _asset(vendor="Other", model="X", product="Y", firmware="", cpes=(), components=(), services=()),
        _advisory(
            vendor="ACME",
            product="ACME Camera",
            models=(),
            cpes=(),
            version_ranges=(),
            components=(),
            service_signatures=(),
            keywords=("camera", "bypass"),
        ),
    )
    assert result.hint_only is True
    assert result.positive_matches == []
    assert result.hints and result.hints[0].stage is MatchStage.KEYWORD_HINT


def test_stages_are_recorded_in_pipeline_order() -> None:
    result = run_staged_match(_asset(), _advisory(keywords=("camera",)))
    orders = [item.stage.order for item in result.matches]
    assert orders == sorted(orders)
    assert [stage for stage in _stages(result)] == sorted(_stages(result), key=lambda s: s.order)


def test_best_stage_is_the_most_specific_positive() -> None:
    result = run_staged_match(_asset(), _advisory())
    assert result.best_stage is MatchStage.EXACT_IDENTIFIER


def test_result_serializes() -> None:
    document = run_staged_match(_asset(), _advisory()).to_dict()
    assert document["advisory_id"] == "adv-1"
    assert document["asset_id"] == "10.0.0.5"
    assert document["best_stage"] == "exact-identifier"
    assert isinstance(document["matches"], list)


def test_stage_order_covers_all_stages() -> None:
    assert STAGE_ORDER[0] is MatchStage.EXACT_IDENTIFIER
    assert STAGE_ORDER[-1] is MatchStage.KEYWORD_HINT
    assert len(STAGE_ORDER) == len(MatchStage)
