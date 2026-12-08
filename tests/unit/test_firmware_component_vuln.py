"""Component-to-CVE correlation: no fuzzy vuln claims, exposure split, ranges."""

from __future__ import annotations

from kamkatz.firmware.component_vuln import (
    EXPOSURE_PRESENT_UNUSED,
    EXPOSURE_REACHABLE,
    correlate_components,
    correlate_inventory,
)
from kamkatz.firmware.inventory import ComponentEvidence, FirmwareInventory
from kamkatz.firmware.sbom import SBOMComponent
from kamkatz.vuln.matching import AdvisorySpec, ComponentSpec, VersionRangeSpec


def _advisory(**overrides) -> AdvisorySpec:
    base = dict(
        advisory_id="ADV-1",
        cve="CVE-2024-0001",
        components=(ComponentSpec(name="openssl", version="1.2.3"),),
        version_ranges=(
            VersionRangeSpec(
                affected_from="1.0.0",
                fixed_from="2.0.0",
                scheme="semver",
                source="vendor",
            ),
        ),
    )
    base.update(overrides)
    return AdvisorySpec(**base)


def _component(**overrides) -> SBOMComponent:
    base = dict(
        name="openssl",
        version="1.2.3",
        source="manifest",
        identifier="pkg:generic/openssl@1.2.3",
        evidence_path="var/lib/opkg/status",
        detection_method="package-manifest",
        version_confidence="exact",
    )
    base.update(overrides)
    return SBOMComponent(**base)


def test_fuzzy_filename_never_marks_vulnerable() -> None:
    fuzzy = _component(
        version="1.1",
        source="library",
        identifier="pkg:generic/libssl@1.1",
        evidence_path="usr/lib/libssl.so.1.1",
        detection_method="shared-library-filename",
        version_confidence="uncertain",
    )
    report = correlate_components([fuzzy], [_advisory()])
    assert report.correlations == ()
    assert report.reachable == ()
    assert report.present_unused == ()
    assert [item.name for item in report.uncertain] == ["openssl"]


def test_exact_component_correlates_with_conservative_state() -> None:
    report = correlate_components([_component()], [_advisory()], source_sha256="d" * 64)
    assert len(report.correlations) == 1
    item = report.correlations[0]
    assert item.component_name == "openssl"
    assert item.advisory_id == "ADV-1"
    assert item.cve == "CVE-2024-0001"
    # A component/version match without validation can never be CONFIRMED.
    assert item.finding_state in ("possible", "likely", "unknown")
    assert report.source_sha256 == "d" * 64
    assert report.to_dict()["source_sha256"] == "d" * 64


def test_present_unused_is_separate_from_reachable() -> None:
    report = correlate_components(
        [
            _component(name="openssl"),
            _component(name="dropbear", identifier="pkg:generic/dropbear@1.2.3"),
        ],
        [
            _advisory(
                components=(
                    ComponentSpec(name="openssl", version="1.2.3"),
                    ComponentSpec(name="dropbear", version="1.2.3"),
                )
            )
        ],
        reachable_names={"openssl"},
    )
    assert [item.component_name for item in report.reachable] == ["openssl"]
    assert report.reachable[0].exposure == EXPOSURE_REACHABLE
    assert [item.component_name for item in report.present_unused] == ["dropbear"]
    assert report.present_unused[0].exposure == EXPOSURE_PRESENT_UNUSED
    assert len(report.correlations) == 2


def test_fixed_version_is_recorded_with_backport_uncertainty() -> None:
    fixed = _component(version="2.1.0", identifier="pkg:generic/openssl@2.1.0")
    report = correlate_components(
        [fixed],
        [_advisory(components=(ComponentSpec(name="openssl", version="2.1.0"),))],
    )
    assert len(report.correlations) == 1
    item = report.correlations[0]
    assert item.fixed_version_state == "fixed"
    assert "backport" in item.fixed_version_note


def test_affected_range_is_recorded() -> None:
    report = correlate_components([_component()], [_advisory()])
    assert report.correlations[0].fixed_version_state == "affected"
    assert "backport" in report.correlations[0].fixed_version_note


def test_unorderable_version_yields_unknown_range() -> None:
    openssl_lettered = _component(version="1.1.1k", identifier="pkg:generic/openssl@1.1.1k")
    report = correlate_components(
        [openssl_lettered],
        [_advisory(components=(ComponentSpec(name="openssl", version="1.1.1k"),))],
    )
    assert len(report.correlations) == 1
    assert report.correlations[0].fixed_version_state == "unknown"


def test_no_version_range_is_not_declared() -> None:
    report = correlate_components([_component()], [_advisory(version_ranges=())])
    assert report.correlations[0].fixed_version_state == "not-declared"


def test_name_only_match_does_not_create_correlation() -> None:
    # Advisory names the component but without a version; the stage match is a
    # name-only identity, which is not enough for a vulnerability claim here.
    report = correlate_components(
        [_component()],
        [_advisory(components=(ComponentSpec(name="openssl"),))],
    )
    assert report.correlations == ()


def test_correlate_inventory_uses_network_facing_names() -> None:
    inventory = FirmwareInventory(
        source_sha256="e" * 64,
        web_servers=(
            ComponentEvidence(name="httpd", evidence_path="usr/sbin/httpd"),
        ),
        components=(_component(name="httpd", identifier="pkg:generic/httpd@1.2.3"),),
    )
    advisory = _advisory(components=(ComponentSpec(name="httpd", version="1.2.3"),))
    report = correlate_inventory(inventory, [advisory])
    assert [item.component_name for item in report.reachable] == ["httpd"]
    assert report.source_sha256 == "e" * 64
