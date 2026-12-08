"""Unit tests for version/range semantics, including ambiguous input."""

from __future__ import annotations

import pytest

from kamkatz.vuln.version_match import (
    VersionScheme,
    VersionState,
    compare_firmware,
    compare_versions,
    detect_scheme,
    evaluate_range,
)


# ------------------------------------------------------------------- semver
def test_semver_orders_numerically_not_lexicographically() -> None:
    assert compare_versions("semver", "1.10.0", "1.9.0") == 1
    assert compare_versions("semver", "1.2.0", "1.2.0") == 0
    assert compare_versions("semver", "1.2.0", "1.3.0") == -1


def test_semver_prerelease_sorts_before_release() -> None:
    assert compare_versions("semver", "1.2.3-rc.1", "1.2.3") == -1
    assert compare_versions("semver", "1.2.3-rc.2", "1.2.3-rc.1") == 1


def test_semver_leading_v_is_accepted() -> None:
    assert compare_versions("semver", "v1.2.3", "1.2.3") == 0


@pytest.mark.parametrize("text", ["1.2", "1", "1.2.3.4", "1.2.x", ">=1.0.0"])
def test_semver_rejects_ambiguous_or_incomplete(text: str) -> None:
    assert evaluate_range(text, scheme="semver", affected_from="1.0.0").state is VersionState.UNKNOWN


# ------------------------------------------------------- vendor-specific
def test_hikvision_firmware_range() -> None:
    evaluation = evaluate_range(
        "V5.5.50 build 220101",
        vendor="Hikvision",
        affected_from="V5.4.0",
        fixed_from="V5.5.80",
    )
    assert evaluation.state is VersionState.IN_RANGE
    assert evaluation.scheme is VersionScheme.HIKVISION


def test_hikvision_build_number_orders() -> None:
    assert compare_firmware(
        "Hikvision", "V5.5.82 build 230906", "V5.5.82 build 210625"
    ) == 1


def test_dahua_firmware_range() -> None:
    evaluation = evaluate_range(
        "2.800.0000000.10.R",
        vendor="Dahua",
        affected_from="2.700.0",
        affected_to="2.900.0",
        fixed_from="2.900.0",
    )
    assert evaluation.state is VersionState.IN_RANGE
    assert evaluation.scheme is VersionScheme.DAHUA


def test_vendor_branch_letter_does_not_invent_ordering() -> None:
    # The vendor parser documents that the branch letter does not affect ordering.
    evaluation = evaluate_range(
        "2.800.0000000.10.R",
        scheme="dahua",
        affected_from="2.800.0000000.10.S",
    )
    assert evaluation.state is VersionState.IN_RANGE


def test_cross_scheme_bounds_yield_unknown() -> None:
    evaluation = evaluate_range(
        "V5.5.50 build 220101",
        scheme="hikvision",
        affected_from="2.800.0000000.10.R",  # Dahua-style bound
    )
    assert evaluation.state is VersionState.UNKNOWN


def test_detect_scheme_never_guesses_for_unknown_vendor() -> None:
    assert detect_scheme("V5.5.82 build 230906") is None
    assert detect_scheme("V5.5.82 build 230906", vendor="Hikvision") is VersionScheme.HIKVISION
    assert detect_scheme("1.2.3") is VersionScheme.SEMVER


# ------------------------------------------------------------------- ranges
def test_no_bounds_is_not_applicable() -> None:
    evaluation = evaluate_range("1.2.3", scheme="semver")
    assert evaluation.state is VersionState.NOT_APPLICABLE


def test_fixed_release_is_exclusive() -> None:
    assert (
        evaluate_range("1.5.0", scheme="semver", fixed_from="1.5.0").state
        is VersionState.FIXED
    )
    assert (
        evaluate_range("1.4.9", scheme="semver", fixed_from="1.5.0").state
        is VersionState.IN_RANGE
    )


def test_below_and_above_bounds() -> None:
    below = evaluate_range("0.9.0", scheme="semver", affected_from="1.0.0")
    above = evaluate_range("2.0.0", scheme="semver", affected_to="1.9.0")
    assert below.state is VersionState.BELOW
    assert above.state is VersionState.ABOVE


def test_unknown_version_syntax_is_never_guessed() -> None:
    evaluation = evaluate_range("build unknown", scheme="semver", affected_from="1.0.0")
    assert evaluation.state is VersionState.UNKNOWN
    assert "unknown or ambiguous" in evaluation.rationale or "cannot be parsed" in evaluation.rationale


def test_unparseable_bound_is_unknown() -> None:
    evaluation = evaluate_range("1.2.0", scheme="semver", affected_from="not-a-version")
    assert evaluation.state is VersionState.UNKNOWN
    assert "range bound" in evaluation.rationale


def test_compare_versions_with_unparseable_side_is_unknown() -> None:
    assert compare_versions("hikvision", "V5.5.0", "not-a-version") is None


def test_compare_firmware_across_vendor_schemes_is_unknown() -> None:
    assert compare_firmware("Hikvision", "V5.5.0", "2.800.0000000.10.R") is None


def test_evaluation_helpers() -> None:
    applicable = evaluate_range("1.2.0", scheme="semver", affected_from="1.0.0")
    excluded = evaluate_range("0.1.0", scheme="semver", affected_from="1.0.0")
    assert applicable.applicable is True
    assert applicable.excluded is False
    assert excluded.excluded is True
