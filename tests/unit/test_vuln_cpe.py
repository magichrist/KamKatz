"""Unit tests for CPE 2.3 parsing and matching."""

from __future__ import annotations

import pytest

from kamkatz.vuln.cpe import (
    CPE,
    CPEError,
    CPEVersionState,
    canonical_name,
    match_cpe,
    parse_cpe,
)

SIMPLE = "cpe:2.3:a:acme:acme_camera:1.2.0:*:*:*:*:*:*:*"


# ------------------------------------------------------------------- parsing
def test_parse_simple_cpe() -> None:
    cpe = parse_cpe(SIMPLE)
    assert cpe.part == "a"
    assert cpe.vendor == "acme"
    assert cpe.product == "acme_camera"
    assert cpe.version == "1.2.0"
    assert cpe.update == "*"


def test_parse_roundtrips_to_string() -> None:
    assert parse_cpe(SIMPLE).to_string() == SIMPLE


def test_parse_escaped_colon() -> None:
    cpe = parse_cpe(r"cpe:2.3:a:acme:cam\:pro:1.0:*:*:*:*:*:*:*")
    assert cpe.product == "cam:pro"


def test_parse_normalizes_case_and_whitespace() -> None:
    cpe = parse_cpe("cpe:2.3:A:ACME:ACME Camera:1.0:*:*:*:*:*:*:*")
    assert cpe.vendor == "acme"
    assert cpe.product == "acme_camera"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not-a-cpe",
        "cpe:2.2:a:acme:cam:1.0:*:*:*:*:*:*:*",
        "cpe:2.3:a:acme:cam:1.0",  # too few components
    ],
)
def test_parse_rejects_malformed(text: str) -> None:
    with pytest.raises(CPEError):
        parse_cpe(text)


def test_to_dict_lists_every_component() -> None:
    data = parse_cpe(SIMPLE).to_dict()
    assert data["vendor"] == "acme"
    assert len(data) == 11


# ----------------------------------------------------------------- matching
def test_wildcard_version_matches_product() -> None:
    pattern = "cpe:2.3:a:acme:acme_camera:*:*:*:*:*:*:*:*"
    result = match_cpe(pattern, SIMPLE)
    assert result.matched is True
    assert result.product_match is True
    assert result.version_state is CPEVersionState.WILDCARD


def test_exact_version_matches() -> None:
    result = match_cpe(SIMPLE, SIMPLE)
    assert result.matched is True
    assert result.version_state is CPEVersionState.MATCH


def test_version_mismatch_is_not_a_match() -> None:
    pattern = "cpe:2.3:a:acme:acme_camera:1.2.0:*:*:*:*:*:*:*"
    candidate = "cpe:2.3:a:acme:acme_camera:2.0.0:*:*:*:*:*:*:*"
    result = match_cpe(pattern, candidate)
    assert result.matched is False
    assert result.product_match is True
    assert result.version_state is CPEVersionState.MISMATCH


def test_candidate_wildcard_version_is_unknown_not_a_match() -> None:
    pattern = "cpe:2.3:a:acme:acme_camera:1.2.0:*:*:*:*:*:*:*"
    candidate = "cpe:2.3:a:acme:acme_camera:*:*:*:*:*:*:*:*"
    result = match_cpe(pattern, candidate)
    assert result.matched is False
    assert result.product_match is True
    assert result.version_state is CPEVersionState.UNKNOWN


def test_version_matcher_can_return_unknown() -> None:
    pattern = "cpe:2.3:a:acme:acme_camera:1.2.0:*:*:*:*:*:*:*"
    candidate = "cpe:2.3:a:acme:acme_camera:1.2.5:*:*:*:*:*:*:*"
    result = match_cpe(pattern, candidate, version_matcher=lambda a, b: None)
    assert result.matched is False
    assert result.version_state is CPEVersionState.UNKNOWN


def test_version_matcher_can_accept_a_range() -> None:
    pattern = "cpe:2.3:a:acme:acme_camera:1.2.0:*:*:*:*:*:*:*"
    candidate = "cpe:2.3:a:acme:acme_camera:1.2.5:*:*:*:*:*:*:*"
    result = match_cpe(pattern, candidate, version_matcher=lambda a, b: True)
    assert result.matched is True
    assert result.version_state is CPEVersionState.MATCH


def test_vendor_mismatch_is_not_a_match() -> None:
    pattern = "cpe:2.3:a:acme:acme_camera:*:*:*:*:*:*:*:*"
    candidate = "cpe:2.3:a:other:acme_camera:*:*:*:*:*:*:*:*"
    result = match_cpe(pattern, candidate)
    assert result.matched is False
    assert result.product_match is False


def test_na_only_matches_na() -> None:
    pattern = "cpe:2.3:a:acme:acme_camera:-:*:*:*:*:*:*:*"
    assert match_cpe(pattern, pattern).version_state is CPEVersionState.NOT_APPLICABLE
    with_version = "cpe:2.3:a:acme:acme_camera:1.0:*:*:*:*:*:*:*"
    assert match_cpe(pattern, with_version).matched is False


def test_other_component_mismatch_blocks_match() -> None:
    pattern = "cpe:2.3:a:acme:acme_camera:1.2.0:*:*:*:*:*:*:x"
    candidate = "cpe:2.3:a:acme:acme_camera:1.2.0:*:*:*:*:*:*:y"
    result = match_cpe(pattern, candidate)
    assert result.matched is False
    assert "other differs" in result.detail


def test_canonical_name_tolerates_separators() -> None:
    assert canonical_name("DS-2CD") == canonical_name("ds_2cd")
    assert canonical_name("Hikvision") == "hikvision"


def test_product_key_is_normalized() -> None:
    cpe = CPE(vendor="ACME", product="ACME Camera")
    assert cpe.product_key == "acme:acmecamera"
