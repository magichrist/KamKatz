"""Unit tests for firmware version parsing and affected-range checks."""

from __future__ import annotations

import pytest

from kamkatz.firmware.version_parser import (
    FirmwareRange,
    Version,
    parse_dahua_firmware,
    parse_generic_firmware,
    parse_hikvision_firmware,
)


# --------------------------------------------------------------------- Version
def test_version_ordering_is_numeric_not_lexicographic() -> None:
    assert Version(5, 5, 100) > Version(5, 5, 80)
    assert Version(5, 6, 0) > Version(5, 5, 999)


def test_version_build_orders_numerically() -> None:
    assert Version(5, 5, 82, build="230906") > Version(5, 5, 82, build="210625")


def test_version_branch_and_raw_do_not_affect_ordering() -> None:
    a = Version(2, 800, 0, build="10", branch="R", raw="2.800.0000000.10.R")
    b = Version(2, 800, 0, build="10", branch="S", raw="other text")
    assert a == b
    assert hash(a) == hash(b)
    assert not a < b
    assert not a > b


def test_version_display() -> None:
    assert Version(5, 5, 82, build="230906").display == "5.5.82 build 230906"
    assert Version(2, 800, 0, branch="R").display == "2.800.0 R"


def test_version_comparisons_with_non_version_are_not_implemented() -> None:
    version = Version(1, 2, 3)
    assert version.__eq__("1.2.3") is NotImplemented
    assert version.__lt__("1.2.3") is NotImplemented


# --------------------------------------------------------------------- Hikvision
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("V5.5.82 build 230906", (5, 5, 82, "230906")),
        ("V5.7.3_220112", (5, 7, 3, "220112")),
        ("V4.1.0", (4, 1, 0, "")),
        ("IPC V5.5.120_210727", (5, 5, 120, "210727")),
    ],
)
def test_parse_hikvision_firmware(text: str, expected: tuple[int, int, int, str]) -> None:
    version = parse_hikvision_firmware(text)
    assert version is not None
    assert (version.major, version.minor, version.patch, version.build) == expected
    assert version.raw == text


@pytest.mark.parametrize("text", ["", "no firmware here", "unknown"])
def test_parse_hikvision_firmware_rejects_unparseable(text: str) -> None:
    assert parse_hikvision_firmware(text) is None


# --------------------------------------------------------------------- Dahua
def test_parse_dahua_firmware_with_build_date_and_branch() -> None:
    version = parse_dahua_firmware("2.800.0000000.10.R, Build Date: 2020-05-06")
    assert version is not None
    assert (version.major, version.minor, version.patch) == (2, 800, 0)
    assert version.branch == "R"
    assert version.build == "20200506"


def test_parse_dahua_firmware_from_long_product_string() -> None:
    text = "DH_IPC-HX5X3X-Rhea_MultiLang_NP_Stream3_V2.800.0000013.0.R.200605"
    version = parse_dahua_firmware(text)
    assert version is not None
    assert (version.major, version.minor, version.patch) == (2, 800, 13)
    assert version.branch == "R"
    assert version.build == "200605"


def test_parse_dahua_firmware_without_build_uses_segment() -> None:
    version = parse_dahua_firmware("2.820.15OG001.0.R")
    assert version is not None
    assert (version.major, version.minor) == (2, 820)
    assert version.branch == "R"


@pytest.mark.parametrize("text", ["", "garbage", "build only"])
def test_parse_dahua_firmware_rejects_unparseable(text: str) -> None:
    assert parse_dahua_firmware(text) is None


# --------------------------------------------------------------------- generic
@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("v1.2.3", (1, 2, 3, "")),
        ("IPC 4.2.0 build 20190101", (4, 2, 0, "20190101")),
        ("firmware 3.4.5 (SP1)", (3, 4, 5, "")),
        ("release 2.7", (2, 7, 0, "")),
    ],
)
def test_parse_generic_firmware(text: str, expected: tuple[int, int, int, str]) -> None:
    version = parse_generic_firmware(text)
    assert version is not None
    assert (version.major, version.minor, version.patch, version.build) == expected


def test_parse_generic_firmware_keeps_parenthesized_branch() -> None:
    version = parse_generic_firmware("firmware 3.4.5 (SP1)")
    assert version is not None
    assert version.branch == "SP1"


@pytest.mark.parametrize("text", ["", "no digits at all"])
def test_parse_generic_firmware_rejects_unparseable(text: str) -> None:
    assert parse_generic_firmware(text) is None


# --------------------------------------------------------------------- ranges
def test_firmware_range_bounds_are_inclusive_and_fix_is_exclusive() -> None:
    affected = FirmwareRange(
        affected_from=Version(5, 5, 0),
        affected_to=Version(5, 5, 82),
        fixed_from=Version(5, 5, 80),
    )
    assert affected.contains(Version(5, 5, 50)) is True
    assert affected.contains(Version(5, 5, 0)) is True
    assert affected.contains(Version(5, 5, 82)) is False
    assert affected.contains(Version(5, 5, 80)) is False
    assert affected.contains(Version(5, 4, 99)) is False
    assert affected.contains(Version(5, 6, 0)) is False


def test_firmware_range_fix_only() -> None:
    affected = FirmwareRange(fixed_from=Version(5, 5, 80))
    assert affected.contains(Version(5, 5, 79)) is True
    assert affected.contains(Version(5, 5, 80)) is False


def test_firmware_range_from_only() -> None:
    affected = FirmwareRange(affected_from=Version(2, 800, 0))
    assert affected.contains(Version(2, 900, 0)) is True
    assert affected.contains(Version(2, 700, 0)) is False


def test_firmware_range_to_only() -> None:
    affected = FirmwareRange(affected_to=Version(2, 800, 0))
    assert affected.contains(Version(2, 700, 0)) is True
    assert affected.contains(Version(2, 900, 0)) is False


def test_empty_firmware_range_contains_nothing() -> None:
    assert FirmwareRange().contains(Version(1, 0, 0)) is False


def test_firmware_range_with_parsed_versions() -> None:
    affected = FirmwareRange(
        affected_from=Version(5, 4, 0),
        fixed_from=Version(5, 5, 80),
    )
    inside = parse_hikvision_firmware("V5.5.50 build 220101")
    fixed = parse_hikvision_firmware("V5.5.80 build 230906")
    older = parse_hikvision_firmware("V5.3.9 build 190101")
    assert inside is not None and affected.contains(inside) is True
    assert fixed is not None and affected.contains(fixed) is False
    assert older is not None and affected.contains(older) is False
