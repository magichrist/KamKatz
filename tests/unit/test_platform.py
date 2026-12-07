"""Unit tests for the platform support matrix.

Code behavior only: no documentation files are read; PLATFORM_MATRIX is data
in code and validate_platform is pure.
"""

from __future__ import annotations

import platform
import sys

from kamkatz.app.platform import (
    BEST_EFFORT,
    DOCUMENTED,
    PLATFORM_MATRIX,
    TESTED,
    PlatformInfo,
    PlatformMatrix,
    PlatformSupport,
    current_platform,
    validate_platform,
)


def _info(
    os_name: str = "darwin",
    arch: str = "arm64",
    python_version: str = "3.12.0",
    curses: bool = True,
) -> PlatformInfo:
    return PlatformInfo(
        os=os_name, arch=arch, python_version=python_version, curses_available=curses
    )


def test_current_platform_matches_interpreter() -> None:
    info = current_platform()
    assert info.os in {sys.platform.split("-")[0], "win32"} or sys.platform.startswith(info.os)
    assert isinstance(info.arch, str) and info.arch
    assert info.python_version == platform.python_version()
    assert isinstance(info.curses_available, bool)
    payload = info.to_dict()
    assert set(payload) == {"os", "arch", "python_version", "curses_available"}


def test_matrix_declares_the_support_contract() -> None:
    assert PLATFORM_MATRIX.status_for("darwin", "arm64") == TESTED
    assert PLATFORM_MATRIX.status_for("linux", "x86_64") == DOCUMENTED
    assert PLATFORM_MATRIX.status_for("linux", "aarch64") == DOCUMENTED
    assert PLATFORM_MATRIX.status_for("win32", "AMD64") == BEST_EFFORT


def test_matrix_normalises_names() -> None:
    assert PLATFORM_MATRIX.status_for("Darwin", "ARM64") == TESTED
    assert PLATFORM_MATRIX.status_for("Linux", "amd64") == DOCUMENTED
    assert PLATFORM_MATRIX.status_for("Windows", "arm64") == BEST_EFFORT


def test_matrix_unknown_platform_is_best_effort() -> None:
    assert PLATFORM_MATRIX.lookup("plan9", "mips") is None
    assert PLATFORM_MATRIX.status_for("plan9", "mips") == BEST_EFFORT


def test_exact_arch_beats_wildcard() -> None:
    matrix = PlatformMatrix(
        (
            PlatformSupport("win32", "*", BEST_EFFORT),
            PlatformSupport("win32", "x86_64", DOCUMENTED),
        )
    )
    assert matrix.status_for("win32", "x86_64") == DOCUMENTED
    assert matrix.status_for("win32", "arm64") == BEST_EFFORT


def test_matrix_rows_are_valid_statuses() -> None:
    for row in PLATFORM_MATRIX.rows:
        assert row.status in {TESTED, DOCUMENTED, BEST_EFFORT}
        assert row.os and row.arch
    payload = PLATFORM_MATRIX.to_dict()
    assert len(payload["rows"]) == len(PLATFORM_MATRIX.rows)


def test_tested_platform_has_no_warnings() -> None:
    assert validate_platform(_info("darwin", "arm64")) == []


def test_documented_platform_warns_not_tested() -> None:
    warnings = validate_platform(_info("linux", "x86_64"))
    assert len(warnings) == 1
    assert "documented but not tested" in warnings[0]


def test_best_effort_platform_warns() -> None:
    warnings = validate_platform(_info("win32", "AMD64", curses=False))
    joined = "\n".join(warnings)
    assert "best-effort" in joined
    assert "curses is unavailable" in joined


def test_unknown_platform_warns() -> None:
    warnings = validate_platform(_info("plan9", "mips"))
    assert any("unrecognised platform" in warning for warning in warnings)


def test_missing_curses_warns_even_on_tested_platform() -> None:
    warnings = validate_platform(_info("darwin", "arm64", curses=False))
    assert any("curses is unavailable" in warning for warning in warnings)


def test_old_python_warns() -> None:
    warnings = validate_platform(_info("darwin", "arm64", python_version="3.9.18"))
    assert any("below the supported minimum" in warning for warning in warnings)
