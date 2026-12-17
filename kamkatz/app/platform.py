"""Platform support matrix and runtime validation.

KAMKATZ is developed and tested on macOS Apple Silicon.  Linux is documented
and supported, everything else is best effort.  This module states that
honestly instead of letting an operator discover it at runtime:

* ``PLATFORM_MATRIX`` - measured support status per OS/architecture.
* ``current_platform()`` - what this machine actually is.
* ``validate_platform()`` - warnings for unsupported combinations or missing
  capabilities (curses for the TUI, a new enough Python).

Importing this module performs no I/O beyond reading interpreter constants.
"""

from __future__ import annotations

import platform as _platform
import sys
from dataclasses import dataclass
from typing import Any

__all__ = [
    "PLATFORM_MATRIX",
    "PlatformInfo",
    "PlatformMatrix",
    "PlatformSupport",
    "current_platform",
    "validate_platform",
]

#: Statuses, from strongest to weakest claim.
TESTED = "tested"
DOCUMENTED = "documented"
BEST_EFFORT = "best-effort"

_MIN_PYTHON = (3, 10)


def _normalise_arch(machine: str) -> str:
    """Map the many spellings of an architecture onto one token."""
    value = (machine or "").strip().lower()
    if value in {"x86_64", "amd64", "x64"}:
        return "x86_64"
    if value in {"arm64", "aarch64", "arm64e"}:
        return "arm64"
    if value in {"i386", "i686", "x86"}:
        return "x86"
    return value or "unknown"


def _normalise_os(name: str) -> str:
    value = (name or "").strip().lower()
    if value.startswith("darwin") or value == "macos":
        return "darwin"
    if value.startswith("linux"):
        return "linux"
    if value.startswith("win"):
        return "win32"
    return value or "unknown"


@dataclass(frozen=True, slots=True)
class PlatformInfo:
    """What this interpreter is running on, right now."""

    os: str
    arch: str
    python_version: str
    curses_available: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "os": self.os,
            "arch": self.arch,
            "python_version": self.python_version,
            "curses_available": self.curses_available,
        }


@dataclass(frozen=True, slots=True)
class PlatformSupport:
    """One row of the support matrix."""

    os: str
    arch: str
    status: str
    note: str = ""

    def matches(self, os_name: str, arch: str) -> bool:
        return self.os == _normalise_os(os_name) and self.arch in {"*", _normalise_arch(arch)}

    def to_dict(self) -> dict[str, str]:
        return {"os": self.os, "arch": self.arch, "status": self.status, "note": self.note}


class PlatformMatrix:
    """Ordered support matrix with exact-arch-before-wildcard lookup."""

    def __init__(self, rows: tuple[PlatformSupport, ...]) -> None:
        self._rows = rows

    @property
    def rows(self) -> tuple[PlatformSupport, ...]:
        return self._rows

    def lookup(self, os_name: str, arch: str) -> PlatformSupport | None:
        """The most specific row for an OS/arch pair, or ``None``."""
        os_key = _normalise_os(os_name)
        arch_key = _normalise_arch(arch)
        wildcard: PlatformSupport | None = None
        for row in self._rows:
            if row.os != os_key:
                continue
            if row.arch == arch_key:
                return row
            if row.arch == "*" and wildcard is None:
                wildcard = row
        return wildcard

    def status_for(self, os_name: str, arch: str) -> str:
        row = self.lookup(os_name, arch)
        return row.status if row is not None else BEST_EFFORT

    def to_dict(self) -> dict[str, Any]:
        return {"rows": [row.to_dict() for row in self._rows]}


#: Measured support, strongest claim first.  "tested" means covered by this
#: repository's test suite on that platform; "documented" means supported and
#: documented but not exercised in CI here; "best-effort" means it may work.
PLATFORM_MATRIX = PlatformMatrix(
    (
        PlatformSupport(
            "darwin",
            "arm64",
            TESTED,
            "macOS Apple Silicon - the reference development platform",
        ),
        PlatformSupport(
            "darwin",
            "x86_64",
            DOCUMENTED,
            "macOS Intel - supported, not exercised by this project's test runs",
        ),
        PlatformSupport(
            "linux",
            "x86_64",
            DOCUMENTED,
            "Linux x86_64 - supported; curses TUI and /proc profiling available",
        ),
        PlatformSupport(
            "linux",
            "arm64",
            DOCUMENTED,
            "Linux arm64 - supported; curses TUI and /proc profiling available",
        ),
        PlatformSupport(
            "win32",
            "*",
            BEST_EFFORT,
            "Windows - CLI works best effort; curses TUI is unavailable",
        ),
    )
)


def _curses_available() -> bool:
    if sys.platform.startswith("win"):
        return False
    try:
        import curses  # noqa: F401 - availability probe only

        return True
    except ImportError:  # pragma: no cover - depends on the interpreter build
        return False


def current_platform() -> PlatformInfo:
    """Describe the running interpreter and OS."""
    return PlatformInfo(
        os=_normalise_os(sys.platform),
        arch=_normalise_arch(_platform.machine()),
        python_version=_platform.python_version(),
        curses_available=_curses_available(),
    )


def validate_platform(info: PlatformInfo | None = None) -> list[str]:
    """Warnings for this platform; an empty list means fully supported.

    Problems are warnings, not errors: every combination still runs the CLI,
    the matrix only says how much is guaranteed.
    """
    info = info if info is not None else current_platform()
    warnings: list[str] = []

    row = PLATFORM_MATRIX.lookup(info.os, info.arch)
    if row is None:
        warnings.append(f"unrecognised platform {info.os}/{info.arch}: treated as best-effort")
    elif row.status == BEST_EFFORT:
        warnings.append(
            f"{info.os}/{info.arch} is best-effort: {row.note or 'unsupported features may fail'}"
        )
    elif row.status == DOCUMENTED:
        warnings.append(
            f"{info.os}/{info.arch} is documented but not tested by this project's test runs: {row.note}"
        )

    try:
        parts = tuple(int(p) for p in info.python_version.split(".")[:2])
    except ValueError:
        parts = ()
    if parts and parts < _MIN_PYTHON:
        warnings.append(
            f"Python {info.python_version} is below the supported minimum "
            f"{'.'.join(str(p) for p in _MIN_PYTHON)}"
        )

    if not info.curses_available:
        warnings.append(
            "curses is unavailable: the TUI cannot start on this platform (the CLI and reports work normally)"
        )
    return warnings
