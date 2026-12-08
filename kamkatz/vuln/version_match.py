"""Version and affected-range semantics for vulnerability correlation.

Ordering is only ever computed when the *source semantics* of a version string
are known:

* :attr:`VersionScheme.SEMVER` - strict SemVer 2.0.0 (``1.2.3-rc.1``).
* :attr:`VersionScheme.HIKVISION` / :attr:`VersionScheme.DAHUA` - the vendor
  firmware parsers in :mod:`kamkatz.firmware.version_parser`, imported
  read-only.

Anything else - a bare ``1.2``, a mixed vendor string, a range expression such
as ``>=1.0`` or two versions that only parse under different schemes - yields
:attr:`VersionState.UNKNOWN`.  A guessed ordering is never returned.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum

from ..firmware.version_parser import (
    Version,
    parse_dahua_firmware,
    parse_hikvision_firmware,
)

_SEMVER_RE = re.compile(
    r"^[vV]?(\d+)\.(\d+)\.(\d+)"
    r"(?:-([0-9A-Za-z.-]+))?"
    r"(?:\+([0-9A-Za-z.-]+))?$"
)


class VersionScheme(str, Enum):
    """A version syntax whose ordering semantics are understood."""

    SEMVER = "semver"
    HIKVISION = "hikvision"
    DAHUA = "dahua"


class VersionState(str, Enum):
    """Where a version sits relative to an affected window."""

    IN_RANGE = "in-range"
    BELOW = "below"
    ABOVE = "above"
    FIXED = "fixed"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not-applicable"


@dataclass(frozen=True, slots=True)
class VersionEvaluation:
    """Explainable result of evaluating one version against a range."""

    state: VersionState
    rationale: str
    scheme: VersionScheme | None = None
    version: str = ""

    @property
    def applicable(self) -> bool:
        """True only for a proven in-range result."""
        return self.state is VersionState.IN_RANGE

    @property
    def excluded(self) -> bool:
        """True when the version is proven outside the affected window."""
        return self.state in (VersionState.BELOW, VersionState.ABOVE, VersionState.FIXED)

    def to_dict(self) -> dict[str, object]:
        return {
            "state": self.state.value,
            "rationale": self.rationale,
            "scheme": self.scheme.value if self.scheme else None,
            "version": self.version,
        }


# ------------------------------------------------------------------- semver
@dataclass(frozen=True, slots=True)
class _SemVer:
    major: int
    minor: int
    patch: int
    prerelease: tuple[str, ...] = ()


def _valid_identifiers(text: str) -> tuple[str, ...] | None:
    identifiers = text.split(".")
    for identifier in identifiers:
        if not identifier or not re.fullmatch(r"[0-9A-Za-z-]+", identifier):
            return None
        if identifier.isdigit() and len(identifier) > 1 and identifier.startswith("0"):
            return None  # numeric identifiers must not have leading zeros
    return tuple(identifiers)


def _parse_semver(text: str) -> _SemVer | None:
    match = _SEMVER_RE.match(str(text or "").strip())
    if not match:
        return None
    major, minor, patch = (int(match.group(index)) for index in (1, 2, 3))
    for number in (major, minor, patch):
        if number < 0:
            return None
    prerelease: tuple[str, ...] = ()
    if match.group(4):
        parsed = _valid_identifiers(match.group(4))
        if parsed is None:
            return None
        prerelease = parsed
    if match.group(5) and _valid_identifiers(match.group(5)) is None:
        return None
    return _SemVer(major, minor, patch, prerelease)


def _compare_semver(left: _SemVer, right: _SemVer) -> int:
    core_left = (left.major, left.minor, left.patch)
    core_right = (right.major, right.minor, right.patch)
    if core_left != core_right:
        return -1 if core_left < core_right else 1
    if not left.prerelease and not right.prerelease:
        return 0
    if not left.prerelease:
        return 1
    if not right.prerelease:
        return -1
    for a, b in zip(left.prerelease, right.prerelease, strict=False):
        if a == b:
            continue
        a_numeric, b_numeric = a.isdigit(), b.isdigit()
        if a_numeric and b_numeric:
            return -1 if int(a) < int(b) else 1
        if a_numeric:
            return -1
        if b_numeric:
            return 1
        return -1 if a < b else 1
    if len(left.prerelease) == len(right.prerelease):
        return 0
    return -1 if len(left.prerelease) < len(right.prerelease) else 1


# ------------------------------------------------------------------ parsing
def _parse(scheme: VersionScheme, text: str) -> object | None:
    if not str(text or "").strip():
        return None
    if scheme is VersionScheme.SEMVER:
        return _parse_semver(text)
    if scheme is VersionScheme.HIKVISION:
        return parse_hikvision_firmware(text)
    if scheme is VersionScheme.DAHUA:
        return parse_dahua_firmware(text)
    return None


def _display(scheme: VersionScheme, parsed: object) -> str:
    if isinstance(parsed, Version):
        return parsed.display
    if isinstance(parsed, _SemVer):
        text = f"{parsed.major}.{parsed.minor}.{parsed.patch}"
        if parsed.prerelease:
            text += "-" + ".".join(parsed.prerelease)
        return text
    return str(parsed)


def detect_scheme(text: str, vendor: str = "") -> VersionScheme | None:
    """Infer the version scheme only when the syntax clearly belongs to one.

    A known vendor selects its firmware parser; otherwise strict SemVer is
    required.  Ambiguous strings return ``None`` so the caller reports
    ``unknown`` instead of guessing.
    """
    lowered = str(vendor or "").strip().lower()
    if lowered.startswith("hik") and parse_hikvision_firmware(text) is not None:
        return VersionScheme.HIKVISION
    if lowered.startswith("dahua") and parse_dahua_firmware(text) is not None:
        return VersionScheme.DAHUA
    if _parse_semver(text) is not None:
        return VersionScheme.SEMVER
    return None


def _to_scheme(scheme: VersionScheme | str | None) -> VersionScheme | None:
    if scheme is None:
        return None
    if isinstance(scheme, VersionScheme):
        return scheme
    try:
        return VersionScheme(str(scheme).strip().lower())
    except ValueError:
        return None


def compare_versions(
    scheme: VersionScheme | str,
    left: str,
    right: str,
) -> int | None:
    """Compare two versions under one scheme: -1/0/1, or ``None`` if unknown."""
    resolved = _to_scheme(scheme)
    if resolved is None:
        return None
    parsed_left = _parse(resolved, left)
    parsed_right = _parse(resolved, right)
    if parsed_left is None or parsed_right is None:
        return None
    if resolved is VersionScheme.SEMVER:
        return _compare_semver(parsed_left, parsed_right)  # type: ignore[arg-type]
    assert isinstance(parsed_left, Version) and isinstance(parsed_right, Version)
    if parsed_left.sort_key() == parsed_right.sort_key():
        return 0
    return -1 if parsed_left.sort_key() < parsed_right.sort_key() else 1


def compare_firmware(vendor: str, left: str, right: str) -> int | None:
    """Compare two firmware strings using the best-known scheme for ``vendor``.

    Returns ``None`` when either string cannot be ordered under one scheme.
    """
    scheme = detect_scheme(left, vendor)
    if scheme is None or detect_scheme(right, vendor) is not scheme:
        return None
    return compare_versions(scheme, left, right)


def evaluate_range(
    version: str,
    *,
    scheme: VersionScheme | str | None = None,
    vendor: str = "",
    affected_from: str = "",
    affected_to: str = "",
    fixed_from: str = "",
) -> VersionEvaluation:
    """Evaluate ``version`` against an affected window.

    Bounds are inclusive for ``affected_from``/``affected_to`` and exclusive for
    ``fixed_from`` (the fixed release itself is not affected).  When any bound
    exists but a version cannot be parsed under a known scheme the result is
    :attr:`VersionState.UNKNOWN` - never a guessed ``in-range``.
    """
    bounds = {
        "affected_from": affected_from,
        "affected_to": affected_to,
        "fixed_from": fixed_from,
    }
    provided = {name: value for name, value in bounds.items() if str(value or "").strip()}
    if not provided:
        return VersionEvaluation(
            VersionState.NOT_APPLICABLE, "no affected range was provided", version=version
        )

    resolved = _to_scheme(scheme) or detect_scheme(version, vendor)
    if resolved is None:
        return VersionEvaluation(
            VersionState.UNKNOWN,
            "version syntax is unknown or ambiguous; no ordering was assumed",
            version=version,
        )

    parsed_version = _parse(resolved, version)
    if parsed_version is None:
        return VersionEvaluation(
            VersionState.UNKNOWN,
            f"{version!r} cannot be parsed as {resolved.value}",
            scheme=resolved,
            version=version,
        )

    parsed_bounds: dict[str, object] = {}
    for name, value in provided.items():
        parsed = _parse(resolved, value)
        if parsed is None:
            return VersionEvaluation(
                VersionState.UNKNOWN,
                f"range bound {name}={value!r} cannot be parsed as {resolved.value}",
                scheme=resolved,
                version=version,
            )
        parsed_bounds[name] = parsed

    def compare(left: object, right: object) -> int:
        if resolved is VersionScheme.SEMVER:
            return _compare_semver(left, right)  # type: ignore[arg-type]
        assert isinstance(left, Version) and isinstance(right, Version)
        if left.sort_key() == right.sort_key():
            return 0
        return -1 if left.sort_key() < right.sort_key() else 1

    shown = _display(resolved, parsed_version)
    if "fixed_from" in parsed_bounds and compare(parsed_version, parsed_bounds["fixed_from"]) >= 0:
        return VersionEvaluation(
            VersionState.FIXED,
            f"{shown} is at or above the fixed release",
            scheme=resolved,
            version=version,
        )
    if "affected_from" in parsed_bounds and compare(parsed_version, parsed_bounds["affected_from"]) < 0:
        return VersionEvaluation(
            VersionState.BELOW,
            f"{shown} is below the first affected release",
            scheme=resolved,
            version=version,
        )
    if "affected_to" in parsed_bounds and compare(parsed_version, parsed_bounds["affected_to"]) > 0:
        return VersionEvaluation(
            VersionState.ABOVE,
            f"{shown} is above the last affected release",
            scheme=resolved,
            version=version,
        )
    return VersionEvaluation(
        VersionState.IN_RANGE,
        f"{shown} is inside the declared affected range",
        scheme=resolved,
        version=version,
    )
