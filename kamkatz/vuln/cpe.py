"""CPE 2.3 formatted-string parsing and matching.

A CPE name identifies a product the way NVD advisories do::

    cpe:2.3:part:vendor:product:version:update:edition:language:
        sw_edition:target_sw:target_hw:other

Only the fields needed for correlation are interpreted strictly.  Wildcards
follow the CPE specification: ``*`` (ANY) matches anything, ``-`` (NA) matches
only another NA value.  A concrete pattern value never matches a candidate that
is wildcarded or absent - that case is reported as ``unknown`` instead of being
assumed to match.

This module is deliberately local and total: it never performs network I/O and
:func:`parse_cpe` raises :class:`CPEError` (never returns a half-parsed name)
for malformed input.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum

#: Prefix of a CPE 2.3 formatted string.
_CPE23_PREFIX = "cpe:2.3:"

#: Number of components after the ``cpe:2.3`` prefix.
_COMPONENT_COUNT = 11

#: Component order in a CPE 2.3 formatted string.
_COMPONENT_NAMES = (
    "part",
    "vendor",
    "product",
    "version",
    "update",
    "edition",
    "language",
    "sw_edition",
    "target_sw",
    "target_hw",
    "other",
)

_ANY = "*"
_NA = "-"


class CPEError(ValueError):
    """Raised when a CPE string cannot be parsed."""


class CPEVersionState(str, Enum):
    """Outcome of comparing the version fields of two CPE names."""

    MATCH = "match"
    WILDCARD = "wildcard"
    MISMATCH = "mismatch"
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not-applicable"


def _unescape(text: str) -> str:
    """Resolve CPE backslash escaping (``\\:`` -> ``:``)."""
    return re.sub(r"\\(.)", r"\1", text)


def _split_components(body: str) -> list[str]:
    """Split on unescaped colons, preserving escaped ones."""
    parts: list[str] = []
    current: list[str] = []
    escaped = False
    for char in body:
        if escaped:
            current.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == ":":
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
    parts.append("".join(current))
    return parts


def normalize_component(value: str) -> str:
    """Lowercase and normalize one CPE component without inventing a value.

    Empty strings become ANY (``*``) and NA (``-``) is preserved.  Whitespace
    collapses to ``_`` as the CPE name binding requires.
    """
    text = str(value or "").strip()
    if text in ("", _ANY):
        return _ANY
    if text == _NA:
        return _NA
    text = _unescape(text)
    text = re.sub(r"\s+", "_", text.strip())
    return text.lower()


def canonical_name(value: str) -> str:
    """Comparison key for vendor/product tokens (``DS-2CD`` == ``ds_2cd``)."""
    return re.sub(r"[^a-z0-9]+", "", normalize_component(value))


def _is_any(value: str) -> bool:
    return value == _ANY


def _is_na(value: str) -> bool:
    return value == _NA


@dataclass(frozen=True, slots=True)
class CPE:
    """One parsed CPE 2.3 name."""

    part: str = _ANY
    vendor: str = _ANY
    product: str = _ANY
    version: str = _ANY
    update: str = _ANY
    edition: str = _ANY
    language: str = _ANY
    sw_edition: str = _ANY
    target_sw: str = _ANY
    target_hw: str = _ANY
    other: str = _ANY
    raw: str = field(default="", compare=False)

    # -- parsing ------------------------------------------------------------
    @classmethod
    def parse(cls, text: str) -> CPE:
        """Parse a ``cpe:2.3:...`` formatted string."""
        raw = str(text or "").strip()
        if not raw.lower().startswith(_CPE23_PREFIX):
            raise CPEError(f"not a CPE 2.3 formatted string: {text!r}")
        body = raw[len(_CPE23_PREFIX):]
        parts = _split_components(body)
        if len(parts) != _COMPONENT_COUNT:
            raise CPEError(
                f"CPE 2.3 needs {_COMPONENT_COUNT} components, got {len(parts)}: {text!r}"
            )
        values = {
            name: normalize_component(value)
            for name, value in zip(_COMPONENT_NAMES, parts, strict=True)
        }
        return cls(**values, raw=raw)

    # -- rendering ----------------------------------------------------------
    def to_string(self) -> str:
        values = [getattr(self, name) for name in _COMPONENT_NAMES]
        return _CPE23_PREFIX + ":".join(values)

    def to_dict(self) -> dict[str, str]:
        return {name: getattr(self, name) for name in _COMPONENT_NAMES}

    # -- convenience --------------------------------------------------------
    @property
    def product_key(self) -> str:
        """Normalized vendor/product pair used for coarse correlation."""
        return f"{canonical_name(self.vendor)}:{canonical_name(self.product)}"


def parse_cpe(text: str) -> CPE:
    """Module-level shorthand for :meth:`CPE.parse`."""
    return CPE.parse(text)


@dataclass(frozen=True, slots=True)
class CPEMatch:
    """Explainable result of matching one CPE pattern against a candidate."""

    matched: bool
    product_match: bool
    version_state: CPEVersionState
    detail: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "matched": self.matched,
            "product_match": self.product_match,
            "version_state": self.version_state.value,
            "detail": self.detail,
        }


def _component_matches(pattern: str, candidate: str) -> bool:
    if _is_any(pattern):
        return True
    if _is_na(pattern):
        return _is_na(candidate)
    if _is_any(candidate) or _is_na(candidate):
        return False
    return pattern == candidate


def _name_matches(pattern: str, candidate: str) -> bool:
    if _is_any(pattern):
        return True
    if _is_na(pattern):
        return _is_na(candidate)
    if _is_any(candidate) or _is_na(candidate):
        return False
    return canonical_name(pattern) == canonical_name(candidate)


def _match_version(
    pattern: str,
    candidate: str,
    version_matcher,
) -> tuple[CPEVersionState, str]:
    if _is_any(pattern):
        return CPEVersionState.WILDCARD, "pattern version is a wildcard"
    if _is_na(pattern):
        return (
            (CPEVersionState.NOT_APPLICABLE, "pattern version is not-applicable")
            if _is_na(candidate)
            else (CPEVersionState.MISMATCH, "pattern version is not-applicable but candidate has one")
        )
    if _is_any(candidate) or _is_na(candidate):
        return CPEVersionState.UNKNOWN, "candidate version is unknown"
    if version_matcher is not None:
        outcome = version_matcher(pattern, candidate)
        if outcome is True:
            return CPEVersionState.MATCH, "version matcher accepted the candidate"
        if outcome is False:
            return CPEVersionState.MISMATCH, "version matcher rejected the candidate"
        return CPEVersionState.UNKNOWN, "version matcher could not order the versions"
    if pattern.lower() == candidate.lower():
        return CPEVersionState.MATCH, "versions are identical"
    return CPEVersionState.MISMATCH, "versions differ"


def match_cpe(
    pattern: CPE | str,
    candidate: CPE | str,
    *,
    version_matcher=None,
) -> CPEMatch:
    """Match an advisory CPE ``pattern`` against an asset ``candidate``.

    ``version_matcher`` is an optional callable ``(pattern, candidate) ->
    bool | None`` used for range semantics.  ``None`` means "cannot decide" and
    is reported as :attr:`CPEVersionState.UNKNOWN`, never as a match.
    """
    pat = pattern if isinstance(pattern, CPE) else parse_cpe(pattern)
    cand = candidate if isinstance(candidate, CPE) else parse_cpe(candidate)

    if not _component_matches(pat.part, cand.part):
        return CPEMatch(False, False, CPEVersionState.UNKNOWN, "part differs")

    product_match = _name_matches(pat.vendor, cand.vendor) and _name_matches(
        pat.product, cand.product
    )
    if not product_match:
        return CPEMatch(False, False, CPEVersionState.UNKNOWN, "vendor/product differs")

    version_state, version_detail = _match_version(pat.version, cand.version, version_matcher)

    for name in ("update", "edition", "language", "sw_edition", "target_sw", "target_hw", "other"):
        if not _component_matches(getattr(pat, name), getattr(cand, name)):
            return CPEMatch(
                False,
                True,
                version_state,
                f"{name} differs ({getattr(pat, name)} != {getattr(cand, name)})",
            )

    matched = version_state in (CPEVersionState.MATCH, CPEVersionState.WILDCARD)
    return CPEMatch(matched, True, version_state, version_detail)
