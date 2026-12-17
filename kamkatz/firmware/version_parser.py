"""Firmware version parsing and affected-range checks.

Firmware strings come from device banners, ONVIF replies and user-supplied
files, so every parser is total: unparseable input returns ``None`` instead of
raising.  A :class:`Version` keeps the raw string and the vendor branch letter
for provenance, while ordering uses only the numeric release key
``(major, minor, patch, build-number)``.

None of this proves a device is vulnerable.  A :class:`FirmwareRange` only
answers "is this parsed version inside the affected window?"; the caller must
still verify model, firmware and vulnerability applicability.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_VERSION_RE = re.compile(r"(?i)(?:^|[^0-9])v?(\d{1,3})\.(\d{1,3})(?:\.(\d{1,7}))?")
_HIKVISION_RE = re.compile(r"(?i)(?:^|[^0-9])v?(\d{1,2})\.(\d{1,2})\.(\d{1,3})")
_DAHUA_RE = re.compile(r"(?i)(?:^|[^0-9])v?(\d{1,2})\.(\d{1,3})\.(\d{1,7})(?:\.(\d{1,3}))?")
_EXPLICIT_BUILD_RE = re.compile(r"(?i)build\s*[:_#-]?\s*(\d{4,8})")
_BUILD_DATE_RE = re.compile(r"(?i)build\s+date\s*[:_]?\s*(\d{4})-(\d{2})-(\d{2})")
_SUFFIX_BUILD_RE = re.compile(r"[._-](\d{6}|\d{8})(?!\d)")
_YMD_RE = re.compile(r"(?<!\d)((?:19|20)\d{2})(\d{2})(\d{2})(?!\d)")
_BRANCH_RE = re.compile(r"\.([A-Z])(?=[.,\s]|$)")
_PAREN_BRANCH_RE = re.compile(r"\(([A-Za-z0-9._-]{1,20})\)")


@dataclass(frozen=True, slots=True, eq=False)
class Version:
    """One parsed firmware version.

    ``build`` keeps whatever build token the string carried (often a date such
    as ``230906``); ``branch`` keeps a vendor branch letter or label (for
    example Dahua's ``R``).  ``raw`` is the original text and never affects
    ordering.
    """

    major: int = 0
    minor: int = 0
    patch: int = 0
    build: str = ""
    branch: str = ""
    raw: str = ""

    def sort_key(self) -> tuple[int, int, int, int]:
        """Numeric ordering key; the build string compares by its first number."""
        return (self.major, self.minor, self.patch, _build_number(self.build))

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        return self.sort_key() == other.sort_key()

    def __hash__(self) -> int:
        return hash(self.sort_key())

    def __lt__(self, other: Version) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        return self.sort_key() < other.sort_key()

    def __le__(self, other: Version) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        return self.sort_key() <= other.sort_key()

    def __gt__(self, other: Version) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        return self.sort_key() > other.sort_key()

    def __ge__(self, other: Version) -> bool:
        if not isinstance(other, Version):
            return NotImplemented
        return self.sort_key() >= other.sort_key()

    @property
    def display(self) -> str:
        text = f"{self.major}.{self.minor}.{self.patch}"
        if self.build:
            text += f" build {self.build}"
        if self.branch:
            text += f" {self.branch}"
        return text


def _build_number(build: str) -> int:
    match = re.search(r"\d+", build)
    return int(match.group(0)) if match else 0


def _extract_build(text: str) -> str:
    """Pull a build token out of a firmware string, preferring explicit dates."""
    match = _BUILD_DATE_RE.search(text)
    if match:
        return f"{match.group(1)}{match.group(2)}{match.group(3)}"
    match = _EXPLICIT_BUILD_RE.search(text)
    if match:
        return match.group(1)
    match = _SUFFIX_BUILD_RE.search(text)
    if match:
        return match.group(1)
    match = _YMD_RE.search(text)
    if match:
        return f"{match.group(1)}{match.group(2)}{match.group(3)}"
    return ""


def _version(text: str, match: re.Match[str], build: str, branch: str = "") -> Version:
    return Version(
        major=int(match.group(1)),
        minor=int(match.group(2)),
        patch=int(match.group(3) or 0),
        build=build,
        branch=branch,
        raw=text,
    )


def parse_hikvision_firmware(text: str) -> Version | None:
    """Parse Hikvision-style strings such as ``V5.5.82 build 230906``.

    Also accepts ``V5.7.3_220112`` and plain ``V4.1.0``.
    """
    if not text:
        return None
    match = _HIKVISION_RE.search(text)
    if not match:
        return None
    return _version(text, match, _extract_build(text))


def parse_dahua_firmware(text: str) -> Version | None:
    """Parse Dahua-style strings such as ``2.800.0000000.10.R``.

    Handles ``Build Date: YYYY-MM-DD`` suffixes and long product names like
    ``DH_IPC-HX5X3X-Rhea_MultiLang_NP_Stream3_V2.800.0000013.0.R.200605``.
    The trailing branch letter is preserved in ``branch``.
    """
    if not text:
        return None
    match = _DAHUA_RE.search(text)
    if not match:
        return None
    tail = text[match.end() :]
    branch_match = _BRANCH_RE.search(tail)
    branch = branch_match.group(1) if branch_match else ""
    build = _extract_build(text) or (match.group(4) or "")
    return _version(text, match, build, branch)


def parse_generic_firmware(text: str) -> Version | None:
    """Best-effort parse of any firmware-like string.

    Used when the vendor is unknown.  A parenthesized token, when present,
    becomes the branch label; build extraction is the same as the vendor
    parsers.
    """
    if not text:
        return None
    match = _VERSION_RE.search(text)
    if not match:
        return None
    branch_match = _PAREN_BRANCH_RE.search(text)
    branch = branch_match.group(1) if branch_match else ""
    return _version(text, match, _extract_build(text), branch)


@dataclass(frozen=True, slots=True)
class FirmwareRange:
    """An affected firmware window.

    ``affected_from``/``affected_to`` are inclusive; ``fixed_from`` is
    exclusive (the fixed release itself is not affected).  An empty range
    contains nothing: missing data is never a claim that every version is
    affected.
    """

    affected_from: Version | None = None
    affected_to: Version | None = None
    fixed_from: Version | None = None

    def contains(self, version: Version) -> bool:
        """True when ``version`` falls inside the affected window."""
        if self.affected_from is None and self.affected_to is None and self.fixed_from is None:
            return False
        key = version.sort_key()
        if self.fixed_from is not None and key >= self.fixed_from.sort_key():
            return False
        if self.affected_from is not None and key < self.affected_from.sort_key():
            return False
        return not (self.affected_to is not None and key > self.affected_to.sort_key())
