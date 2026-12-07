"""Static Nmap NSE metadata indexer.

NSE scripts are Lua programs, and Nmap explicitly warns that NSE scripts are
*not sandboxed*. This module therefore never runs Lua and never invokes Nmap:
a script is read as text, hashed, and its header metadata is parsed with a
small defensive scanner. When a field cannot be understood it is left empty
instead of guessed.

The header fields are ordinary Lua assignments near the top of the file
(``description``, ``author``, ``license``, ``categories``). Only assignments at
column zero are considered, values are parsed as Lua strings/tables without
evaluation, and scanning resumes after each parsed value so text *inside* a
description can never be mistaken for metadata.

Category policy is enforced separately by :func:`approved_for_profile`: the
safe profile only admits ``safe``/``discovery``/``version`` scripts, while
``brute``, ``dos``, ``exploit``, ``intrusive``, ``fuzzer`` and ``auth`` need an
explicit operator decision.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Collection
from dataclasses import dataclass
from pathlib import Path
from typing import Any

#: Categories known to Nmap, plus the policy-relevant aliases.
NSE_CATEGORIES = frozenset(
    {
        "auth",
        "broadcast",
        "brute",
        "default",
        "discovery",
        "dos",
        "exploit",
        "external",
        "fuzzer",
        "intrusive",
        "malware",
        "safe",
        "version",
        "vuln",
    }
)

#: Categories that need an explicit operator/policy decision before use.
RISKY_CATEGORIES = frozenset({"auth", "brute", "dos", "exploit", "fuzzer", "intrusive"})

#: What the safe profile may run without further review.
SAFE_PROFILE_CATEGORIES = frozenset({"safe", "discovery", "version"})

#: Named profiles and the categories they admit. Anything not listed here is
#: rejected: a profile name is never a blanket approval.
CATEGORY_PROFILES: dict[str, frozenset[str]] = {
    "safe": SAFE_PROFILE_CATEGORIES,
    "default": SAFE_PROFILE_CATEGORIES | {"default"},
    "vuln": SAFE_PROFILE_CATEGORIES | {"default", "vuln"},
}

_META_ASSIGN = re.compile(r"^(description|author|license|categories)\s*=\s*", re.MULTILINE)
_LONG_BRACKET_OPEN = re.compile(r"\[(=*)\[")
_COMMENT_LINE = re.compile(r"^\s*--")

#: Sanity cap: NSE scripts are small text files.
MAX_SCRIPT_BYTES = 4 * 1024 * 1024


class NSEIndexError(ValueError):
    """Raised when an NSE script path cannot be indexed."""


@dataclass(frozen=True, slots=True)
class NSEScript:
    """Metadata parsed from one NSE script header.

    ``path`` is a KAMKATZ extension so an index can point back at the script;
    everything else is the documented metadata.
    """

    script_id: str
    filename: str
    categories: tuple[str, ...] = ()
    description: str = ""
    author: str = ""
    license: str = ""
    source_hash: str = ""
    path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "script_id": self.script_id,
            "filename": self.filename,
            "categories": list(self.categories),
            "description": self.description,
            "author": self.author,
            "license": self.license,
            "source_hash": self.source_hash,
            "path": self.path,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> NSEScript:
        return cls(
            script_id=str(data.get("script_id") or ""),
            filename=str(data.get("filename") or ""),
            categories=tuple(str(c).lower() for c in data.get("categories") or ()),
            description=str(data.get("description") or ""),
            author=str(data.get("author") or ""),
            license=str(data.get("license") or ""),
            source_hash=str(data.get("source_hash") or ""),
            path=str(data.get("path") or ""),
        )


# --------------------------------------------------------------- Lua scanning
def _read_quoted(text: str, pos: int) -> tuple[str, int]:
    quote = text[pos]
    i = pos + 1
    chars: list[str] = []
    while i < len(text):
        char = text[i]
        if char == "\\" and i + 1 < len(text):
            escaped = text[i + 1]
            chars.append({"n": "\n", "t": "\t", "r": "\r"}.get(escaped, escaped))
            i += 2
            continue
        if char == quote:
            return "".join(chars), i + 1
        chars.append(char)
        i += 1
    return "".join(chars), i


def _read_table(text: str, pos: int) -> tuple[list[str], int]:
    """Read a Lua table literal, collecting the strings it contains."""
    values: list[str] = []
    depth = 0
    i = pos
    while i < len(text):
        char = text[i]
        if char == "{":
            depth += 1
            i += 1
        elif char == "}":
            depth -= 1
            i += 1
            if depth == 0:
                return values, i
        elif char in "\"'":
            value, i = _read_quoted(text, i)
            values.append(value)
        elif text.startswith("--", i):
            newline = text.find("\n", i)
            i = len(text) if newline == -1 else newline + 1
        elif char == "[" and (match := _LONG_BRACKET_OPEN.match(text, i)):
            close = "]" + match.group(1) + "]"
            end = text.find(close, match.end())
            i = len(text) if end == -1 else end + len(close)
        else:
            i += 1
    return values, i


def _read_value(text: str, pos: int) -> tuple[str | list[str] | None, int]:
    """Parse one Lua literal (string, long string or table) without evaluating it."""
    length = len(text)
    while pos < length and text[pos].isspace():
        pos += 1
    if pos >= length:
        return None, length
    if match := _LONG_BRACKET_OPEN.match(text, pos):
        close = "]" + match.group(1) + "]"
        start = match.end()
        end = text.find(close, start)
        if end == -1:
            return text[start:], length
        return text[start:end], end + len(close)
    if text[pos] in "\"'":
        return _read_quoted(text, pos)
    if text[pos] == "{":
        return _read_table(text, pos)
    return None, pos


def _inside_comment(text: str, pos: int) -> bool:
    line_start = text.rfind("\n", 0, pos) + 1
    return _COMMENT_LINE.match(text[line_start:pos]) is not None


def parse_nse_header(text: str) -> dict[str, Any]:
    """Extract header metadata from NSE Lua source as text. Never runs Lua."""
    authors: list[str] = []
    licenses: list[str] = []
    categories: list[str] = []
    description = ""
    pos = 0
    while True:
        match = _META_ASSIGN.search(text, pos)
        if match is None:
            break
        if _inside_comment(text, match.start()):
            pos = match.end()
            continue
        key = match.group(1)
        value, end = _read_value(text, match.end())
        pos = max(end, match.end())
        if key == "description" and isinstance(value, str):
            description = value.strip()
        elif key == "author" and isinstance(value, str):
            authors.append(value.strip())
        elif key == "license" and isinstance(value, str):
            licenses.append(value.strip())
        elif key == "categories":
            raw = value if isinstance(value, list) else [value] if isinstance(value, str) else []
            for item in raw:
                category = str(item).strip().lower()
                if category and category not in categories:
                    categories.append(category)
    return {
        "description": description,
        "author": ", ".join(a for a in authors if a),
        "license": "; ".join(item for item in licenses if item),
        "categories": tuple(categories),
    }


# ------------------------------------------------------------------- indexing
def index_nse_script(path: str | Path) -> NSEScript:
    """Index one ``.nse`` file: hash it and parse its header as text."""
    source = Path(path)
    if source.suffix.lower() != ".nse":
        raise NSEIndexError(f"{source}: not an .nse script")
    try:
        data = source.read_bytes()
    except OSError as exc:
        raise NSEIndexError(f"{source}: {exc}") from exc
    if len(data) > MAX_SCRIPT_BYTES:
        raise NSEIndexError(f"{source}: script exceeds {MAX_SCRIPT_BYTES} bytes")
    text = data.decode("utf-8-sig", "replace")
    header = parse_nse_header(text)
    return NSEScript(
        script_id=source.stem,
        filename=source.name,
        categories=header["categories"],
        description=header["description"],
        author=header["author"],
        license=header["license"],
        source_hash=hashlib.sha256(data).hexdigest(),
        path=str(source),
    )


def index_nse_scripts(path: str | Path) -> list[NSEScript]:
    """Index every NSE script under a file or directory.

    Unreadable or malformed scripts are skipped so one hostile file cannot
    abort the index. No Lua interpreter and no Nmap process is ever started.
    """
    root = Path(path)
    if root.is_file():
        return [index_nse_script(root)]
    if not root.is_dir():
        raise NSEIndexError(f"{root}: no such file or directory")
    scripts: list[NSEScript] = []
    for file in sorted(root.rglob("*.nse")):
        try:
            scripts.append(index_nse_script(file))
        except NSEIndexError:
            continue
    return scripts


# --------------------------------------------------------------- profile policy
def approved_for_profile(
    script: NSEScript,
    profile: str | Collection[str] = "safe",
) -> bool:
    """Whether a script may run under a profile.

    ``profile`` may be a named profile (``safe``, ``default``, ``vuln``) or an
    explicit collection of categories. Named profiles never approve the risky
    categories (``auth``/``brute``/``dos``/``exploit``/``fuzzer``/``intrusive``)
    or a ``vuln`` script in the safe profile. Passing an explicit category
    collection *is* the operator's policy decision and is the only way to
    enable those categories.

    A script without categories is never approved: absence of metadata is not
    evidence of safety.
    """
    categories = frozenset(category.lower() for category in script.categories)
    if not categories:
        return False

    if not isinstance(profile, str):
        allowed = frozenset(str(category).lower() for category in profile)
        return bool(allowed) and categories <= allowed

    name = profile.strip().lower()
    if name in {"explicit", "all", "intrusive"}:
        # A blanket name is not an explicit per-category decision.
        return False
    allowed = CATEGORY_PROFILES.get(name)
    if allowed is None:
        return False
    if categories & RISKY_CATEGORIES:
        return False
    if "vuln" in categories and name == "safe":
        return False
    return categories <= allowed


__all__ = [
    "CATEGORY_PROFILES",
    "MAX_SCRIPT_BYTES",
    "NSE_CATEGORIES",
    "RISKY_CATEGORIES",
    "SAFE_PROFILE_CATEGORIES",
    "NSEIndexError",
    "NSEScript",
    "approved_for_profile",
    "index_nse_script",
    "index_nse_scripts",
    "parse_nse_header",
]
