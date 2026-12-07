"""Static, non-executing indexer for Metasploit module metadata.

Metasploit modules are Ruby programs and therefore untrusted executable code.
This module only ever reads them as text: nothing here requires, loads, evals
or shells out to Ruby.  The parser is a small defensive scanner for the
metadata keys KAMKATZ needs; when it cannot understand a value the field is
left empty and a warning is recorded instead of guessing.

Only ``modules/auxiliary/`` and ``modules/exploit/`` are indexed.  For each
module the index stores the source path and its SHA-256, never a copied module
body, so the catalogue can never become a launcher for the code it describes.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

from ..base import IntegrationUnavailable
from .discovery import MetasploitInstall

#: Version of the index document format.
SCHEMA_VERSION = "1"

#: Module trees KAMKATZ indexes. Payload/post/evasion trees are never indexed.
INDEXABLE_MODULE_TYPES: tuple[str, ...] = ("auxiliary", "exploit")

#: Refuse to parse absurdly large "modules"; they are still hashed.
MAX_MODULE_BYTES = 4 * 1024 * 1024

_PAIRS = {"[": "]", "{": "}", "(": ")"}
_PERCENT_LITERAL = re.compile(r"%[qQwWiI]?([\(\[\{<])")
_WORD_ARRAY = re.compile(r"%[wWiI][\(\[\{<](.*?)[\)\]\}>]", re.DOTALL)
_REFERENCE_PAIR = re.compile(
    r"\[\s*['\"]([A-Za-z]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]\s*\]"
)
_OPT_NEW = re.compile(
    r"Opt(?:String|Int|Enum|Bool|Address|Port|Path|Float|Raw)\.new\(\s*"
    r"['\"]([A-Za-z0-9_]+)['\"]\s*,\s*\[([^\]]*)\]",
    re.DOTALL,
)
_OPT_SIMPLE = re.compile(r"Opt::([A-Za-z0-9_]+)\(\s*([^)]*)\)")
_DEFAULT_OPTION_PAIR = re.compile(r"['\"]([A-Za-z0-9_]+)['\"]\s*=>\s*([^,}\n]+)")
_TARGET_ENTRY = re.compile(r"\[\s*['\"]([^'\"]+)['\"]\s*,")
_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
_CHECK_RE = re.compile(r"^\s*def\s+check\b", re.MULTILINE)

#: Camera/recorder vocabulary and weights used for relevance scoring.
CAMERA_KEYWORDS: dict[str, int] = {
    "onvif": 4,
    "rtsp": 3,
    "dvrip": 4,
    "cctv": 4,
    "ip camera": 5,
    "ipcam": 4,
    "network camera": 4,
    "nvr": 3,
    "dvr": 3,
    "digital video recorder": 4,
    "video surveillance": 4,
    "surveillance": 2,
    "recorder": 2,
    "webcam": 2,
    "video encoder": 3,
    "embedded web server": 2,
    "hikvision": 4,
    "dahua": 4,
    "reolink": 4,
    "uniview": 4,
    "vivotek": 4,
    "hanwha": 4,
    "samsung techwin": 4,
    "tiandy": 4,
    "xiongmai": 4,
    "foscam": 4,
    "amcrest": 3,
    "lorex": 3,
    "swann": 3,
    "avtech": 4,
    "geovision": 4,
    "mobotix": 4,
    "arecont": 4,
    "pelco": 3,
    "axis": 2,
    "bosch": 2,
    "panasonic": 2,
    "sony": 1,
    "tvt": 2,
    "goahead": 2,
    "mini httpd": 2,
    "thttpd": 2,
    "boa": 1,
}

#: Protocol vocabulary mapped to canonical search tags.
PROTOCOL_HINTS: dict[str, str] = {
    "rtsp": "rtsp",
    "onvif": "onvif",
    "dvrip": "dvrip",
    "http": "http",
    "https": "https",
    "telnet": "telnet",
    "ftp": "ftp",
    "snmp": "snmp",
    "ssh": "ssh",
    "ws discovery": "ws-discovery",
    "ssdp": "ssdp",
    "upnp": "upnp",
    "mqtt": "mqtt",
}

#: Well-known camera/recorder ports mapped to the protocol they usually speak.
PORT_HINTS: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    80: "http",
    161: "snmp",
    443: "https",
    554: "rtsp",
    1900: "ssdp",
    3702: "ws-discovery",
    8000: "http",
    8080: "http",
    8554: "rtsp",
    10554: "rtsp",
    34567: "dvrip",
    37777: "dvrip",
}

_RELEVANCE_SCALE = 12.0


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _int_list(value: Any) -> list[int]:
    """Coerce a JSON value to ``list[int]``, dropping entries that are not numeric."""
    if not isinstance(value, (list, tuple)):
        return []
    out: list[int] = []
    for item in value:
        try:
            out.append(int(item))
        except (TypeError, ValueError):
            continue
    return out


# ------------------------------------------------------------------ text scanner
def _read_quoted(text: str, start: int) -> tuple[str, int]:
    """Read one Ruby single/double quoted string, returning (value, end)."""
    quote = text[start]
    out: list[str] = []
    i = start + 1
    while i < len(text):
        char = text[i]
        if char == "\\" and i + 1 < len(text):
            escaped = text[i + 1]
            out.append({"n": "\n", "t": "\t"}.get(escaped, escaped))
            i += 2
            continue
        if char == quote:
            return "".join(out), i + 1
        out.append(char)
        i += 1
    return "".join(out), i


def _strip_comments(text: str) -> str:
    """Drop full-line ``#`` comments and ``=begin``/``=end`` blocks.

    Only whole comment lines are removed so ``#`` inside multi-line string
    values is preserved.
    """
    lines: list[str] = []
    in_block = False
    for line in text.splitlines(keepends=True):
        stripped = line.lstrip()
        if in_block:
            if stripped.startswith("=end"):
                in_block = False
            continue
        if stripped.startswith("=begin"):
            in_block = True
            continue
        if stripped.startswith("#"):
            continue
        lines.append(line)
    return "".join(lines)


def _read_balanced(text: str, start: int) -> tuple[str, int]:
    """Read a balanced ``[]``/``{}``/``()`` block, skipping strings and comments."""
    stack: list[str] = []
    i = start
    while i < len(text):
        char = text[i]
        if char in "'\"":
            _, i = _read_quoted(text, i)
            continue
        if char == "#":
            newline = text.find("\n", i)
            i = len(text) if newline < 0 else newline
            continue
        if char in _PAIRS:
            stack.append(_PAIRS[char])
        elif stack and char == stack[-1]:
            stack.pop()
            if not stack:
                return text[start : i + 1], i + 1
        i += 1
    return text[start:], i


def _read_value(text: str, start: int) -> tuple[str, int]:
    """Read one Ruby value starting at ``start``; returns (text, end)."""
    i = start
    while i < len(text) and text[i] in " \t\r\n":
        i += 1
    if i >= len(text):
        return "", i
    char = text[i]
    if char in "'\"":
        return _read_quoted(text, i)
    percent = _PERCENT_LITERAL.match(text, i)
    if percent:
        opener = percent.group(1)
        closer = _PAIRS[opener]
        depth = 1
        j = percent.end()
        body: list[str] = []
        while j < len(text) and depth:
            current = text[j]
            if current == "\\" and j + 1 < len(text):
                body.append(text[j + 1])
                j += 2
                continue
            if current == opener:
                depth += 1
            elif current == closer:
                depth -= 1
                if depth == 0:
                    break
            body.append(current)
            j += 1
        return "".join(body), j + 1
    if text.startswith("<<", i):
        heredoc = re.match(r"<<[~-]?['\"]?([A-Za-z_]\w*)['\"]?", text[i:])
        if heredoc:
            terminator = heredoc.group(1)
            line_end = text.find("\n", i)
            if line_end >= 0:
                body_start = line_end + 1
                scan = body_start
                while scan < len(text):
                    end = text.find("\n", scan)
                    if end < 0:
                        end = len(text)
                    if text[scan:end].strip() == terminator:
                        return text[body_start:scan].strip(), end + 1
                    scan = end + 1
                return text[body_start:].strip(), len(text)
    if char in _PAIRS:
        return _read_balanced(text, i)
    j = i
    while j < len(text) and text[j] not in ",\n#":
        j += 1
    return text[i:j].strip(), j


def _metadata_value(text: str, *keys: str) -> str | None:
    """Return the raw Ruby value for the first metadata key found, if any."""
    for key in keys:
        match = re.search(rf"""['"]{re.escape(key)}['"]\s*=>\s*""", text)
        if match:
            value, _ = _read_value(text, match.end())
            return value
    return None


def _quoted_strings(block: str) -> list[str]:
    out: list[str] = []
    i = 0
    while i < len(block):
        if block[i] in "'\"":
            value, i = _read_quoted(block, i)
            out.append(value)
        else:
            i += 1
    return out


def _tokens_in(block: str) -> list[str]:
    """Extract scalar tokens from a Ruby literal (quoted strings, %w arrays).

    ``_read_value`` unwraps ``%w[...]`` before we see it, so a bare
    whitespace/comma separated fallback recovers those words.  It is skipped
    for ``::`` constants so platform/arch parsers can handle them themselves.
    """
    tokens: list[str] = []
    for match in _WORD_ARRAY.finditer(block):
        tokens.extend(part for part in match.group(1).split() if part)
    remainder = _WORD_ARRAY.sub(" ", block)
    tokens.extend(_quoted_strings(remainder))
    if not tokens and "::" not in block:
        tokens.extend(part for part in re.split(r"[\s,]+", block) if part)
    return [token.strip() for token in tokens if token.strip()]


def _clean_scalar(value: str | None) -> str | None:
    if value is None:
        return None
    text = value.strip()
    if not text:
        return None
    if text[0] in "'\"":
        text, _ = _read_quoted(text, 0)
        text = text.strip()
    if text.lower() in {"nil", "false", "none", "unknown"}:
        return None
    return text


def _normalize_text(value: str | None) -> str:
    return " ".join((value or "").split())


# ---------------------------------------------------------------- field parsers
def _parse_references(block: str | None) -> list[str]:
    """Normalize a References array into CVE ids, URLs and ``kind:value`` refs."""
    if not block:
        return []
    references: list[str] = []
    seen: set[str] = set()
    for kind, value in _REFERENCE_PAIR.findall(block):
        upper = kind.upper()
        if upper == "CVE":
            reference = (
                value.upper() if value.upper().startswith("CVE-") else f"CVE-{value.upper()}"
            )
        elif upper in {"URL", "URLS", "HTTP"}:
            reference = value
        else:
            reference = f"{kind.lower()}:{value}"
        if reference not in seen:
            seen.add(reference)
            references.append(reference)
    return references


def _clean_option_default(value: str) -> str:
    text = value.strip()
    if not text:
        return ""
    if text[0] in "'\"":
        text, _ = _read_quoted(text, 0)
    text = text.strip()
    if text.lower() in {"nil", "none"}:
        return ""
    return text


def _parse_options(text: str) -> tuple[dict[str, str], list[str]]:
    """Parse ``register_options`` entries into defaults and required names."""
    defaults: dict[str, str] = {}
    required: list[str] = []
    for match in _OPT_NEW.finditer(text):
        name, inner = match.group(1), match.group(2)
        detail = re.match(
            r"\s*(true|false)\s*,\s*['\"](.*?)['\"](?:\s*,\s*(.*))?", inner, re.DOTALL
        )
        if detail:
            is_required = detail.group(1) == "true"
            default = _clean_option_default(detail.group(3) or "")
        else:
            is_required = False
            default = ""
        if default:
            defaults.setdefault(name, default)
        if is_required and name not in required:
            required.append(name)
    for match in _OPT_SIMPLE.finditer(text):
        name = match.group(1)
        default = _clean_option_default(match.group(2))
        if default:
            defaults.setdefault(name, default)
    return defaults, required


def _parse_default_options(block: str | None) -> dict[str, str]:
    if not block:
        return {}
    return {
        name: _clean_option_default(value)
        for name, value in _DEFAULT_OPTION_PAIR.findall(block)
    }


def _parse_targets(block: str | None) -> list[str]:
    if not block:
        return []
    targets: list[str] = []
    for name in _TARGET_ENTRY.findall(block):
        cleaned = name.strip()
        if cleaned and cleaned not in targets:
            targets.append(cleaned)
    return targets


def _parse_rank(block: str | None) -> str | None:
    if not block:
        return None
    match = re.search(r"[A-Za-z_][A-Za-z0-9_:]*", block)
    if not match:
        return None
    token = match.group(0).split("::")[-1]
    token = token.removesuffix("Ranking").strip()
    return token or None


def _platform_tokens(block: str | None) -> list[str]:
    if not block:
        return []
    tokens = [token.lower() for token in _tokens_in(block)]
    if not tokens:
        tokens = [part.lower() for part in re.findall(r"Platform::([A-Za-z0-9_]+)", block)]
    return sorted(set(tokens))


def _arch_tokens(block: str | None) -> list[str]:
    if not block:
        return []
    raw = re.findall(r"\bARCH_[A-Z0-9_]+\b", block) or _tokens_in(block)
    out: list[str] = []
    for item in raw:
        if item.upper().startswith("ARCH_"):
            out.append(item[5:].lower())
        else:
            out.append(item.lower())
    return sorted(set(out))


def _parse_ports(defaults: dict[str, str]) -> list[int]:
    ports: set[int] = set()
    for key in ("RPORT", "CPORT", "LPORT"):
        value = defaults.get(key, "")
        if value.isdigit():
            ports.add(int(value))
    return sorted(ports)


def _score_relevance(module: ModuleMetadata) -> tuple[float, list[str], list[str]]:
    """Score how relevant one module is to camera/recorder assessment."""
    haystack = " ".join(
        [
            module.module_path,
            module.name,
            module.description,
            *module.authors,
            *module.references,
            *module.targets,
            *module.platforms,
            *(f"{key}={value}" for key, value in module.default_options.items()),
        ]
    ).lower()
    normalized = re.sub(r"[_\-/]+", " ", haystack)

    score = 0.0
    reasons: list[str] = []
    tags: set[str] = set()
    for keyword, weight in CAMERA_KEYWORDS.items():
        if keyword in normalized:
            score += weight
            reasons.append(f"keyword:{keyword}")
            tags.add(keyword)
    for cve in sorted({match.upper() for match in _CVE_RE.findall(" ".join(module.references))}):
        score += 2
        reasons.append(f"cve:{cve}")
        tags.add(cve.lower())
    for port in module.ports:
        hint = PORT_HINTS.get(port)
        if hint:
            tags.add(hint)
            reasons.append(f"port:{port}")
            score += 1
    for keyword, protocol in PROTOCOL_HINTS.items():
        if keyword in normalized:
            tags.add(protocol)
    return min(1.0, round(score / _RELEVANCE_SCALE, 3)), reasons, sorted(tags)


# ------------------------------------------------------------------ data model
@dataclass(slots=True)
class ModuleMetadata:
    """Statically parsed metadata for one Metasploit module.

    ``file_path`` points at the original Ruby source and ``sha256`` identifies
    exactly which revision was indexed; no module body is stored.
    """

    module_path: str
    module_type: str
    name: str
    description: str = ""
    authors: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    disclosure_date: str | None = None
    rank: str | None = None
    platforms: list[str] = field(default_factory=list)
    arch: list[str] = field(default_factory=list)
    targets: list[str] = field(default_factory=list)
    default_options: dict[str, str] = field(default_factory=dict)
    required_options: list[str] = field(default_factory=list)
    check_supported: bool = False
    file_path: str = ""
    sha256: str = ""
    ports: list[int] = field(default_factory=list)
    relevance_score: float = 0.0
    relevance_reasons: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    parse_warnings: list[str] = field(default_factory=list)

    @property
    def camera_relevant(self) -> bool:
        return self.relevance_score > 0.0

    @property
    def cves(self) -> list[str]:
        return [ref for ref in self.references if ref.upper().startswith("CVE-")]

    def to_dict(self) -> dict[str, Any]:
        return {
            "module_path": self.module_path,
            "module_type": self.module_type,
            "name": self.name,
            "description": self.description,
            "authors": list(self.authors),
            "references": list(self.references),
            "disclosure_date": self.disclosure_date,
            "rank": self.rank,
            "platforms": list(self.platforms),
            "arch": list(self.arch),
            "targets": list(self.targets),
            "default_options": dict(self.default_options),
            "required_options": list(self.required_options),
            "check_supported": self.check_supported,
            "file_path": self.file_path,
            "sha256": self.sha256,
            "ports": list(self.ports),
            "relevance_score": self.relevance_score,
            "relevance_reasons": list(self.relevance_reasons),
            "tags": list(self.tags),
            "parse_warnings": list(self.parse_warnings),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ModuleMetadata:
        return cls(
            module_path=str(data.get("module_path", "")),
            module_type=str(data.get("module_type", "other")),
            name=str(data.get("name", "")),
            description=str(data.get("description", "")),
            authors=[str(item) for item in data.get("authors", [])],
            references=[str(item) for item in data.get("references", [])],
            disclosure_date=data.get("disclosure_date"),
            rank=data.get("rank"),
            platforms=[str(item) for item in data.get("platforms", [])],
            arch=[str(item) for item in data.get("arch", [])],
            targets=[str(item) for item in data.get("targets", [])],
            default_options={
                str(key): str(value)
                for key, value in (data.get("default_options") or {}).items()
            },
            required_options=[str(item) for item in data.get("required_options", [])],
            check_supported=bool(data.get("check_supported", False)),
            file_path=str(data.get("file_path", "")),
            sha256=str(data.get("sha256", "")),
            ports=_int_list(data.get("ports")),
            relevance_score=float(data.get("relevance_score", 0.0)),
            relevance_reasons=[str(item) for item in data.get("relevance_reasons", [])],
            tags=[str(item) for item in data.get("tags", [])],
            parse_warnings=[str(item) for item in data.get("parse_warnings", [])],
        )


@dataclass(slots=True)
class MetasploitIndex:
    """One complete static index of a module tree."""

    framework_version: str | None
    framework_root: str
    modules_path: str
    modules: list[ModuleMetadata] = field(default_factory=list)
    generated_at: str = field(default_factory=_utc_now)
    tree_signature: str = ""
    schema_version: str = SCHEMA_VERSION

    def camera_relevant(self) -> list[ModuleMetadata]:
        return [module for module in self.modules if module.camera_relevant]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "framework_version": self.framework_version,
            "framework_root": self.framework_root,
            "modules_path": self.modules_path,
            "generated_at": self.generated_at,
            "tree_signature": self.tree_signature,
            "modules": [module.to_dict() for module in self.modules],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> MetasploitIndex:
        modules_raw = data.get("modules") or []
        return cls(
            framework_version=data.get("framework_version"),
            framework_root=str(data.get("framework_root", "")),
            modules_path=str(data.get("modules_path", "")),
            modules=[
                ModuleMetadata.from_dict(item)
                for item in modules_raw
                if isinstance(item, dict)
            ],
            generated_at=str(data.get("generated_at", "")),
            tree_signature=str(data.get("tree_signature", "")),
            schema_version=str(data.get("schema_version", SCHEMA_VERSION)),
        )


class _ModuleSource(Protocol):
    """Anything exposing a list of modules plus optional version/signature."""

    modules: list[ModuleMetadata]
    framework_version: str | None
    tree_signature: str


@dataclass(frozen=True, slots=True)
class IndexDiff:
    """Difference between two indexes (or catalogues)."""

    added: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()
    changed: tuple[str, ...] = ()
    unchanged: int = 0
    old_version: str | None = None
    new_version: str | None = None

    @property
    def empty(self) -> bool:
        return not (self.added or self.removed or self.changed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "added": list(self.added),
            "removed": list(self.removed),
            "changed": list(self.changed),
            "unchanged": self.unchanged,
            "old_version": self.old_version,
            "new_version": self.new_version,
            "empty": self.empty,
        }


def _module_fingerprint(module: ModuleMetadata) -> str:
    if module.sha256:
        return module.sha256
    return hashlib.sha256(
        repr(sorted(module.to_dict().items())).encode("utf-8")
    ).hexdigest()


def diff_indexes(old: _ModuleSource, new: _ModuleSource) -> IndexDiff:
    """Compare two indexes by module path + source hash."""
    old_map = {module.module_path: module for module in old.modules}
    new_map = {module.module_path: module for module in new.modules}
    common = set(old_map) & set(new_map)
    changed = sorted(
        path
        for path in common
        if _module_fingerprint(old_map[path]) != _module_fingerprint(new_map[path])
    )
    return IndexDiff(
        added=tuple(sorted(set(new_map) - set(old_map))),
        removed=tuple(sorted(set(old_map) - set(new_map))),
        changed=tuple(changed),
        unchanged=len(common) - len(changed),
        old_version=getattr(old, "framework_version", None),
        new_version=getattr(new, "framework_version", None),
    )


# ---------------------------------------------------------------------- indexer
def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (OSError, ValueError):
        return False


def _module_type_for(module_path: str) -> str:
    """Classify a module path as auxiliary/exploit, or ``other``."""
    for part in module_path.split("/"):
        if part in INDEXABLE_MODULE_TYPES:
            return part
    return "other"


class MetasploitIndexer:
    """Index Metasploit module metadata by reading Ruby sources as text."""

    def __init__(
        self,
        install: MetasploitInstall,
        *,
        min_relevance: float = 0.0,
        max_module_bytes: int = MAX_MODULE_BYTES,
    ) -> None:
        if install.modules_path is None:
            raise IntegrationUnavailable(
                f"{install.root} has no modules/ directory; nothing to index"
            )
        self.install = install
        self.modules_path: Path = install.modules_path
        self.min_relevance = min_relevance
        self.max_module_bytes = max_module_bytes

    # -- discovery ------------------------------------------------------------
    def module_files(self) -> list[Path]:
        """Every ``.rb`` file under ``modules/auxiliary`` and ``modules/exploit``."""
        files: list[Path] = []
        for module_type in INDEXABLE_MODULE_TYPES:
            base = self.modules_path / module_type
            if not base.is_dir():
                continue
            for path in sorted(base.rglob("*.rb")):
                try:
                    if not path.is_file():
                        continue
                except OSError:
                    continue
                if not _is_within(path, self.modules_path):
                    continue
                files.append(path)
        return files

    def tree_signature(self) -> str:
        """Cheap stat-based signature used to decide whether to re-index."""
        digest = hashlib.sha256()
        for path in self.module_files():
            try:
                stat = path.stat()
            except OSError:
                continue
            relative = path.relative_to(self.modules_path).as_posix()
            digest.update(
                f"{relative}\0{stat.st_size}\0{stat.st_mtime_ns}\n".encode()
            )
        return digest.hexdigest()

    def needs_reindex(
        self, previous: _ModuleSource | None
    ) -> bool:
        """True when the framework version or module tree changed."""
        if previous is None:
            return True
        if getattr(previous, "framework_version", None) != self.install.version:
            return True
        return getattr(previous, "tree_signature", "") != self.tree_signature()

    # -- indexing -------------------------------------------------------------
    def index(self) -> MetasploitIndex:
        modules: list[ModuleMetadata] = []
        for path in self.module_files():
            metadata = self.index_module(path)
            if metadata is None:
                continue
            if metadata.relevance_score < self.min_relevance:
                continue
            modules.append(metadata)
        return MetasploitIndex(
            framework_version=self.install.version,
            framework_root=str(self.install.root),
            modules_path=str(self.modules_path),
            modules=modules,
            tree_signature=self.tree_signature(),
        )

    def _module_path(self, path: Path) -> str:
        try:
            relative = path.resolve().relative_to(self.modules_path.resolve())
            return relative.with_suffix("").as_posix()
        except (OSError, ValueError):
            return path.with_suffix("").as_posix()

    def index_module(self, path: str | Path) -> ModuleMetadata | None:
        """Statically parse one Ruby module file. Never executes it."""
        file = Path(path)
        try:
            raw = file.read_bytes()
        except OSError:
            return None
        digest = hashlib.sha256(raw).hexdigest()
        module_path = self._module_path(file)
        module_type = _module_type_for(module_path)
        warnings: list[str] = []

        if len(raw) > self.max_module_bytes:
            return ModuleMetadata(
                module_path=module_path,
                module_type=module_type,
                name="",
                file_path=str(file),
                sha256=digest,
                parse_warnings=[
                    f"module larger than {self.max_module_bytes} bytes; not parsed"
                ],
            )

        text = _strip_comments(raw.decode("utf-8", errors="replace"))
        metadata = ModuleMetadata(
            module_path=module_path,
            module_type=module_type,
            name="",
            file_path=str(file),
            sha256=digest,
        )
        try:
            self._fill_metadata(metadata, text)
        except Exception as exc:  # a hostile module must never abort the index
            warnings.append(f"static parse failed: {exc}")
        metadata.parse_warnings = warnings + metadata.parse_warnings
        if not metadata.name:
            metadata.parse_warnings.append("name: unknown (static parse found none)")
        metadata.relevance_score, metadata.relevance_reasons, metadata.tags = (
            _score_relevance(metadata)
        )
        return metadata

    def _fill_metadata(self, metadata: ModuleMetadata, text: str) -> None:
        metadata.name = _normalize_text(
            _clean_scalar(_metadata_value(text, "Name", "name"))
        )
        metadata.description = _normalize_text(
            _clean_scalar(_metadata_value(text, "Description", "description"))
        )
        metadata.authors = _tokens_in(_metadata_value(text, "Author", "Authors") or "")
        metadata.references = _parse_references(
            _metadata_value(text, "References", "references")
        )
        disclosure = _clean_scalar(_metadata_value(text, "DisclosureDate"))
        if disclosure:
            date_match = re.search(r"\d{4}-\d{2}-\d{2}", disclosure)
            metadata.disclosure_date = date_match.group(0) if date_match else disclosure
        metadata.rank = _parse_rank(_metadata_value(text, "Rank"))
        metadata.platforms = _platform_tokens(
            _metadata_value(text, "Platform", "Platforms")
        )
        metadata.arch = _arch_tokens(_metadata_value(text, "Arch", "Architecture"))
        metadata.targets = _parse_targets(_metadata_value(text, "Targets"))

        defaults, required = _parse_options(text)
        defaults.update(_parse_default_options(_metadata_value(text, "DefaultOptions")))
        for option in _tokens_in(_metadata_value(text, "RequiredOptions") or ""):
            if option not in required:
                required.append(option)
        metadata.default_options = defaults
        metadata.required_options = required
        metadata.ports = _parse_ports(defaults)

        metadata.check_supported = bool(_CHECK_RE.search(text))
