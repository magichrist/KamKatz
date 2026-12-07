"""Metadata-only import of external PoC repositories and files.

The importer reads untrusted files as bytes and text. It computes hashes, records
file metadata, identifies the language from the file name, extracts README and
source metadata, runs the static inspector, and assigns a trust classification.

It never imports, evaluates or executes the imported code. No interpreter is
started, no module is loaded, no shell is invoked.
"""

from __future__ import annotations

import functools
import hashlib
import re
import sys
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from ..core import kb
from .metadata import (
    SCHEMA_VERSION,
    Applicability,
    ArtifactKind,
    ExecutionMetadata,
    FileMetadata,
    PoCArtifact,
    SourceMetadata,
    TrustMetadata,
    TrustStatus,
)
from .static_inspection import (
    MAX_INSPECT_BYTES,
    InspectionReport,
    inspect_source,
    language_for_source,
)
from .trust import classify_trust, quarantine

#: directories that are never walked: VCS internals, caches, virtualenvs, builds
SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        "node_modules",
        ".venv",
        "venv",
        "env",
        ".tox",
        "dist",
        "build",
        ".idea",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
    }
)

#: largest file read for inspection; the hash still covers the whole file
MAX_FILE_BYTES = MAX_INSPECT_BYTES

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
_MODEL_RE = re.compile(
    r"\b(?:DS|DH|NVR|DVR|IPC|IP|XL|XM|TV|TD|MS|RS|RL|GV|AVM|AVN|SNK|SNB|VIG)"
    r"-[A-Za-z0-9][A-Za-z0-9._-]{2,}",
)
_MODEL_LINE_RE = re.compile(r"(?im)^\s*models?\s*[:=]\s*(.+)$")
_SERVICE_WORDS: dict[str, str] = {
    "http": "http",
    "https": "https",
    "rtsp": "rtsp",
    "onvif": "onvif",
    "telnet": "telnet",
    "ssh": "ssh",
    "ftp": "ftp",
    "snmp": "snmp",
    "upnp": "upnp",
    "mqtt": "mqtt",
    "dvrip": "dvrip",
    "ws-discovery": "ws-discovery",
}
_PORT_SERVICES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    80: "http",
    161: "snmp",
    443: "https",
    554: "rtsp",
    1883: "mqtt",
    3702: "ws-discovery",
    8000: "http",
    8080: "http",
    8443: "https",
    8554: "rtsp",
    34567: "dvrip",
    37777: "dvrip",
}
_LICENSE_PATTERNS: tuple[tuple[str, str], ...] = (
    ("AGPL-3.0", r"\bAGPL(?:v3|-3\.0| version 3)"),
    ("LGPL-3.0", r"\bLGPL(?:v3|-3\.0| version 3)"),
    ("GPL-3.0", r"\bGPL(?:v3|-3\.0| version 3)"),
    ("GPL-2.0", r"\bGPL(?:v2|-2\.0| version 2)"),
    ("Apache-2.0", r"Apache(?: License)?(?:,? [Vv]ersion)? 2\.0"),
    ("MPL-2.0", r"\bMPL(?:-2\.0| 2\.0)"),
    ("BSD-3-Clause", r"BSD 3-Clause|3-Clause BSD"),
    ("BSD-2-Clause", r"BSD 2-Clause|2-Clause BSD"),
    ("MIT", r"\bMIT\b"),
    ("Unlicense", r"\bUnlicense\b"),
    ("Proprietary", r"\bproprietary\b|all rights reserved"),
)
_SIDE_EFFECT_PATTERNS: tuple[tuple[str, str], ...] = (
    ("reboots the device", r"\breboot|\brestart|\bpower.?cycle"),
    ("changes configuration", r"\b(?:change|modify|write|overwrite)s? (?:the )?(?:device )?"
                              r"(?:config|configuration|settings)"),
    ("creates files", r"\b(?:creates?|writes?) (?:a )?files?"),
    ("factory reset", r"\bfactory reset"),
    ("denial of service", r"\bdenial of service|\bdos\b|\bcrash|\bhang"),
    ("credential disclosure", r"\b(?:credential|password)s? (?:disclosure|leak|dump)"),
)
_NUCLEI_ONLY_KEYS = frozenset(
    {"dns", "ssl", "tcp", "network", "headless", "code", "javascript", "file", "workflows",
     "websocket", "whois"}
)
_README_SUFFIXES = frozenset({"", ".md", ".markdown", ".rst", ".txt"})


class PoCImportError(ValueError):
    """Raised when an import source cannot be read."""


@dataclass(slots=True)
class ReadmeMetadata:
    """Facts extracted from README/documentation text. All are claims."""

    cves: list[str] = field(default_factory=list)
    vendors: list[str] = field(default_factory=list)
    models: list[str] = field(default_factory=list)
    services: list[str] = field(default_factory=list)
    firmware_ranges: list[str] = field(default_factory=list)
    dependencies: list[str] = field(default_factory=list)
    licenses: list[str] = field(default_factory=list)
    side_effects: list[str] = field(default_factory=list)
    author: str = ""
    usage_examples: list[str] = field(default_factory=list)


@dataclass(slots=True)
class _TemplateFacts:
    """What a YAML template declares, parsed as data only."""

    kind: ArtifactKind = ArtifactKind.POC
    tags: list[str] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)
    author: str = ""
    has_http: bool = False
    intrusive: bool = False

    @property
    def executable_block(self) -> bool:
        return bool(set(self.tags) & {"code", "javascript", "headless", "payload"})


# ------------------------------------------------------------------ extraction
@functools.lru_cache(maxsize=1)
def _vendor_hints() -> tuple[tuple[str, str], ...]:
    """(lowercase needle, canonical vendor) pairs, longest needle first."""
    hints: dict[str, str] = {
        "hikvision": "Hikvision",
        "dahua": "Dahua",
        "uniview": "Uniview",
        "axis": "Axis",
        "reolink": "Reolink",
        "tiandy": "Tiandy",
        "tvt": "TVT",
        "xiongmai": "Xiongmai",
        "hanwha": "Hanwha",
        "vivotek": "Vivotek",
        "bosch": "Bosch",
        "avtech": "AVTech",
        "geovision": "GeoVision",
        "netwave": "Netwave",
        "goahead": "GoAhead",
        "sony": "Sony",
        "panasonic": "Panasonic",
        "samsung": "Samsung",
    }
    try:
        for vendor in kb.vendor_db().vendors:
            hints.setdefault(vendor.name.lower(), vendor.name)
            for alias in vendor.aliases:
                if len(alias) >= 3:
                    hints.setdefault(alias.lower(), vendor.name)
    except Exception:
        pass
    return tuple(
        (needle, canonical)
        for needle, canonical in sorted(hints.items(), key=lambda item: (-len(item[0]), item[0]))
        if len(needle) >= 3
    )


def extract_readme_metadata(text: str) -> ReadmeMetadata:
    """Extract declared metadata from README text without trusting any of it."""
    meta = ReadmeMetadata()
    if not text:
        return meta
    meta.cves = _unique(c.upper() for c in _CVE_RE.findall(text))
    meta.vendors = _vendors_in(text)
    meta.models = _models_in(text)
    meta.services = _services_in(text)
    meta.firmware_ranges = _firmware_ranges_in(text)
    meta.dependencies = _dependencies_in(text)
    meta.licenses = _licenses_in(text)
    meta.side_effects = _declared_side_effects(text)
    meta.author = _author_in(text)
    meta.usage_examples = [
        block.strip()[:500]
        for block in re.findall(r"```[a-zA-Z0-9_+-]*\n(.*?)```", text, re.S)
        if block.strip()
    ][:5]
    return meta


def _unique(values: Any, limit: int = 50) -> list[str]:
    out: list[str] = []
    for value in values:
        text = str(value).strip()
        if text and text not in out:
            out.append(text)
        if len(out) >= limit:
            break
    return out


def _vendors_in(text: str) -> list[str]:
    found: list[str] = []
    for needle, canonical in _vendor_hints():
        if canonical in found:
            continue
        if re.search(rf"(?<![\w-]){re.escape(needle)}(?![\w-])", text, re.I):
            found.append(canonical)
    return found


def _models_in(text: str) -> list[str]:
    models = [match.upper() for match in _MODEL_RE.findall(text)]
    for line in _MODEL_LINE_RE.findall(text):
        models.extend(part.strip().upper() for part in re.split(r"[,;/]", line) if part.strip())
    return _unique(models, limit=20)


def _services_in(text: str) -> list[str]:
    found: list[str] = []
    lowered = text.lower()
    for word, service in _SERVICE_WORDS.items():
        if re.search(rf"(?<![\w-]){re.escape(word)}(?![\w-])", lowered):
            found.append(service)
    for port, service in _PORT_SERVICES.items():
        if re.search(rf"(?::|\bport\s*[:=]?\s*){port}\b", lowered):
            found.append(service)
    return _unique(found)


def _firmware_ranges_in(text: str) -> list[str]:
    ranges: list[str] = []
    for line in text.splitlines():
        if re.search(r"\b(?:firmware|affected versions?|version)\b", line, re.I) and re.search(
            r"\d", line
        ):
            ranges.append(line.strip(" \t-#*")[:160])
    return _unique(ranges, limit=10)


def _dependencies_in(text: str) -> list[str]:
    deps: list[str] = []
    for match in re.finditer(
        r"(?im)^\s*(?:pip3?|npm|gem|go|cargo|composer|brew|apt(?:-get)?)\s+"
        r"(?:install|get|add)\s+(.+)$",
        text,
    ):
        deps.append(re.sub(r"\s+#.*$", "", match.group(1)).strip()[:200])
    for match in re.finditer(r"(?im)^\s*(?:from|import)\s+([a-zA-Z_][a-zA-Z0-9_]*)", text):
        module = match.group(1)
        if module not in sys.stdlib_module_names:
            deps.append(module)
    return _unique(deps, limit=30)


def _licenses_in(text: str) -> list[str]:
    found: list[str] = []
    for name, pattern in _LICENSE_PATTERNS:
        if re.search(pattern, text, re.I):
            found.append(name)
    return found


def _declared_side_effects(text: str) -> list[str]:
    found: list[str] = []
    for label, pattern in _SIDE_EFFECT_PATTERNS:
        if re.search(pattern, text, re.I):
            found.append(label)
    return found


def _author_in(text: str) -> str:
    match = re.search(r"(?im)^\s*(?:@|author[s]?\s*[:=])\s*([^\n#]{1,120})", text)
    return match.group(1).strip() if match else ""


# -------------------------------------------------------------------- importer
class PoCImporter:
    """Import one file or a whole repository into metadata-only artifacts."""

    def __init__(
        self,
        source_uri: str = "",
        revision: str = "",
        max_file_bytes: int = MAX_FILE_BYTES,
    ) -> None:
        self.source_uri = source_uri
        self.revision = revision
        self.max_file_bytes = max(1, int(max_file_bytes))

    # ------------------------------------------------------------------ public
    def import_path(self, path: str | Path) -> list[PoCArtifact]:
        """Import a file or every file under a directory. Never executes them."""
        target = Path(path).expanduser()
        if target.is_file():
            return [self.import_file(target)]
        if not target.is_dir():
            raise PoCImportError(f"import source not found: {target}")
        files = list(self._iter_files(target))
        readmes = self._readme_metadata(files)
        return [
            self.import_file(file_path, root=target, readme=readmes.get(file_path))
            for file_path in files
        ]

    def import_file(
        self,
        path: str | Path,
        root: Path | None = None,
        readme: ReadmeMetadata | None = None,
    ) -> PoCArtifact:
        """Inspect one file and return its manifest entry. The file is never loaded."""
        file_path = Path(path)
        try:
            stat = file_path.stat()
            sha256, size = self._hash_file(file_path)
            head = self._read_head(file_path, size)
        except OSError as exc:
            raise PoCImportError(f"cannot read {file_path}: {exc}") from exc

        relative = file_path.relative_to(root) if root is not None else Path(file_path.name)
        text = head.decode("utf-8", "replace")
        language = language_for_source(file_path, text)

        if language == "binary":
            inspection = InspectionReport(language=language, notes=["binary artifact: not parsed"])
        else:
            inspection = inspect_source(text, language, filename=str(relative))

        template = self._template_facts(text, language)
        readme_meta = readme or extract_readme_metadata(text)
        file_meta = extract_readme_metadata(text) if language == "markdown" else ReadmeMetadata()

        cves = _unique(
            [*readme_meta.cves, *file_meta.cves, *template.cves, *_CVE_RE.findall(text)]
        )
        vendors = _unique([*readme_meta.vendors, *file_meta.vendors, *_vendors_in(relative.as_posix())])
        models = _unique([*readme_meta.models, *file_meta.models])
        services = _unique([*readme_meta.services, *file_meta.services])
        firmware = _unique([*readme_meta.firmware_ranges, *file_meta.firmware_ranges])
        dependencies = _unique(
            [
                *readme_meta.dependencies,
                *file_meta.dependencies,
                *_dependencies_in(text),
            ]
        )
        license_name = next(iter([*readme_meta.licenses, *file_meta.licenses]), "")
        author = readme_meta.author or file_meta.author or template.author
        side_effects = self._side_effects(readme_meta, file_meta, inspection, template)

        # a template is check-only when it is declarative, non-intrusive and carries
        # no executable block; code artifacts are never check-only by default
        check_only = bool(
            template.kind in (ArtifactKind.KAMKATZ_TEMPLATE, ArtifactKind.NUCLEI_TEMPLATE)
            and not template.intrusive
            and not template.executable_block
            and not inspection.has_code_indicators
        )

        artifact = PoCArtifact(
            artifact_id=_artifact_id(relative, root),
            kind=template.kind,
            schema_version=SCHEMA_VERSION,
            source=SourceMetadata(
                uri=self.source_uri or str(file_path),
                revision=self.revision,
                sha256=sha256,
                license=license_name,
                author=author,
            ),
            applicability=Applicability(
                vendors=vendors,
                brands=vendors[:],
                models=models,
                firmware_ranges=firmware,
                cves=cves,
                services=services,
            ),
            execution=ExecutionMetadata(
                language=language,
                requires_network=bool(
                    inspection.network_destinations
                    or inspection.downloads
                    or template.has_http
                ),
                destinations=inspection.network_destinations[:20],
                state_change=(
                    "likely"
                    if inspection.file_writes or inspection.destructive_operations
                    else "read-only"
                    if check_only
                    else "unknown"
                ),
                privilege_required=(
                    "root"
                    if any(
                        "setuid" in hint or "setgid" in hint or "seteuid" in hint
                        for hint in inspection.privilege_escalation_hints
                    )
                    else "elevated"
                    if inspection.privilege_escalation_hints
                    else "none"
                    if check_only
                    else "unknown"
                ),
                side_effects=side_effects,
                check_only=check_only,
                dependencies=dependencies,
            ),
            trust=TrustMetadata(
                status=TrustStatus.UNTRUSTED_EXECUTABLE,
                reviewed_by=None,
                reviewed_at=None,
                static_analysis="automated",
                lab_test="not-run",
                sandbox_required=True,
            ),
            file=FileMetadata(
                path=relative.as_posix(),
                size_bytes=size,
                mtime=datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
                file_type=file_path.suffix.lower().lstrip(".") or language,
            ),
        )
        artifact.trust.status = classify_trust(artifact, inspection)
        if artifact.trust.status in (TrustStatus.UNTRUSTED_EXECUTABLE, TrustStatus.BLOCKED):
            quarantine(artifact)
        return artifact

    # ------------------------------------------------------------------ files
    def _iter_files(self, root: Path) -> Iterator[Path]:
        for child in sorted(root.rglob("*")):
            if child.is_symlink() or not child.is_file():
                continue
            parts = child.relative_to(root).parts
            if any(part.startswith(".") for part in parts):
                continue
            if any(part in SKIP_DIRS for part in parts[:-1]):
                continue
            yield child

    @staticmethod
    def _hash_file(path: Path) -> tuple[str, int]:
        digest = hashlib.sha256()
        size = 0
        with path.open("rb") as handle:
            while chunk := handle.read(65536):
                digest.update(chunk)
                size += len(chunk)
        return digest.hexdigest(), size

    def _read_head(self, path: Path, size: int) -> bytes:
        with path.open("rb") as handle:
            return handle.read(min(size, self.max_file_bytes))

    # ----------------------------------------------------------------- readme
    def _readme_metadata(self, files: list[Path]) -> dict[Path, ReadmeMetadata]:
        readmes: dict[Path, Path] = {}
        for file_path in files:
            if (
                file_path.name.lower().startswith("readme")
                and file_path.suffix.lower() in _README_SUFFIXES
            ):
                readmes[file_path.parent] = file_path
        cache: dict[Path, ReadmeMetadata] = {}
        result: dict[Path, ReadmeMetadata] = {}
        for file_path in files:
            for parent in (file_path.parent, *file_path.parent.parents):
                if parent in readmes:
                    readme = readmes[parent]
                    if readme not in cache:
                        try:
                            cache[readme] = extract_readme_metadata(
                                readme.read_text(encoding="utf-8", errors="replace")[
                                    : self.max_file_bytes
                                ]
                            )
                        except OSError:
                            cache[readme] = ReadmeMetadata()
                    result[file_path] = cache[readme]
                    break
        return result

    # ---------------------------------------------------------------- templates
    def _template_facts(self, text: str, language: str) -> _TemplateFacts:
        facts = _TemplateFacts()
        if language == "lua":
            if re.search(r"\b(?:portrule|hostrule|nmap|@output)\b", text):
                facts.kind = ArtifactKind.NMAP_NSE
            return facts
        if language == "ruby":
            if re.search(r"MetasploitModule|Msf::", text):
                facts.kind = ArtifactKind.METASPLOIT_MODULE
            return facts
        if language != "yaml":
            return facts
        try:
            data = yaml.safe_load(text)
        except (yaml.YAMLError, RecursionError, MemoryError):
            return facts
        if not isinstance(data, Mapping) or "id" not in data:
            return facts
        info = data.get("info") if isinstance(data.get("info"), Mapping) else {}
        tags = info.get("tags", "")
        facts.tags = (
            [tag.strip().lower() for tag in tags.split(",") if tag.strip()]
            if isinstance(tags, str)
            else [str(tag).strip().lower() for tag in (tags or [])]
        )
        classification = info.get("classification")
        if isinstance(classification, Mapping):
            raw_cves = classification.get("cve-id") or []
            if isinstance(raw_cves, str):
                raw_cves = [raw_cves]
            facts.cves = _unique(str(cve).upper() for cve in raw_cves)
        author = info.get("author", "")
        facts.author = ", ".join(author) if isinstance(author, list) else str(author)
        facts.has_http = bool(data.get("http") or data.get("requests"))
        facts.intrusive = "intrusive" in facts.tags
        if any(data.get(key) for key in _NUCLEI_ONLY_KEYS):
            facts.kind = ArtifactKind.NUCLEI_TEMPLATE
        elif facts.has_http:
            facts.kind = ArtifactKind.KAMKATZ_TEMPLATE
        elif info:
            facts.kind = ArtifactKind.NUCLEI_TEMPLATE
        return facts

    # -------------------------------------------------------------- side effects
    @staticmethod
    def _side_effects(
        readme: ReadmeMetadata,
        file_meta: ReadmeMetadata,
        inspection: InspectionReport,
        template: _TemplateFacts,
    ) -> list[str]:
        effects: list[str] = [*readme.side_effects, *file_meta.side_effects]
        for label, values in (
            ("subprocess", inspection.subprocess_calls),
            ("eval", inspection.eval_calls),
            ("writes", inspection.file_writes),
            ("downloads", inspection.downloads),
            ("credentials", inspection.credentials_touched),
            ("privilege", inspection.privilege_escalation_hints),
            ("persistence", inspection.persistence_hints),
            ("destructive", inspection.destructive_operations),
            ("network", inspection.network_destinations),
        ):
            effects.extend(f"{label}: {value}" for value in values[:5])
        if template.intrusive:
            effects.append("template is tagged intrusive: it can change device state")
        return _unique(effects, limit=40)


def _artifact_id(relative: Path, root: Path | None) -> str:
    parts = [root.name, *relative.parts] if root is not None and root.is_dir() else list(
        relative.parts
    )
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", "/".join(parts)).strip("-._").lower()
    return slug[:120] or "artifact"
