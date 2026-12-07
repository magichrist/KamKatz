"""Nuclei template import, compatibility analysis and native translation.

Nuclei templates are YAML documents, so importing them is data handling - but
Nuclei also ships ``code``, ``javascript`` and ``headless`` protocols plus
payload/fuzzing features that turn a template into an execution vector.
Importing here is therefore **YAML parsing only**: nothing from the file is
evaluated, and no template is ever handed to the Nuclei binary.

Every imported template is classified:

``compatible``
    Read-only HTTP, and every construct maps faithfully onto the native
    declarative grammar in :mod:`kamkatz.templates.engine`.
``partial``
    Read-only metadata import succeeded, but the native engine cannot run it
    faithfully (for example SSL/DNS-only templates, raw requests, or matchers
    the native grammar has no equivalent for).
``unsupported``
    A protocol with no safe native equivalent (tcp/network, websocket, whois).
``unsafe``
    Code/headless/javascript/file protocols, fuzzing, brute force, DoS,
    intrusive templates, or a shape that cannot be understood. These never
    enter the safe profile.

Only ``compatible`` templates translate; ``translate_to_native`` returns
``None`` for everything else rather than dropping checks it cannot represent.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

#: Sanity cap: templates are small YAML documents, not arbitrary blobs.
MAX_TEMPLATE_BYTES = 2 * 1024 * 1024

#: Protocol blocks that only read what the target already serves.
READ_ONLY_PROTOCOLS = frozenset({"http", "ssl", "dns"})
#: Protocol blocks that execute attacker-supplied code or touch local files.
UNSAFE_PROTOCOLS = frozenset({"code", "headless", "javascript", "file"})
#: Protocol blocks the native declarative engine has no equivalent for.
UNSUPPORTED_PROTOCOLS = frozenset({"tcp", "network", "udp", "websocket", "whois"})

_PROTOCOL_ALIASES = {"requests": "http"}
#: deterministic order for metadata flattening (set membership above is unordered)
_PROTOCOL_ORDER = (
    "http",
    "requests",
    "ssl",
    "dns",
    "tcp",
    "network",
    "udp",
    "websocket",
    "whois",
    "code",
    "javascript",
    "headless",
    "file",
)
_PROTOCOL_KEYS = frozenset(_PROTOCOL_ORDER)

#: Tags that make a template unsafe to run by default (spec/05 §5).
UNSAFE_TAGS = frozenset(
    {
        "intrusive",
        "fuzz",
        "fuzzing",
        "fuzzer",
        "brute",
        "brute-force",
        "bruteforce",
        "dos",
        "headless",
        "code",
    }
)

COMPATIBLE = "compatible"
PARTIAL = "partial"
UNSUPPORTED = "unsupported"
UNSAFE = "unsafe"

_NATIVE_PLACEHOLDERS = frozenset(
    {"BaseURL", "RootURL", "Hostname", "Host", "Port", "Scheme", "randstr"}
)
_PLACEHOLDER = re.compile(r"\{\{([^}]*)\}\}")
#: The expression subset the native DSL matcher understands (mirrors engine._DSL).
_SAFE_DSL = re.compile(r"^\s*(len\((body|header|all)\)|status_code)\s*(==|!=|>=|<=|>|<)\s*(\d+)\s*$")
_CVE_TAG = re.compile(r"^cve-\d{4}-\d{4,}$", re.IGNORECASE)
_NUCLEI_VERSION = re.compile(r"^\s*#\s*nuclei-version\s*:\s*([0-9][\w.+-]*)", re.MULTILINE)
_FLOW_CODE = re.compile(r"\b(?:js|javascript|code)\b", re.IGNORECASE)
_HEX = re.compile(r"^(?:[0-9a-fA-F]{2})+$")

#: HTTP block fields the translator can represent faithfully.
_TRANSLATABLE_HTTP_KEYS = frozenset(
    {
        "method",
        "path",
        "headers",
        "body",
        "matchers",
        "matchers-condition",
        "extractors",
        "stop-at-first-match",
        "redirects",
        "cookie-reuse",
    }
)


class NucleiTemplateError(ValueError):
    """Raised when a Nuclei template cannot be read or understood."""


# ------------------------------------------------------------------ data model
@dataclass(slots=True)
class NucleiTemplate:
    """Metadata parsed from one Nuclei YAML template.

    The template body is kept in :attr:`document` for translation; it is never
    executed. ``matchers``/``extractors`` are flattened across protocol blocks.
    """

    template_id: str
    name: str = ""
    author: str = ""
    severity: str = "unknown"
    tags: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    cves: tuple[str, ...] = ()
    protocol_blocks: tuple[str, ...] = ()
    matchers: tuple[dict[str, Any], ...] = ()
    extractors: tuple[dict[str, Any], ...] = ()
    source_hash: str = ""
    nuclei_version: str = ""
    path: Path | None = None
    document: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)

    def to_dict(self) -> dict[str, Any]:
        """Serializable metadata (never the template body)."""
        return {
            "template_id": self.template_id,
            "name": self.name,
            "author": self.author,
            "severity": self.severity,
            "tags": list(self.tags),
            "references": list(self.references),
            "cves": list(self.cves),
            "protocol_blocks": list(self.protocol_blocks),
            "matchers": len(self.matchers),
            "extractors": len(self.extractors),
            "source_hash": self.source_hash,
            "nuclei_version": self.nuclei_version,
            "path": str(self.path) if self.path else "",
        }


@dataclass(frozen=True, slots=True)
class CompatibilityReport:
    """How well one Nuclei template maps onto the native declarative engine."""

    template_id: str
    status: str
    reasons: tuple[str, ...] = ()
    protocols: tuple[str, ...] = ()
    translatable: bool = False

    @property
    def safe_for_profile(self) -> bool:
        """Whether the template may enter the safe profile at all.

        ``unsafe`` templates are excluded outright. A ``partial`` or
        ``unsupported`` template may be imported and inspected but is not
        runnable; only :attr:`runnable` templates may be executed.
        """
        return self.status != UNSAFE

    @property
    def runnable(self) -> bool:
        return self.status == COMPATIBLE and self.translatable

    def to_dict(self) -> dict[str, Any]:
        return {
            "template_id": self.template_id,
            "status": self.status,
            "reasons": list(self.reasons),
            "protocols": list(self.protocols),
            "translatable": self.translatable,
        }


# ------------------------------------------------------------------- importing
def _normalize_list(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        items = re.split(r"[,\n]", value)
    elif isinstance(value, (list, tuple, set)):
        items = [str(item) for item in value]
    else:
        items = [str(value)]
    return tuple(item.strip() for item in items if str(item).strip())


def _values(value: Any) -> list[Any]:
    """Normalize a scalar-or-list field without iterating a string as characters."""
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _protocol_blocks(document: dict[str, Any]) -> tuple[str, ...]:
    blocks: list[str] = []
    for key in document:
        canonical = _PROTOCOL_ALIASES.get(str(key), str(key))
        if canonical in _PROTOCOL_KEYS and canonical not in blocks:
            blocks.append(canonical)
    return tuple(blocks)


def _flatten_blocks(document: dict[str, Any], key: str) -> tuple[dict[str, Any], ...]:
    items: list[dict[str, Any]] = []
    for block_key in _PROTOCOL_ORDER:
        blocks = document.get(block_key) or []
        if not isinstance(blocks, list):
            continue
        for block in blocks:
            if not isinstance(block, dict):
                continue
            for item in block.get(key) or []:
                if isinstance(item, dict):
                    items.append(dict(item))
    return tuple(items)


def _cves(info: dict[str, Any], tags: tuple[str, ...]) -> tuple[str, ...]:
    classification = info.get("classification")
    raw = classification.get("cve-id") if isinstance(classification, dict) else None
    found: list[str] = [cve.upper() for cve in _normalize_list(raw)]
    for tag in tags:
        if _CVE_TAG.match(tag):
            cve = tag.upper()
            if cve not in found:
                found.append(cve)
    return tuple(found)


def parse_nuclei_template(raw: bytes | str, source: Path | None = None) -> NucleiTemplate:
    """Parse one Nuclei template from bytes/text. Never executes anything."""
    data = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
    if len(data) > MAX_TEMPLATE_BYTES:
        raise NucleiTemplateError(
            f"{source or '<memory>'}: template exceeds {MAX_TEMPLATE_BYTES} bytes"
        )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise NucleiTemplateError(f"{source or '<memory>'}: not UTF-8: {exc}") from exc
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise NucleiTemplateError(f"{source or '<memory>'}: invalid YAML: {exc}") from exc
    if not isinstance(document, dict):
        raise NucleiTemplateError(f"{source or '<memory>'}: template is not a YAML mapping")
    template_id = str(document.get("id") or "").strip()
    if not template_id:
        raise NucleiTemplateError(f"{source or '<memory>'}: missing template id")

    info = document.get("info")
    if not isinstance(info, dict):
        info = {}

    tags = tuple(tag.lower() for tag in _normalize_list(info.get("tags")))
    author = ", ".join(_normalize_list(info.get("author")))
    references = _normalize_list(info.get("reference"))

    version_match = _NUCLEI_VERSION.search(text)
    nuclei_version = version_match.group(1) if version_match else ""
    if not nuclei_version:
        meta = info.get("metadata")
        if isinstance(meta, dict):
            nuclei_version = str(meta.get("nuclei-version") or "")

    return NucleiTemplate(
        template_id=template_id,
        name=str(info.get("name") or template_id),
        author=author,
        severity=str(info.get("severity") or "unknown").lower(),
        tags=tags,
        references=references,
        cves=_cves(info, tags),
        protocol_blocks=_protocol_blocks(document),
        matchers=_flatten_blocks(document, "matchers"),
        extractors=_flatten_blocks(document, "extractors"),
        source_hash=hashlib.sha256(data).hexdigest(),
        nuclei_version=nuclei_version,
        path=source,
        document=document,
    )


def import_nuclei_template(path: str | Path) -> NucleiTemplate:
    """Read and parse one template file. The file is only ever read as text."""
    source = Path(path)
    try:
        data = source.read_bytes()
    except OSError as exc:
        raise NucleiTemplateError(f"{source}: {exc}") from exc
    return parse_nuclei_template(data, source=source)


def import_nuclei_directory(path: str | Path) -> list[NucleiTemplate]:
    """Import every ``*.yaml``/``*.yml`` template under a file or directory.

    Files that are not valid templates are skipped: a directory of third-party
    templates is hostile input and one bad file must not abort the import.
    """
    root = Path(path)
    if root.is_file():
        files = [root]
    elif root.is_dir():
        files = sorted(root.rglob("*.yaml")) + sorted(root.rglob("*.yml"))
    else:
        raise NucleiTemplateError(f"{root}: no such file or directory")
    templates: list[NucleiTemplate] = []
    for file in files:
        try:
            templates.append(import_nuclei_template(file))
        except NucleiTemplateError:
            continue
    return templates


# --------------------------------------------------------------- compatibility
def _bad_placeholders(text: str) -> list[str]:
    bad: list[str] = []
    for match in _PLACEHOLDER.finditer(text):
        raw = match.group(1)
        name = raw.strip()
        # The native renderer replaces exact ``{{Name}}`` tokens only.
        if (name != raw or name not in _NATIVE_PLACEHOLDERS) and (name or raw) not in bad:
            bad.append(name or raw)
    return bad


def _native_part(part: str) -> str | None:
    return {
        "body": "body",
        "header": "header",
        "headers": "header",
        "all": "all",
    }.get(part)


def _translate_matcher(raw: Any) -> tuple[dict[str, Any] | None, str]:
    if not isinstance(raw, dict):
        return None, "matcher is not a mapping"
    kind = str(raw.get("type") or "").lower()
    part = str(raw.get("part") or "body").lower()
    condition = str(raw.get("condition") or "or").lower()
    if condition not in {"and", "or"}:
        return None, f"matcher condition '{condition}' is not supported"
    negative = bool(raw.get("negative", False))
    name = str(raw.get("name") or "")

    if kind == "status":
        statuses = []
        for value in _values(raw.get("status")):
            try:
                statuses.append(int(value))
            except (TypeError, ValueError):
                return None, f"invalid status code {value!r}"
        if not statuses:
            return None, "status matcher without status codes"
        return {"type": "status", "status": statuses, "negative": negative, "name": name}, ""

    if kind in {"word", "regex"}:
        native_part = _native_part(part)
        if native_part is None:
            return None, f"{kind} matcher part '{part}' is not supported"
        key = "words" if kind == "word" else "regex"
        values = [str(value) for value in _values(raw.get(key))]
        if not values:
            return None, f"{kind} matcher without {key}"
        if raw.get("encoding"):
            return None, "encoded matcher values are not supported"
        return (
            {
                "type": kind,
                "part": native_part,
                key: values,
                "condition": condition,
                "negative": negative,
                "name": name,
            },
            "",
        )

    if kind == "binary":
        binaries = [str(value) for value in _values(raw.get("binary"))]
        if not binaries:
            return None, "binary matcher without values"
        if any(not _HEX.match(value) for value in binaries):
            return None, "binary matcher values must be even-length hex"
        return {"type": "binary", "binary": binaries, "negative": negative, "name": name}, ""

    if kind == "dsl":
        expressions = [str(value) for value in _values(raw.get("dsl"))]
        if not expressions:
            return None, "dsl matcher without expressions"
        unsupported = [expr for expr in expressions if not _SAFE_DSL.match(expr)]
        if unsupported:
            return None, f"dsl expression(s) outside the native subset: {unsupported[0]}"
        return (
            {
                "type": "dsl",
                "dsl": expressions,
                "condition": condition,
                "negative": negative,
                "name": name,
            },
            "",
        )

    return None, f"matcher type '{kind}' is not supported"


def _translate_extractor(raw: Any) -> tuple[dict[str, Any] | None, str]:
    if not isinstance(raw, dict):
        return None, "extractor is not a mapping"
    kind = str(raw.get("type") or "").lower()
    name = str(raw.get("name") or "")
    if raw.get("internal"):
        return None, "internal extractors are not supported"
    if kind == "regex":
        part = str(raw.get("part") or "body").lower()
        if part != "body":
            return None, f"regex extractor part '{part}' is not supported"
        regexes = [str(value) for value in _values(raw.get("regex"))]
        if not regexes:
            return None, "regex extractor without expressions"
        try:
            group = int(raw.get("group", 0))
        except (TypeError, ValueError):
            return None, "regex extractor group is not an integer"
        return {"type": "regex", "name": name, "group": group, "regex": regexes}, ""
    if kind == "kval":
        kvals = [str(value) for value in _values(raw.get("kval"))]
        if not kvals:
            return None, "kval extractor without keys"
        return {"type": "kval", "name": name, "kval": kvals}, ""
    return None, f"extractor type '{kind}' is not supported"


def _translate_http_block(block: dict[str, Any], index: int) -> tuple[dict[str, Any] | None, list[str]]:
    prefix = f"http block {index}"
    reasons: list[str] = []
    for key in block:
        if key not in _TRANSLATABLE_HTTP_KEYS:
            reasons.append(f"{prefix}: unsupported field '{key}'")

    method = str(block.get("method") or "GET").upper()
    if method not in {"GET", "HEAD"}:
        reasons.append(f"{prefix}: method {method} is not read-only")
    if block.get("raw"):
        reasons.append(f"{prefix}: raw requests are not translated")
    if block.get("redirects") not in (None, False):
        reasons.append(f"{prefix}: redirect following is not supported")
    if block.get("cookie-reuse") not in (None, False):
        reasons.append(f"{prefix}: cookie reuse is not supported")
    if block.get("stop-at-first-match") not in (None, True):
        reasons.append(f"{prefix}: stop-at-first-match: false is not supported")
    condition = str(block.get("matchers-condition") or "or").lower()
    if condition not in {"and", "or"}:
        reasons.append(f"{prefix}: matchers-condition '{condition}' is not supported")
    if str(block.get("body") or ""):
        reasons.append(f"{prefix}: request bodies are not translated")

    paths = block.get("path") or []
    if isinstance(paths, str):
        paths = [paths]
    if not paths:
        reasons.append(f"{prefix}: no path")
    for path in paths:
        text = str(path)
        if "\u00a7" in text:
            reasons.append(f"{prefix}: fuzzing markers in path")
        bad = _bad_placeholders(text)
        if bad:
            reasons.append(f"{prefix}: unsupported placeholder(s): {', '.join(bad)}")

    headers = block.get("headers") or {}
    if not isinstance(headers, dict):
        reasons.append(f"{prefix}: headers are not a mapping")
        headers = {}
    for key, value in headers.items():
        bad = _bad_placeholders(str(value))
        if bad:
            reasons.append(f"{prefix}: unsupported placeholder(s) in header {key}: {', '.join(bad)}")

    matchers = block.get("matchers") or []
    if not matchers:
        reasons.append(f"{prefix}: no matchers, so a match could never be proven")
    native_matchers: list[dict[str, Any]] = []
    for matcher in matchers:
        translated, why = _translate_matcher(matcher)
        if translated is None:
            reasons.append(f"{prefix}: {why}")
        else:
            native_matchers.append(translated)

    extractors = block.get("extractors") or []
    native_extractors: list[dict[str, Any]] = []
    for extractor in extractors:
        translated, why = _translate_extractor(extractor)
        if translated is None:
            reasons.append(f"{prefix}: {why}")
        else:
            native_extractors.append(translated)

    if reasons:
        return None, reasons

    request: dict[str, Any] = {
        "method": method,
        "path": [str(path) for path in paths],
        "matchers-condition": str(block.get("matchers-condition") or "or").lower(),
        "matchers": native_matchers,
        "stop-at-first-match": bool(block.get("stop-at-first-match", True)),
    }
    if headers:
        request["headers"] = {str(key): str(value) for key, value in headers.items()}
    if native_extractors:
        request["extractors"] = native_extractors
    return request, []


def _native_severity(severity: str) -> str:
    return severity if severity in {"info", "low", "medium", "high", "critical"} else "info"


def _translate_http(template: NucleiTemplate) -> tuple[dict[str, Any] | None, list[str]]:
    document = template.document
    if any(protocol != "http" for protocol in template.protocol_blocks):
        return None, ["the native engine only represents HTTP templates"]
    if document.get("flow"):
        return None, ["flow orchestration is not supported"]
    blocks = document.get("http") or document.get("requests") or []
    if not isinstance(blocks, list) or not blocks:
        return None, ["no http block"]
    requests: list[dict[str, Any]] = []
    reasons: list[str] = []
    for index, block in enumerate(blocks, 1):
        if not isinstance(block, dict):
            reasons.append(f"http block {index}: not a mapping")
            continue
        translated, block_reasons = _translate_http_block(block, index)
        reasons.extend(block_reasons)
        if translated is not None:
            requests.append(translated)
    if reasons:
        return None, reasons

    info = document.get("info")
    if not isinstance(info, dict):
        info = {}
    native: dict[str, Any] = {
        "id": template.template_id,
        "info": {
            "name": template.name,
            "author": template.author,
            "severity": _native_severity(template.severity),
            "description": " ".join(str(info.get("description") or "").split()),
            "tags": ",".join(template.tags),
            "reference": list(template.references),
            "classification": {"cve-id": list(template.cves)},
        },
        "http": requests,
    }
    # Round-trip through the native parser so a translation can never be a
    # template the engine would not actually understand.
    from ..templates.engine import TemplateError
    from ..templates.engine import parse as parse_native

    try:
        parse_native(native)
    except TemplateError as exc:
        return None, [f"native parser rejected the translation: {exc}"]
    return native, []


def _block_flag(document: dict[str, Any], key: str) -> bool:
    """True when any protocol block (including ``requests``) sets ``key`` truthily."""
    for name, blocks in document.items():
        canonical = _PROTOCOL_ALIASES.get(str(name), str(name))
        if canonical not in _PROTOCOL_KEYS or not isinstance(blocks, list):
            continue
        for block in blocks:
            if isinstance(block, dict) and block.get(key):
                return True
    return False


def _assess(
    template: NucleiTemplate,
) -> tuple[str, tuple[str, ...], dict[str, Any] | None]:
    reasons: list[str] = []
    tags = frozenset(template.tags)
    protocols = template.protocol_blocks
    document = template.document

    unsafe_tags = sorted(tags & UNSAFE_TAGS)
    if unsafe_tags:
        reasons.append("unsafe tag: " + ", ".join(unsafe_tags))
    if "payloads" in document or _block_flag(document, "payloads"):
        reasons.append("payloads/fuzzing block")
    if "attack" in document or _block_flag(document, "attack"):
        reasons.append("attack mode (fuzzing)")
    if _block_flag(document, "unsafe"):
        reasons.append("template marks itself unsafe")
    if _block_flag(document, "race"):
        reasons.append("race attack")
    reasons.extend(f"unsafe protocol: {p}" for p in protocols if p in UNSAFE_PROTOCOLS)
    flow = str(document.get("flow") or "")
    if _FLOW_CODE.search(flow):
        reasons.append("flow executes code")
    if not protocols:
        reasons.append("no recognised protocol block")
    if reasons:
        return UNSAFE, tuple(dict.fromkeys(reasons)), None

    unsupported = [p for p in protocols if p not in READ_ONLY_PROTOCOLS]
    if unsupported:
        return (
            UNSUPPORTED,
            tuple(f"protocol not supported by the native engine: {p}" for p in unsupported),
            None,
        )

    native, translation_reasons = _translate_http(template)
    if native is not None:
        return COMPATIBLE, (), native
    return PARTIAL, tuple(dict.fromkeys(translation_reasons)), None


def compatibility(template: NucleiTemplate) -> CompatibilityReport:
    """Classify one template as compatible, partial, unsupported or unsafe."""
    status, reasons, native = _assess(template)
    return CompatibilityReport(
        template_id=template.template_id,
        status=status,
        reasons=reasons,
        protocols=template.protocol_blocks,
        translatable=native is not None,
    )


def translate_to_native(template: NucleiTemplate) -> dict[str, Any] | None:
    """Translate a simple read-only HTTP template to the native grammar.

    Returns ``None`` when any check cannot be represented faithfully: dropping
    a matcher would silently turn a precise template into a false-positive
    generator, so nothing is ever dropped.
    """
    status, _, native = _assess(template)
    return native if status == COMPATIBLE else None


__all__ = [
    "COMPATIBLE",
    "MAX_TEMPLATE_BYTES",
    "PARTIAL",
    "READ_ONLY_PROTOCOLS",
    "UNSAFE",
    "UNSAFE_PROTOCOLS",
    "UNSAFE_TAGS",
    "UNSUPPORTED",
    "CompatibilityReport",
    "NucleiTemplate",
    "NucleiTemplateError",
    "compatibility",
    "import_nuclei_directory",
    "import_nuclei_template",
    "parse_nuclei_template",
    "translate_to_native",
]
