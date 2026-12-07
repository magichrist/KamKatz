"""Validation for the native KAMKATZ YAML template grammar.

Templates are data: nothing here executes one. Validation is structural, plus a
strict check that ``dsl`` matchers stay inside the tiny expression subset the
engine understands, so a template cannot smuggle code into a run.

The grammar is documented in :mod:`kamkatz.templates.engine`. This module also
validates provenance fields (author, source, sha256, created_at, tags, cve) so an
imported template can always be traced back to where it came from.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml

from ..core.models import Severity

#: matcher types the engine can evaluate
ALLOWED_MATCHER_TYPES: tuple[str, ...] = ("status", "word", "regex", "binary", "dsl")
#: extractor types the engine can evaluate
ALLOWED_EXTRACTOR_TYPES: tuple[str, ...] = ("regex", "kval")
#: response parts a matcher may inspect
ALLOWED_PARTS: tuple[str, ...] = ("body", "header", "all", "response")
#: HTTP methods a request block may use
ALLOWED_METHODS: tuple[str, ...] = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
#: combining conditions
ALLOWED_CONDITIONS: tuple[str, ...] = ("and", "or")

#: the strict DSL subset: a length or status comparison, nothing else
DSL_PATTERN = re.compile(
    r"^\s*(len\((body|header|all)\)|status_code)\s*(==|!=|>=|<=|>|<)\s*(\d+)\s*$"
)

#: tag that marks a state-changing template; it only runs with --exploit
INTRUSIVE_TAG = "intrusive"

#: provenance keys understood at the top level
PROVENANCE_KEYS: tuple[str, ...] = ("author", "source", "sha256", "created_at", "tags", "cve")

_TEMPLATE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$")
_TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$", re.I)
_CREATED_AT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}([T ].+)?$")


# --------------------------------------------------------------------- helpers
def _str_list(value: Any) -> list[str] | None:
    """Normalize a scalar/list into ``list[str]``; ``None`` for a bad shape."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if item is not None]
    return None


def _check_str_list(
    data: Mapping[str, Any], key: str, where: str, errors: list[str]
) -> list[str]:
    values = _str_list(data.get(key)) if data.get(key) is not None else []
    if values is None:
        errors.append(f"{where} must be a string or a list of strings")
        return []
    return values


def _parse_tags(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [tag.strip().lower() for tag in value.split(",") if tag.strip()]
    if isinstance(value, (list, tuple)):
        return [str(tag).strip().lower() for tag in value if str(tag).strip()]
    return []


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


# ------------------------------------------------------------------ validation
def validate_template(data: Any) -> list[str]:
    """Validate one parsed template document. Empty list means valid."""
    if not isinstance(data, Mapping):
        return ["template must be a mapping"]

    errors: list[str] = []
    template_id = data.get("id")
    if not isinstance(template_id, str) or not _TEMPLATE_ID_RE.match(template_id):
        errors.append("id must be a non-empty identifier (letters, digits, '.', '_', ':', '-')")

    info = data.get("info")
    if not isinstance(info, Mapping):
        errors.append("info must be a mapping")
        info = {}
    else:
        _validate_info(info, errors)

    _validate_provenance(data.get("provenance"), errors)

    requests = data.get("http")
    if requests is None:
        requests = data.get("requests")
    if requests is None:
        errors.append("template needs an http or requests block")
    elif not isinstance(requests, list) or not requests:
        errors.append("http/requests must be a non-empty list")
    else:
        for index, request in enumerate(requests):
            _validate_request(request, index, errors)
    return errors


def _validate_info(info: Mapping[str, Any], errors: list[str]) -> None:
    name = info.get("name")
    if not isinstance(name, str) or not name.strip():
        errors.append("info.name must be a non-empty string")
    severity = str(info.get("severity", "")).lower()
    if severity not in {s.value for s in Severity}:
        errors.append(
            "info.severity must be one of: " + ", ".join(s.value for s in Severity)
        )

    tags = _parse_tags(info.get("tags"))
    for tag in tags:
        if not _TAG_RE.match(tag):
            errors.append(f"info.tags: invalid tag {tag!r}")
    if INTRUSIVE_TAG in tags and not str(info.get("description") or "").strip():
        errors.append(
            "info.description is required for intrusive templates: "
            "the operator must be told what the template changes"
        )

    author = info.get("author")
    if author is not None and _str_list(author) is None:
        errors.append("info.author must be a string or a list of strings")
    reference = info.get("reference")
    if reference is not None and _str_list(reference) is None:
        errors.append("info.reference must be a string or a list of strings")

    classification = info.get("classification")
    if classification is not None:
        if not isinstance(classification, Mapping):
            errors.append("info.classification must be a mapping")
        else:
            cve_ids = _str_list(classification.get("cve-id")) if classification.get(
                "cve-id"
            ) is not None else []
            for cve in cve_ids or []:
                if not _CVE_RE.match(cve):
                    errors.append(f"info.classification.cve-id: invalid CVE {cve!r}")
            score = classification.get("cvss-score")
            if score is not None:
                try:
                    numeric = float(score)
                except (TypeError, ValueError):
                    errors.append("info.classification.cvss-score must be a number")
                else:
                    if not 0.0 <= numeric <= 10.0:
                        errors.append("info.classification.cvss-score must be within 0-10")


def _validate_provenance(provenance: Any, errors: list[str]) -> None:
    if provenance is None:
        return
    if not isinstance(provenance, Mapping):
        errors.append("provenance must be a mapping")
        return
    for key in ("author", "source", "created_at"):
        value = provenance.get(key)
        if value is not None and not isinstance(value, str):
            errors.append(f"provenance.{key} must be a string")
    sha256 = provenance.get("sha256")
    if sha256 is not None and (
        not isinstance(sha256, str) or not _SHA256_RE.match(sha256)
    ):
        errors.append("provenance.sha256 must be a 64-character hex digest")
    created_at = provenance.get("created_at")
    if isinstance(created_at, str) and created_at and not _CREATED_AT_RE.match(created_at):
        errors.append("provenance.created_at must look like YYYY-MM-DD or an ISO timestamp")
    tags = _str_list(provenance.get("tags")) if provenance.get("tags") is not None else []
    if provenance.get("tags") is not None and tags is None:
        errors.append("provenance.tags must be a string or a list of strings")
    cves = _str_list(provenance.get("cve")) if provenance.get("cve") is not None else []
    if provenance.get("cve") is not None and cves is None:
        errors.append("provenance.cve must be a string or a list of strings")
    for cve in cves or []:
        if not _CVE_RE.match(cve):
            errors.append(f"provenance.cve: invalid CVE {cve!r}")


def _validate_request(request: Any, index: int, errors: list[str]) -> None:
    where = f"http[{index}]"
    if not isinstance(request, Mapping):
        errors.append(f"{where} must be a mapping")
        return

    method = str(request.get("method", "GET")).upper()
    if method not in ALLOWED_METHODS:
        errors.append(f"{where}.method must be one of: {', '.join(ALLOWED_METHODS)}")

    paths = _str_list(request.get("path")) if request.get("path") is not None else []
    raws = _str_list(request.get("raw")) if request.get("raw") is not None else []
    if request.get("path") is not None and paths is None:
        errors.append(f"{where}.path must be a string or a list of strings")
    if request.get("raw") is not None and raws is None:
        errors.append(f"{where}.raw must be a string or a list of strings")
    if not paths and not raws:
        errors.append(f"{where} needs path or raw entries")

    headers = request.get("headers")
    if headers is not None:
        if not isinstance(headers, Mapping):
            errors.append(f"{where}.headers must be a mapping")
        else:
            for key, value in headers.items():
                if not isinstance(key, str) or isinstance(value, (Mapping, list, tuple)):
                    errors.append(f"{where}.headers[{key!r}] must be a scalar value")

    if "matchers-condition" in request and str(
        request.get("matchers-condition")
    ).lower() not in ALLOWED_CONDITIONS:
        errors.append(f"{where}.matchers-condition must be 'and' or 'or'")

    matchers = request.get("matchers")
    if not isinstance(matchers, list) or not matchers:
        errors.append(f"{where}.matchers must be a non-empty list")
    else:
        for matcher_index, matcher in enumerate(matchers):
            _validate_matcher(matcher, f"{where}.matchers[{matcher_index}]", errors)

    extractors = request.get("extractors")
    if extractors is not None:
        if not isinstance(extractors, list):
            errors.append(f"{where}.extractors must be a list")
        else:
            for extractor_index, extractor in enumerate(extractors):
                _validate_extractor(
                    extractor, f"{where}.extractors[{extractor_index}]", errors
                )


def _validate_matcher(matcher: Any, where: str, errors: list[str]) -> None:
    if not isinstance(matcher, Mapping):
        errors.append(f"{where} must be a mapping")
        return
    kind = str(matcher.get("type", "")).lower()
    if kind not in ALLOWED_MATCHER_TYPES:
        errors.append(f"{where}.type must be one of: {', '.join(ALLOWED_MATCHER_TYPES)}")
        return
    part = str(matcher.get("part", "body")).lower()
    if part not in ALLOWED_PARTS:
        errors.append(f"{where}.part must be one of: {', '.join(ALLOWED_PARTS)}")
    if "condition" in matcher and str(matcher.get("condition")).lower() not in ALLOWED_CONDITIONS:
        errors.append(f"{where}.condition must be 'and' or 'or'")
    if "negative" in matcher and not isinstance(matcher.get("negative"), bool):
        errors.append(f"{where}.negative must be a boolean")

    if kind == "status":
        statuses = matcher.get("status")
        if not isinstance(statuses, list) or not statuses:
            errors.append(f"{where}.status must be a non-empty list of HTTP codes")
        else:
            for code in statuses:
                if isinstance(code, bool) or not isinstance(code, int) or not 100 <= code <= 599:
                    errors.append(f"{where}.status: invalid HTTP code {code!r}")
    elif kind == "word":
        words = _str_list(matcher.get("words"))
        if not words:
            errors.append(f"{where}.words must be a non-empty list of strings")
    elif kind == "regex":
        regexes = _str_list(matcher.get("regex"))
        if not regexes:
            errors.append(f"{where}.regex must be a non-empty list of strings")
        else:
            for pattern in regexes:
                try:
                    re.compile(pattern)
                except re.error as exc:
                    errors.append(f"{where}.regex: invalid pattern {pattern!r}: {exc}")
    elif kind == "binary":
        binaries = _str_list(matcher.get("binary"))
        if not binaries:
            errors.append(f"{where}.binary must be a non-empty list of hex strings")
        else:
            for value in binaries:
                if not re.fullmatch(r"(?:[0-9a-fA-F]{2})+", value):
                    errors.append(f"{where}.binary: not an even-length hex string: {value!r}")
    elif kind == "dsl":
        expressions = _str_list(matcher.get("dsl"))
        if not expressions:
            errors.append(f"{where}.dsl must be a non-empty list of expressions")
        else:
            for expression in expressions:
                if not DSL_PATTERN.match(expression):
                    errors.append(
                        f"{where}.dsl: expression outside the supported read-only "
                        f"subset: {expression!r}"
                    )


def _validate_extractor(extractor: Any, where: str, errors: list[str]) -> None:
    if not isinstance(extractor, Mapping):
        errors.append(f"{where} must be a mapping")
        return
    kind = str(extractor.get("type", "")).lower()
    if kind not in ALLOWED_EXTRACTOR_TYPES:
        errors.append(f"{where}.type must be one of: {', '.join(ALLOWED_EXTRACTOR_TYPES)}")
        return
    if kind == "regex":
        regexes = _str_list(extractor.get("regex"))
        if not regexes:
            errors.append(f"{where}.regex must be a non-empty list of strings")
        else:
            for pattern in regexes:
                try:
                    re.compile(pattern)
                except re.error as exc:
                    errors.append(f"{where}.regex: invalid pattern {pattern!r}: {exc}")
        group = extractor.get("group")
        if group is not None and (
            isinstance(group, bool) or not isinstance(group, int) or group < 0
        ):
            errors.append(f"{where}.group must be a non-negative integer")
    elif kind == "kval" and not _str_list(extractor.get("kval")):
        errors.append(f"{where}.kval must be a non-empty list of header names")


# ------------------------------------------------------------------- directory
def validate_template_file(path: str | Path) -> list[str]:
    """Parse one YAML file as data and validate it."""
    file_path = Path(path)
    try:
        data = yaml.safe_load(file_path.read_text(encoding="utf-8"))
    except OSError as exc:
        return [f"cannot read: {exc}"]
    except (yaml.YAMLError, RecursionError, MemoryError) as exc:
        return [f"yaml error: {type(exc).__name__}: {exc}"]
    return validate_template(data)


def validate_template_dir(path: str | Path) -> dict[str, Any]:
    """Validate every YAML template under a file or directory.

    Returns a summary with counts, per-severity totals and the errors for each
    invalid file. The files are parsed as data only.
    """
    target = Path(path)
    if target.is_file():
        files = [target]
    elif target.is_dir():
        files = sorted(target.rglob("*.yaml")) + sorted(target.rglob("*.yml"))
    else:
        raise FileNotFoundError(f"template path not found: {target}")

    summary: dict[str, Any] = {
        "path": str(target),
        "files": len(files),
        "valid": 0,
        "invalid": 0,
        "intrusive": 0,
        "by_severity": {},
        "errors": {},
    }
    for file_path in files:
        errors = validate_template_file(file_path)
        if errors:
            summary["invalid"] += 1
            summary["errors"][str(file_path)] = errors
            continue
        summary["valid"] += 1
        data = yaml.safe_load(file_path.read_text(encoding="utf-8")) or {}
        info = data.get("info") or {}
        severity = str(info.get("severity", "info")).lower()
        by_severity = summary["by_severity"]
        by_severity[severity] = by_severity.get(severity, 0) + 1
        if INTRUSIVE_TAG in _parse_tags(info.get("tags")):
            summary["intrusive"] += 1
    return summary


__all__ = [
    "ALLOWED_CONDITIONS",
    "ALLOWED_EXTRACTOR_TYPES",
    "ALLOWED_MATCHER_TYPES",
    "ALLOWED_METHODS",
    "ALLOWED_PARTS",
    "DSL_PATTERN",
    "INTRUSIVE_TAG",
    "PROVENANCE_KEYS",
    "validate_template",
    "validate_template_dir",
    "validate_template_file",
]
