"""Validation for vulnerability catalog entries.

Structural validation only: it checks id formats, CVSS vector/version sanity,
reference sources, dates and firmware-range consistency.  It never invents a
value to make an entry pass - a missing range bound is simply absent.
"""

from __future__ import annotations

import re
from typing import Any

from ..core.models import Severity
from .knowledge_base import VulnerabilityKnowledgeBase
from .models import (
    CVSS_VERSIONS,
    REFERENCE_SOURCES,
    SUPPORTED_SCHEMA_VERSIONS,
    AffectedProduct,
    CVSSScore,
    FindingConfidence,
    VulnerabilityEntry,
)

_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
_CWE_RE = re.compile(r"^CWE-\d+$")
_ENTRY_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_CVSS2_VECTOR_RE = re.compile(
    r"^AV:[LAN]/AC:[LMH]/Au:[MSN]/C:[NPI]/I:[NPI]/A:[NPI]"
)


def validate_entry(entry: VulnerabilityEntry) -> list[str]:
    """Return every structural problem with ``entry`` (empty means valid)."""
    errors: list[str] = []
    if not entry.entry_id:
        errors.append("entry_id is empty")
    elif not _ENTRY_ID_RE.match(entry.entry_id):
        errors.append(f"entry_id {entry.entry_id!r} is not a lowercase slug")
    if entry.schema_version not in SUPPORTED_SCHEMA_VERSIONS:
        supported = ", ".join(sorted(SUPPORTED_SCHEMA_VERSIONS))
        errors.append(
            f"unsupported schema_version {entry.schema_version!r} (supported: {supported})"
        )
    if not entry.title.strip():
        errors.append("title is empty")
    if not isinstance(entry.severity, Severity):
        errors.append(f"severity must be a Severity value, got {entry.severity!r}")
    if not isinstance(entry.confidence, FindingConfidence):
        errors.append(f"confidence must be a FindingConfidence value, got {entry.confidence!r}")

    for cve in entry.cves:
        if not _CVE_RE.match(cve):
            errors.append(f"invalid CVE id: {cve!r}")
    for cwe in entry.cwe:
        if not _CWE_RE.match(cwe):
            errors.append(f"invalid CWE id: {cwe!r}")
    for index, score in enumerate(entry.cvss):
        errors.extend(_validate_cvss(score, index))
    for ref in entry.references:
        if not ref.url.startswith(("http://", "https://")):
            errors.append(f"reference is not an http(s) URL: {ref.url!r}")
        if ref.source not in REFERENCE_SOURCES:
            errors.append(f"unknown reference source {ref.source!r}")
    for index, product in enumerate(entry.affected_products):
        errors.extend(_validate_product(product, index))
    for name in ("published_at", "last_checked", "kev_due_date"):
        value = getattr(entry, name)
        if value is not None and not _DATE_RE.match(str(value)):
            errors.append(f"{name} {value!r} is not YYYY-MM-DD")
    return errors


def _validate_cvss(score: CVSSScore, index: int) -> list[str]:
    prefix = f"cvss[{index}]"
    errors: list[str] = []
    if score.version not in CVSS_VERSIONS:
        errors.append(f"{prefix}: unsupported CVSS version {score.version!r}")
    if not 0.0 <= float(score.base_score) <= 10.0:
        errors.append(f"{prefix}: base_score {score.base_score} outside 0..10")
    vector = score.vector
    if not vector:
        errors.append(f"{prefix}: empty vector")
    elif score.version == "2.0":
        if vector.startswith("CVSS:"):
            errors.append(f"{prefix}: CVSS 2.0 vectors carry no 'CVSS:' prefix")
        elif not _CVSS2_VECTOR_RE.match(vector):
            errors.append(f"{prefix}: malformed CVSS 2.0 vector")
    elif score.version in {"3.0", "3.1", "4.0"}:
        expected = f"CVSS:{score.version}/"
        if not vector.startswith(expected):
            errors.append(f"{prefix}: vector does not start with {expected!r}")
        elif "/" not in vector[len(expected):]:
            errors.append(f"{prefix}: vector has no metrics")
    return errors


def _validate_product(product: AffectedProduct, index: int) -> list[str]:
    prefix = f"affected_products[{index}]"
    errors: list[str] = []
    if not product.vendor.strip():
        errors.append(f"{prefix}: vendor is empty")
    rng = product.firmware_range
    if rng is None:
        return errors
    low, high, fixed = rng.affected_from, rng.affected_to, rng.fixed_from
    if low is not None and high is not None and low.sort_key() > high.sort_key():
        errors.append(
            f"{prefix}: affected_from {low.display} is after affected_to {high.display}"
        )
    if fixed is not None and high is not None and fixed.sort_key() <= high.sort_key():
        errors.append(
            f"{prefix}: fixed_from {fixed.display} must be after affected_to {high.display}"
        )
    if fixed is not None and low is not None and fixed.sort_key() <= low.sort_key():
        errors.append(
            f"{prefix}: fixed_from {fixed.display} must be after affected_from {low.display}"
        )
    return errors


def validate_catalog(kb: VulnerabilityKnowledgeBase) -> dict[str, Any]:
    """Validate every entry in ``kb`` and summarize the result.

    Returns ``{"total", "valid", "invalid", "errors"}`` where ``errors`` maps
    entry id to its list of problems.
    """
    entries = kb.all_entries()
    errors: dict[str, list[str]] = {}
    for entry in entries:
        problems = validate_entry(entry)
        if problems:
            errors[entry.entry_id] = problems
    return {
        "total": len(entries),
        "valid": len(entries) - len(errors),
        "invalid": len(errors),
        "errors": errors,
    }
