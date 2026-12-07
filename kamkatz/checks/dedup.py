"""Cross-source finding de-duplication.

Built-in checks, bundled templates and external adapters frequently describe the same
weakness on the same endpoint.  Reporting it three times makes a device look worse than
it is; dropping two of them throws away the fact that independent sources agreed.
Merging keeps one finding and records the other sources as corroboration.

Two findings are the same issue when they share a host, a port and either:

* the same CVE set (a CVE is the strongest identity a finding can have), or
* the same source (the same check fired twice with different titles/evidence).

Template findings without a CVE have no stable identity and pass through untouched.
"""

from __future__ import annotations

import copy
import dataclasses

from ..core.models import Confidence, Finding

_CONFIDENCE_RANK = {
    Confidence.POSSIBLE: 0,
    Confidence.LIKELY: 1,
    Confidence.CONFIRMED: 2,
}


def dedup_key(finding: Finding) -> tuple | None:
    """Stable identity for merging, or ``None`` when the finding must pass through."""
    if finding.cve:
        return (
            "cve",
            finding.host,
            finding.port,
            tuple(sorted(c.upper() for c in finding.cve)),
        )
    if finding.source != "template":
        return ("source", finding.host, finding.port, finding.source)
    return None


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """Merge correlated findings, preferring confirmed > severe > evidence-rich.

    The surviving finding records every merged-away source in
    ``extra["corroborated_by"]``, keeps the union of their references and tags, and
    preserves a second match location as ``extra["also_matched_at"]``.  Inputs are not
    mutated: the result is built from copies.
    """
    merged: dict[tuple, Finding] = {}
    passthrough: list[Finding] = []
    for finding in findings:
        key = dedup_key(finding)
        if key is None:
            passthrough.append(_copy(finding))
            continue
        existing = merged.get(key)
        if existing is None:
            merged[key] = _copy(finding)
            continue
        if _score(finding) > _score(existing):
            keep, drop = _copy(finding), existing
        else:
            keep, drop = existing, finding
        _merge(keep, drop)
        merged[key] = keep

    out = list(merged.values()) + passthrough
    out.sort(key=lambda f: (-f.severity.rank, f.confidence != Confidence.CONFIRMED, f.title))
    return out


def _score(finding: Finding) -> tuple:
    """Ranking for which finding survives a merge.

    Confirmed beats unconfirmed, then severity, then a real check over a template,
    then evidence richness.
    """
    return (
        _CONFIDENCE_RANK.get(finding.confidence, 0),
        finding.severity.rank,
        finding.source != "template",
        len(finding.evidence or ""),
        len(finding.references),
        len(finding.extra or {}),
    )


def _copy(finding: Finding) -> Finding:
    """Copy a finding with its mutable containers detached from the input."""
    return dataclasses.replace(
        finding,
        cve=list(finding.cve),
        references=list(finding.references),
        tags=list(finding.tags),
        extra=copy.deepcopy(finding.extra),
    )


def _merge(keep: Finding, drop: Finding) -> None:
    """Fold ``drop`` into ``keep`` as corroboration."""
    corroborators = set(keep.extra.get("corroborated_by") or [])
    corroborators.update(str(item) for item in (drop.extra.get("corroborated_by") or []))
    # name what actually corroborated it: a template id reads better than "template"
    name = str(drop.extra.get("template_id") or drop.source)
    if name and name != keep.source:
        corroborators.add(name)
    if corroborators:
        keep.extra["corroborated_by"] = sorted(corroborators)
    if drop.matched_at and drop.matched_at != keep.matched_at:
        keep.extra.setdefault("also_matched_at", drop.matched_at)
    for reference in drop.references:
        if reference not in keep.references:
            keep.references.append(reference)
    for tag in drop.tags:
        if tag not in keep.tags:
            keep.tags.append(tag)
    for cve in drop.cve:
        if cve not in keep.cve:
            keep.cve.append(cve)
