"""Human-readable Markdown report export.

Sections follow what a reviewer needs in order: executive summary, device
inventory, findings with confidence/proof/remediation, evidence references and
the run's limitations.  Content comes from the redacted, stably ordered
document payload, so no secret can reach the file through this writer.
"""

from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .schema import ReportDocument

__all__ = ["render_markdown_report", "write_markdown_report"]

_SEVERITIES = ("critical", "high", "medium", "low", "info")


def _inline(value: Any) -> str:
    """One-line plain text safe inside a Markdown paragraph or heading."""
    text = "" if value is None else str(value)
    return " ".join(text.replace("`", "'").split())


def _cell(value: Any) -> str:
    """One-line text safe inside a Markdown table cell."""
    return _inline(value).replace("|", "\\|")


def _join(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, Mapping):
        return "; ".join(f"{key}={_inline(item)}" for key, item in sorted(value.items(), key=str))
    if isinstance(value, (list, tuple, set, frozenset)):
        return ", ".join(_inline(item) for item in value)
    return _inline(value)


def _severity_counts(findings: list[Mapping[str, Any]], stats: Mapping[str, Any]) -> dict[str, int]:
    counts = {severity: 0 for severity in _SEVERITIES}
    configured = stats.get("by_severity")
    if isinstance(configured, Mapping):
        for severity in _SEVERITIES:
            try:
                counts[severity] = int(configured.get(severity, 0) or 0)
            except (TypeError, ValueError):
                counts[severity] = 0
        return counts
    for finding in findings:
        severity = str(finding.get("severity") or "info").lower()
        counts[severity] = counts.get(severity, 0) + 1
    return counts


def _finding_evidence(finding: Mapping[str, Any]) -> str:
    value = finding.get("evidence_ids")
    if value is None:
        value = finding.get("evidence_refs")
    return _join(value)


def render_markdown_report(doc: ReportDocument) -> str:
    """Render ``doc`` as a deterministic Markdown document."""
    if not isinstance(doc, ReportDocument):
        raise TypeError("doc must be a ReportDocument")
    payload = doc.to_dict()
    run = payload.get("run", {})
    assets = payload.get("assets", [])
    findings = payload.get("findings", [])
    stats = payload.get("stats", {})
    evidence_refs = payload.get("evidence_refs", [])
    limitations = payload.get("limitations", [])

    lines: list[str] = []
    add = lines.append
    add("# KAMKATZ assessment report")
    add("")
    add(f"- Run: `{_inline(run.get('run_id', '?'))}`")
    add(f"- Status: **{_inline(run.get('status', '?'))}**")
    if run.get("operator"):
        add(f"- Operator: {_inline(run['operator'])}")
    if run.get("label"):
        add(f"- Label: {_inline(run['label'])}")
    if run.get("scope_id"):
        add(f"- Scope: {_inline(run['scope_id'])}")
    if run.get("profile"):
        add(f"- Profile: {_inline(run['profile'])}")
    add(f"- Started: {_inline(run.get('started_at', '?'))}")
    if run.get("finished_at"):
        add(f"- Finished: {_inline(run['finished_at'])}")
    if run.get("tool_version"):
        add(f"- Tool version: {_inline(run['tool_version'])}")
    if run.get("data_set_version"):
        add(f"- Data set version: {_inline(run['data_set_version'])}")
    add(f"- Generated: {_inline(payload.get('generated_at', '?'))}")
    add("")

    add("## Executive summary")
    add("")
    counts = _severity_counts(findings, stats)
    add(f"- Findings: **{len(findings)}**")
    add(f"- Assets: **{len(assets)}**")
    add(f"- Evidence items: **{len(evidence_refs)}**")
    add("")
    add("| Severity | Count |")
    add("| --- | --- |")
    for severity in _SEVERITIES:
        add(f"| {severity} | {counts.get(severity, 0)} |")
    add("")

    add("## Device inventory")
    add("")
    if assets:
        add("| Asset | Address | Vendor | Model | Firmware | Services |")
        add("| --- | --- | --- | --- | --- | --- |")
        for asset in assets:
            services = asset.get("services", asset.get("ports", ""))
            add(
                "| "
                + " | ".join(
                    [
                        _cell(asset.get("asset_id", "")),
                        _cell(asset.get("host", asset.get("address", ""))),
                        _cell(asset.get("vendor", "")),
                        _cell(asset.get("model", "")),
                        _cell(asset.get("firmware", "")),
                        _cell(_join(services)),
                    ]
                )
                + " |"
            )
    else:
        add("No assets recorded in this run.")
    add("")

    add("## Findings")
    add("")
    if findings:
        for number, finding in enumerate(findings, start=1):
            severity = _inline(finding.get("severity", "info")).upper()
            add(f"### {number}. [{severity}] {_inline(finding.get('title', 'Untitled finding'))}")
            add("")
            finding_id = finding.get("finding_id")
            if finding_id:
                add(f"- Finding: `{_inline(finding_id)}`")
            asset = finding.get("asset_id") or finding.get("host")
            if asset:
                add(f"- Asset: {_inline(asset)}")
            check = finding.get("check_id") or finding.get("source")
            if check:
                version = finding.get("check_version")
                suffix = f" (v{_inline(version)})" if version else ""
                add(f"- Check: `{_inline(check)}`{suffix}")
            if finding.get("confidence"):
                add(f"- Confidence: {_inline(finding['confidence'])}")
            cve = _join(finding.get("cve"))
            if cve:
                add(f"- CVE: {cve}")
            evidence = _finding_evidence(finding)
            if evidence:
                add(f"- Evidence: {evidence}")
            proof = finding.get("proof") or finding.get("evidence")
            if proof:
                add(f"- Proof: {_inline(proof)}")
            remediation = finding.get("remediation")
            if remediation:
                add(f"- Remediation: {_inline(remediation)}")
            references = _join(finding.get("references"))
            if references:
                add(f"- References: {references}")
            add("")
    else:
        add("No findings recorded in this run.")
        add("")

    add("## Evidence")
    add("")
    if evidence_refs:
        for ref in evidence_refs:
            add(f"- `{_inline(ref)}`")
    else:
        add("No evidence referenced by this run.")
    add("")

    add("## Limitations")
    add("")
    if limitations:
        for limitation in limitations:
            add(f"- {_inline(limitation)}")
    else:
        add("No limitations recorded.")
    add("")

    return "\n".join(lines)


def write_markdown_report(doc: ReportDocument, path: str | Path) -> Path:
    """Write the Markdown report to ``path`` and return it."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_markdown_report(doc), encoding="utf-8")
    return target
