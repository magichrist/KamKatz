"""Self-contained static HTML report.

The output is a single file with inline CSS only: no scripts, no images, no
links and no external requests of any kind, so it can be opened offline and
archived as evidence.  Every value is HTML-escaped after the document has been
redacted and stably ordered.
"""

from __future__ import annotations

from collections.abc import Mapping
from html import escape
from pathlib import Path
from typing import Any

from .schema import ReportDocument

__all__ = ["render_static_html_report", "write_static_html_report"]

_SEVERITIES = ("critical", "high", "medium", "low", "info")

_CSS = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
       color: #1c2430; background: #f4f6f9; line-height: 1.5; }
header { background: #10202f; color: #f4f6f9; padding: 24px 32px; }
header h1 { margin: 0 0 8px; font-size: 24px; }
header dl { display: flex; flex-wrap: wrap; gap: 8px 28px; margin: 0; font-size: 13px; }
header dt { color: #9fb3c8; margin: 0; }
header dd { margin: 0 12px 0 0; }
main { max-width: 1100px; margin: 0 auto; padding: 24px 32px 48px; }
section { background: #ffffff; border: 1px solid #dde3ea; border-radius: 8px;
          padding: 20px 24px; margin: 0 0 20px; }
h2 { margin: 0 0 14px; font-size: 18px; border-bottom: 1px solid #e6ebf1; padding-bottom: 8px; }
h3 { margin: 22px 0 6px; font-size: 15px; }
h3:first-of-type { margin-top: 0; }
table { border-collapse: collapse; width: 100%; font-size: 13px; }
th, td { text-align: left; vertical-align: top; padding: 6px 10px; border-bottom: 1px solid #edf1f5; }
th { color: #52606d; font-weight: 600; background: #f8fafc; }
ul { margin: 6px 0; padding-left: 20px; }
li { margin: 3px 0; }
.meta { color: #52606d; font-size: 13px; }
.badge { display: inline-block; padding: 1px 8px; border-radius: 10px; font-size: 12px;
         font-weight: 600; color: #ffffff; background: #5a6472; }
.badge.critical { background: #b3123a; }
.badge.high { background: #d2561b; }
.badge.medium { background: #b8860b; }
.badge.low { background: #2f6f8f; }
.badge.info { background: #5a6472; }
.finding { border: 1px solid #e6ebf1; border-radius: 6px; padding: 14px 16px; margin: 0 0 12px; }
.finding h3 { margin-top: 0; }
.finding dl { display: grid; grid-template-columns: max-content 1fr; gap: 2px 14px; margin: 8px 0 0;
              font-size: 13px; }
.finding dt { color: #52606d; font-weight: 600; }
.finding dd { margin: 0; overflow-wrap: anywhere; }
.counts { display: flex; flex-wrap: wrap; gap: 10px; margin: 0 0 8px; }
.count { border: 1px solid #dde3ea; border-radius: 6px; padding: 8px 14px; font-size: 13px; }
.count strong { display: block; font-size: 18px; }
.empty { color: #7b8794; font-style: italic; }
footer { text-align: center; color: #7b8794; font-size: 12px; margin-top: 12px; }
"""


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, Mapping):
        return "; ".join(f"{key}={item}" for key, item in value.items())
    if isinstance(value, (list, tuple, set, frozenset)):
        return ", ".join(_text(item) for item in value)
    return str(value)


def _esc(value: Any) -> str:
    return escape(_text(value), quote=True)


def _severity(value: Any) -> str:
    severity = str(value or "info").strip().lower()
    return severity if severity in _SEVERITIES else "info"


def _badge(value: Any) -> str:
    severity = _severity(value)
    return f'<span class="badge {severity}">{escape(severity.upper())}</span>'


def _row(label: str, value: Any) -> str:
    return f"<dt>{escape(label)}</dt><dd>{_esc(value)}</dd>"


def _section(title: str, body: str) -> str:
    return f"<section><h2>{escape(title)}</h2>{body}</section>"


def _summary_body(
    run: Mapping[str, Any],
    assets: list[Any],
    findings: list[Any],
    evidence: list[Any],
    stats: Mapping[str, Any],
) -> str:
    counts = {severity: 0 for severity in _SEVERITIES}
    configured = stats.get("by_severity")
    if isinstance(configured, Mapping):
        for severity in _SEVERITIES:
            try:
                counts[severity] = int(configured.get(severity, 0) or 0)
            except (TypeError, ValueError):
                counts[severity] = 0
    else:
        for finding in findings:
            counts[_severity(finding.get("severity"))] += 1
    cards = "".join(
        f'<div class="count">{_badge(severity)}<strong>{counts[severity]}</strong></div>'
        for severity in _SEVERITIES
    )
    return (
        f'<div class="counts">{cards}</div>'
        f'<p class="meta">{len(findings)} finding(s) across {len(assets)} asset(s), '
        f'{len(evidence)} evidence reference(s).</p>'
        f'<dl class="meta">{_row("Status", run.get("status", ""))}'
        f'{_row("Profile", run.get("profile", ""))}'
        f'{_row("Started", run.get("started_at", ""))}'
        f'{_row("Finished", run.get("finished_at", ""))}</dl>'
    )


def _inventory_body(assets: list[Mapping[str, Any]]) -> str:
    if not assets:
        return '<p class="empty">No assets recorded in this run.</p>'
    rows = "".join(
        "<tr>"
        f"<td>{_esc(asset.get('asset_id', ''))}</td>"
        f"<td>{_esc(asset.get('host', asset.get('address', '')))}</td>"
        f"<td>{_esc(asset.get('vendor', ''))}</td>"
        f"<td>{_esc(asset.get('model', ''))}</td>"
        f"<td>{_esc(asset.get('firmware', ''))}</td>"
        f"<td>{_esc(asset.get('services', asset.get('ports', '')))}</td>"
        "</tr>"
        for asset in assets
    )
    return (
        "<table><thead><tr><th>Asset</th><th>Address</th><th>Vendor</th><th>Model</th>"
        f"<th>Firmware</th><th>Services</th></tr></thead><tbody>{rows}</tbody></table>"
    )


def _finding_body(finding: Mapping[str, Any]) -> str:
    details: list[str] = []
    if finding.get("asset_id") or finding.get("host"):
        details.append(_row("Asset", finding.get("asset_id") or finding.get("host")))
    if finding.get("check_id") or finding.get("source"):
        check = finding.get("check_id") or finding.get("source")
        if finding.get("check_version"):
            check = f"{check} (v{finding['check_version']})"
        details.append(_row("Check", check))
    for label, key in (
        ("Confidence", "confidence"),
        ("CVE", "cve"),
        ("Evidence", "evidence_ids"),
        ("Proof", "proof"),
        ("Remediation", "remediation"),
        ("References", "references"),
    ):
        value = finding.get(key)
        if value:
            details.append(_row(label, value))
    return (
        f'<div class="finding"><h3>{_badge(finding.get("severity"))} '
        f'{_esc(finding.get("title", "Untitled finding"))}</h3>'
        f"<dl>{''.join(details)}</dl></div>"
    )


def _findings_body(findings: list[Mapping[str, Any]]) -> str:
    if not findings:
        return '<p class="empty">No findings recorded in this run.</p>'
    return "".join(_finding_body(finding) for finding in findings)


def _list_body(items: list[Any], empty: str) -> str:
    if not items:
        return f'<p class="empty">{escape(empty)}</p>'
    return "<ul>" + "".join(f"<li>{_esc(item)}</li>" for item in items) + "</ul>"


def render_static_html_report(doc: ReportDocument) -> str:
    """Render ``doc`` as one self-contained HTML file (inline CSS only)."""
    if not isinstance(doc, ReportDocument):
        raise TypeError("doc must be a ReportDocument")
    payload = doc.to_dict()
    run = payload.get("run", {})
    assets = payload.get("assets", [])
    findings = payload.get("findings", [])
    evidence = payload.get("evidence_refs", [])
    limitations = payload.get("limitations", [])

    header = (
        "<header><h1>KAMKATZ assessment report</h1>"
        f"<dl>{_row('Run', run.get('run_id', ''))}{_row('Operator', run.get('operator', ''))}"
        f"{_row('Label', run.get('label', ''))}{_row('Scope', run.get('scope_id', ''))}"
        f"{_row('Generated', payload.get('generated_at', ''))}</dl></header>"
    )
    body = (
        _section(
            "Executive summary",
            _summary_body(run, assets, findings, evidence, payload.get("stats", {})),
        )
        + _section("Device inventory", _inventory_body(assets))
        + _section("Findings", _findings_body(findings))
        + _section("Evidence", _list_body(evidence, "No evidence referenced by this run."))
        + _section("Limitations", _list_body(limitations, "No limitations recorded."))
    )
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        "<title>KAMKATZ assessment report</title>\n"
        f"<style>{_CSS}</style>\n</head>\n<body>\n"
        f"{header}\n<main>{body}</main>\n"
        "<footer>Generated by KAMKATZ. Static report: no scripts, no external requests.</footer>\n"
        "</body>\n</html>\n"
    )


def write_static_html_report(doc: ReportDocument, path: str | Path) -> Path:
    """Write the static HTML report to ``path`` and return it."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_static_html_report(doc), encoding="utf-8")
    return target
