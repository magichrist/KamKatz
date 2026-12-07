"""Deterministic CSV export of findings.

One row per finding with a fixed column order, so spreadsheets and diff tools
can consume two runs predictably.  Values are flattened (lists joined with
``;``, mappings as sorted JSON) and the payload is already redacted.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .schema import ReportDocument

__all__ = ["CSV_COLUMNS", "render_csv_report", "write_csv_report"]

#: Fixed column order; never reorder without bumping REPORT_SCHEMA_VERSION.
CSV_COLUMNS: tuple[str, ...] = (
    "finding_id",
    "asset_id",
    "host",
    "severity",
    "confidence",
    "title",
    "check_id",
    "check_version",
    "cve",
    "evidence_ids",
    "proof",
    "remediation",
    "references",
)


def _cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, Mapping):
        return json.dumps(dict(value), sort_keys=True, default=str)
    if isinstance(value, (list, tuple, set, frozenset)):
        return ";".join(_cell(item) for item in value)
    return " ".join(str(value).split())


def render_csv_report(doc: ReportDocument) -> str:
    """Render ``doc`` findings as CSV text with a trailing newline per row."""
    if not isinstance(doc, ReportDocument):
        raise TypeError("doc must be a ReportDocument")
    payload = doc.to_dict()
    findings = payload.get("findings", [])
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for finding in findings:
        row = [finding.get(column, "") for column in CSV_COLUMNS]
        # Findings carry the proof under either name.
        if not row[CSV_COLUMNS.index("proof")]:
            row[CSV_COLUMNS.index("proof")] = finding.get("evidence", "")
        writer.writerow([_cell(value) for value in row])
    return buffer.getvalue()


def write_csv_report(doc: ReportDocument, path: str | Path) -> Path:
    """Write the CSV report to ``path`` and return it."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_csv_report(doc), encoding="utf-8")
    return target
