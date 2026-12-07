"""Deterministic JSON report export.

The document carries its ``schema_version`` and is serialized with sorted keys
and stable ordering, so two runs of the same report produce byte-identical
files.  Redaction happens in :meth:`ReportDocument.to_dict` before anything is
written.
"""

from __future__ import annotations

import json
from pathlib import Path

from .schema import ReportDocument

__all__ = ["render_json_report", "write_json_report"]


def render_json_report(doc: ReportDocument) -> str:
    """Render ``doc`` as stable, redacted JSON with a trailing newline."""
    if not isinstance(doc, ReportDocument):
        raise TypeError("doc must be a ReportDocument")
    return json.dumps(doc.to_dict(), indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def write_json_report(doc: ReportDocument, path: str | Path) -> Path:
    """Write the JSON report to ``path`` and return it."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_json_report(doc), encoding="utf-8")
    return target
