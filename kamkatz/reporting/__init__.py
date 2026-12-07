"""Versioned report documents and deterministic exports.

A :class:`~kamkatz.reporting.schema.ReportDocument` wraps one immutable run
record with assets, findings, evidence references, statistics and limitations.
Every writer redacts secrets and produces stable, byte-identical output for the
same document.  JSON is the machine contract; Markdown, CSV and the static HTML
file are review aids.
"""

from __future__ import annotations

from .csv import CSV_COLUMNS, render_csv_report, write_csv_report
from .html_static import render_static_html_report, write_static_html_report
from .json import render_json_report, write_json_report
from .markdown import render_markdown_report, write_markdown_report
from .schema import (
    REPORT_SCHEMA_VERSION,
    SUPPORTED_REPORT_SCHEMA_VERSIONS,
    ReportDocument,
    ReportError,
    ReportMigrationError,
    ReportValidationError,
    asset_sort_key,
    finding_sort_key,
    migrate_report,
    register_migration,
    validate_report,
)

__all__ = [
    "CSV_COLUMNS",
    "REPORT_SCHEMA_VERSION",
    "SUPPORTED_REPORT_SCHEMA_VERSIONS",
    "ReportDocument",
    "ReportError",
    "ReportMigrationError",
    "ReportValidationError",
    "asset_sort_key",
    "finding_sort_key",
    "migrate_report",
    "register_migration",
    "render_csv_report",
    "render_json_report",
    "render_markdown_report",
    "render_static_html_report",
    "validate_report",
    "write_csv_report",
    "write_json_report",
    "write_markdown_report",
    "write_static_html_report",
]
