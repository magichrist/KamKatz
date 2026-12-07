"""Unit tests for the JSON/Markdown/CSV/static-HTML report writers.

Code behavior only: deterministic renders, redaction and the absence of any
script or external reference in the HTML output.
"""

from __future__ import annotations

import csv
import io
import json

import pytest

from kamkatz.reporting.csv import render_csv_report, write_csv_report
from kamkatz.reporting.html_static import render_static_html_report, write_static_html_report
from kamkatz.reporting.json import render_json_report, write_json_report
from kamkatz.reporting.markdown import render_markdown_report, write_markdown_report
from kamkatz.reporting.schema import ReportDocument
from kamkatz.storage.database import RunRecord


def _run() -> RunRecord:
    return RunRecord(
        run_id="run-1",
        started_at="2026-01-01T00:00:00Z",
        finished_at="2026-01-01T00:05:00Z",
        status="completed",
        operator="alice",
        label="lab",
    )


def _doc() -> ReportDocument:
    return ReportDocument(
        run=_run(),
        assets=[
            {"asset_id": "a-2", "host": "10.0.0.6", "vendor": "Acme"},
            {"asset_id": "a-1", "host": "10.0.0.5", "vendor": "Beta"},
        ],
        findings=[
            {
                "finding_id": "f-2",
                "title": "Medium issue",
                "severity": "medium",
                "confidence": "likely",
                "evidence_ids": ["ev-1"],
                "proof": "200 OK",
                "remediation": "patch",
            },
            {
                "finding_id": "f-1",
                "title": "Critical <script>",
                "severity": "critical",
                "confidence": "confirmed",
                "evidence_ids": ["ev-1"],
                "password": "hunter2",
                "stream": "rtsp://admin:hunter2@10.0.0.5/live",
            },
        ],
        evidence_refs=["ev-1"],
        stats={"by_severity": {"critical": 1, "medium": 1}},
        limitations=["Lab environment only."],
        generated_at="2026-01-02T00:00:00Z",
    )


def test_json_export_is_versioned_redacted_and_deterministic(tmp_path) -> None:
    path = write_json_report(_doc(), tmp_path / "report.json")
    text = path.read_text(encoding="utf-8")
    payload = json.loads(text)
    assert payload["schema_version"] == "2.0"
    assert payload["run"]["run_id"] == "run-1"
    assert payload["generated_at"] == "2026-01-02T00:00:00Z"
    assert "hunter2" not in text
    assert "rtsp://[REDACTED]@10.0.0.5/live" in text
    assert render_json_report(_doc()) == text


def test_markdown_export_has_review_sections(tmp_path) -> None:
    text = render_markdown_report(_doc())
    for heading in (
        "# KAMKATZ assessment report",
        "## Executive summary",
        "## Device inventory",
        "## Findings",
        "## Evidence",
        "## Limitations",
    ):
        assert heading in text
    assert "Lab environment only." in text
    assert "patch" in text
    assert "hunter2" not in text
    path = write_markdown_report(_doc(), tmp_path / "report.md")
    assert path.read_text(encoding="utf-8") == text


def test_csv_export_is_sorted_and_redacted(tmp_path) -> None:
    text = render_csv_report(_doc())
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[0][0] == "finding_id"
    assert [row[0] for row in rows[1:]] == ["f-1", "f-2"]
    assert "hunter2" not in text
    path = write_csv_report(_doc(), tmp_path / "findings.csv")
    assert path.read_text(encoding="utf-8") == text


def test_static_html_is_self_contained_and_escaped(tmp_path) -> None:
    html = render_static_html_report(_doc())
    lowered = html.lower()
    assert html.startswith("<!DOCTYPE html>")
    for forbidden in ("<script", "src=", "href=", "@import", "url(", "http://", "https://"):
        assert forbidden not in lowered
    assert "&lt;script&gt;" in html
    assert "hunter2" not in html
    assert "Lab environment only." in html
    path = write_static_html_report(_doc(), tmp_path / "report.html")
    assert path.read_text(encoding="utf-8") == html


def test_empty_document_renders_every_format() -> None:
    doc = ReportDocument(run=_run(), generated_at="2026-01-02T00:00:00Z")
    markdown = render_markdown_report(doc)
    assert "No findings recorded" in markdown
    assert "No assets recorded" in markdown
    assert "No evidence referenced" in markdown
    assert "No limitations recorded" in markdown
    assert "No findings recorded" in render_static_html_report(doc)
    rows = list(csv.reader(io.StringIO(render_csv_report(doc))))
    assert len(rows) == 1
    assert json.loads(render_json_report(doc))["findings"] == []


def test_writers_reject_non_documents() -> None:
    with pytest.raises(TypeError):
        render_json_report({"not": "a document"})  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        render_markdown_report({"not": "a document"})  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        render_csv_report({"not": "a document"})  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        render_static_html_report({"not": "a document"})  # type: ignore[arg-type]
