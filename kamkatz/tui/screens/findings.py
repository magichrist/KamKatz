"""Findings browser with filters, redacted evidence detail and false-positive triage.

Findings are plain mappings or :class:`kamkatz.core.models.Finding` objects
produced elsewhere.  The screen only filters and formats them; recording a
false positive is delegated to an injected service (the same accepted-risk
registry the CLI uses), never written from the UI layer.
"""

from __future__ import annotations

import textwrap
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from ...core.runmeta import default_operator
from ...evidence.redaction import Redactor
from .base import Action, Screen

__all__ = [
    "FalsePositiveService",
    "FindingRow",
    "FindingsScreen",
]

#: Width at which the multi-column table replaces compact rows.
TABLE_WIDTH = 100

SEVERITY_FILTERS: tuple[str, ...] = ("all", "critical", "high", "medium", "low", "info")
CONFIDENCE_FILTERS: tuple[str, ...] = ("all", "confirmed", "likely", "possible")
STATUS_FILTERS: tuple[str, ...] = ("all", "open", "accepted-risk", "suppressed")


class FalsePositiveService(Protocol):
    """Service API used to record an accepted-risk decision for one finding."""

    def mark_false_positive(self, finding: Any, reason: str, *, operator: str = "") -> Any:
        """Record ``reason`` for ``finding`` and return the stored suppression."""
        ...


@dataclass(frozen=True, slots=True)
class FindingRow:
    """One normalized finding row."""

    finding: Any
    severity: str = "info"
    confidence: str = "likely"
    status: str = "open"
    title: str = ""
    asset: str = ""


def _field(finding: Any, name: str, default: Any = "") -> Any:
    if isinstance(finding, Mapping):
        return finding.get(name, default)
    return getattr(finding, name, default)


def _value(value: Any) -> str:
    return str(getattr(value, "value", value) or "")


def _row(finding: Any, suppression_lookup: Callable[[Any], Any] | None = None) -> FindingRow:
    severity = _value(_field(finding, "severity", "info")).lower() or "info"
    confidence = _value(_field(finding, "confidence", "likely")).lower() or "likely"
    status = _value(_field(finding, "status", "")).lower() or "open"
    if suppression_lookup is not None:
        suppression = suppression_lookup(finding)
        if suppression is not None:
            if isinstance(suppression, str):
                status = suppression
            else:
                accepted = getattr(suppression, "accepted_risk", True)
                status = "accepted-risk" if accepted else "suppressed"
    asset = _value(_field(finding, "host", "") or _field(finding, "asset", "")) or "unknown"
    title = _value(_field(finding, "title", "")) or "(untitled finding)"
    return FindingRow(
        finding=finding,
        severity=severity,
        confidence=confidence,
        status=status,
        title=title,
        asset=asset,
    )


class FindingsScreen(Screen):
    """Severity/confidence/status filters with evidence and false-positive controls."""

    title = "Findings"

    def __init__(
        self,
        findings: Iterable[Any] | None = None,
        *,
        false_positive_service: FalsePositiveService | None = None,
        operator: str = "",
        redactor: Redactor | None = None,
        suppression_lookup: Callable[[Any], Any] | None = None,
    ) -> None:
        super().__init__()
        self._findings = list(findings or [])
        self.false_positive_service = false_positive_service
        self.operator = operator
        self.redactor = redactor or Redactor()
        self.suppression_lookup = suppression_lookup
        self.severity_filter = "all"
        self.confidence_filter = "all"
        self.status_filter = "all"
        self.mode = "list"  # list | evidence
        self.evidence_scroll = 0
        self.rows: list[FindingRow] = []
        self.refresh_rows()

    # ------------------------------------------------------------------ data
    def refresh_rows(self) -> None:
        self.rows = [_row(finding, self.suppression_lookup) for finding in self._findings]
        self.selected = min(self.selected, max(0, len(self.filtered_rows) - 1))

    @property
    def filtered_rows(self) -> list[FindingRow]:
        needle = self.filter_text.strip().lower()
        rows: list[FindingRow] = []
        for row in self.rows:
            if self.severity_filter != "all" and row.severity != self.severity_filter:
                continue
            if self.confidence_filter != "all" and row.confidence != self.confidence_filter:
                continue
            if self.status_filter != "all" and row.status != self.status_filter:
                continue
            if needle and needle not in f"{row.title} {row.asset} {row.severity} {row.status}".lower():
                continue
            rows.append(row)
        return rows

    @property
    def item_count(self) -> int:
        return len(self.filtered_rows)

    @property
    def selected_row(self) -> FindingRow | None:
        rows = self.filtered_rows
        if 0 <= self.selected < len(rows):
            return rows[self.selected]
        return None

    # ------------------------------------------------------------------ actions
    def _cycle(self, attribute: str, values: tuple[str, ...]) -> None:
        current = getattr(self, attribute)
        index = values.index(current) if current in values else 0
        setattr(self, attribute, values[(index + 1) % len(values)])
        self.selected = 0

    def activate(self) -> Action:
        if self.selected_row is None:
            return Action.NONE
        self.mode = "evidence"
        self.evidence_scroll = 0
        return Action.NAVIGATE_FORWARD

    def handle_key(self, key: str) -> Action | None:
        normalized = self.normalize_key(key)
        if self.prompt is None and self.mode == "evidence":
            last = max(0, len(self._evidence_lines()) - 1)
            if normalized in ("j", "\x1b[B"):
                self.evidence_scroll = min(self.evidence_scroll + 1, last)
                return Action.NONE
            if normalized == "k":
                self.evidence_scroll = max(0, self.evidence_scroll - 1)
                return Action.NONE
            if normalized == "g":
                self.evidence_scroll = 0
                return Action.NONE
            if normalized == "G":
                self.evidence_scroll = last
                return Action.NONE
            if normalized in ("\x1b", "\r"):
                self.mode = "list"
                return Action.NAVIGATE_BACK if normalized == "\x1b" else Action.NONE
        if self.prompt is None and self.mode == "list":
            if normalized == "s":
                self._cycle("severity_filter", SEVERITY_FILTERS)
                return Action.NONE
            if normalized == "c":
                self._cycle("confidence_filter", CONFIDENCE_FILTERS)
                return Action.NONE
            if normalized == "t":
                self._cycle("status_filter", STATUS_FILTERS)
                return Action.NONE
            if normalized == "x":
                if self.selected_row is not None:
                    self.start_prompt("fp")
                return Action.NONE
        return super().handle_key(normalized)

    def prompt_line(self) -> str:
        if self.prompt is not None and self.prompt.mode == "fp":
            return "false positive reason: " + self.prompt.text + "_"
        return super().prompt_line()

    def prompt_committed(self, mode: str, text: str) -> None:
        if mode == "fp":
            self._record_false_positive(text)
            return
        super().prompt_committed(mode, text)
        if mode == "filter":
            self.selected = min(self.selected, max(0, len(self.filtered_rows) - 1))

    def _record_false_positive(self, reason: str) -> None:
        reason = reason.strip()
        row = self.selected_row
        if row is None:
            return
        if not reason:
            self.status_message = "a false positive needs a reason"
            return
        if self.false_positive_service is None:
            self.status_message = "no false-positive service configured"
            return
        try:
            self.false_positive_service.mark_false_positive(
                row.finding, reason, operator=self.operator or default_operator()
            )
        except Exception as exc:  # the registry validates; the TUI must survive a rejection
            self.status_message = f"could not record false positive: {exc}"
            return
        self.status_message = f"recorded false positive: {reason}"
        self.refresh_rows()

    # ------------------------------------------------------------------ evidence
    def _evidence_text(self) -> str:
        row = self.selected_row
        if row is None:
            return ""
        return self.redactor.redact_text(str(_field(row.finding, "evidence", "") or ""))

    def _evidence_lines(self) -> list[str]:
        row = self.selected_row
        if row is None:
            return ["(no finding selected)"]
        lines = [
            row.title,
            f"asset: {row.asset}   severity: {row.severity}   confidence: {row.confidence}   "
            f"status: {row.status}",
            "",
            "evidence (redacted):",
        ]
        evidence = self._evidence_text() or "(none recorded)"
        lines.extend(textwrap.wrap(evidence, width=max(20, self.width - 4)) or [""])
        remediation = self.redactor.redact_text(
            str(_field(row.finding, "remediation", "") or "")
        )
        if remediation:
            lines.extend(["", "remediation:"])
            lines.extend(textwrap.wrap(remediation, width=max(20, self.width - 4)))
        return lines

    def export_text(self) -> str:
        """Plain-text export of the current selection (secrets redacted)."""
        row = self.selected_row
        if row is None:
            return ""
        return "\n".join(
            (
                f"title: {row.title}",
                f"asset: {row.asset}",
                f"severity: {row.severity}",
                f"confidence: {row.confidence}",
                f"status: {row.status}",
                f"evidence: {self._evidence_text()}",
            )
        )

    # ------------------------------------------------------------------ render
    def render(self, width: int, height: int) -> list[str]:
        width, height = self.begin_render(width, height)
        if self.help_visible:
            return self.render_help(width, height)
        if self.mode == "evidence":
            return self._render_evidence(width, height)

        rows = self.filtered_rows
        lines = [
            self.title_line(f"Findings ({len(rows)}/{len(self.rows)})", width),
            self.separator(width),
            self.truncate(
                f"severity:{self.severity_filter}  confidence:{self.confidence_filter}  "
                f"status:{self.status_filter}",
                width,
            ),
        ]
        if not rows:
            lines.append("  no findings recorded" if not self.rows else "  no finding matches")
        elif width < TABLE_WIDTH:
            lines.extend(self._render_compact(rows, height))
        else:
            lines.extend(self._render_table(rows, height))

        lines.append(self.prompt_line() or self.status_line())
        return self.fit(lines, width, height)

    def _render_evidence(self, width: int, height: int) -> list[str]:
        lines = [
            self.title_line("Findings / evidence", width),
            self.separator(width),
        ]
        body = self._evidence_lines()
        start = min(self.evidence_scroll, max(0, len(body) - 1))
        visible = max(1, height - 4)
        lines.extend(body[start : start + visible])
        lines.append(self.status_line())
        return self.fit(lines, width, height)

    def _render_compact(self, rows: list[FindingRow], height: int) -> list[str]:
        lines: list[str] = []
        visible_rows = max(1, (height - 4) // 2)
        start, end = self.window(len(rows), visible_rows)
        for index in range(start, end):
            row = rows[index]
            marker = "▸ " if index == self.selected else "  "
            lines.append(marker + f"{row.severity.upper():<8} {row.confidence:<9} {row.title}")
            lines.append(f"    {row.asset}  [{row.status}]")
        return lines

    def _render_table(self, rows: list[FindingRow], height: int) -> list[str]:
        widths = self._column_widths(self.width)
        lines = [
            "  "
            + self.columns(
                ("SEVERITY", "CONFIDENCE", "STATUS", "ASSET", "TITLE"),
                widths,
            )
        ]
        start, end = self.window(len(rows), max(1, height - 5))
        for index in range(start, end):
            row = rows[index]
            marker = "▸ " if index == self.selected else "  "
            lines.append(
                marker
                + self.columns(
                    (
                        row.severity.upper(),
                        row.confidence,
                        row.status,
                        row.asset,
                        row.title,
                    ),
                    widths,
                )
            )
        return lines

    @staticmethod
    def _column_widths(width: int) -> tuple[int, ...]:
        available = max(30, width - 2)
        fixed = (9, 11, 13, 18)  # severity, confidence, status, asset
        gaps = 2 * 4
        title = max(12, available - sum(fixed) - gaps)
        return (9, 11, 13, 18, title)
