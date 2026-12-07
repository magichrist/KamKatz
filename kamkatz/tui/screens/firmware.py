"""Firmware analysis workspace: stored analyses of imported artifacts.

Read-only by construction.  Rows are stored analysis documents written by
:mod:`kamkatz.firmware.analysis`; ``render`` only formats documents already
in memory and no key ever starts extraction, emulation or any other tool.
``r`` re-reads the local workspace, which is a filesystem read - not a run.

Each detail shows the input artifact, tool availability, extraction status,
findings and the analysis report, including its recorded limitations.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from ._widgets import joined, kv, short_hash
from .base import Action, Screen

__all__ = ["FirmwareScreen"]

#: The tools the detail view highlights first, in a stable order.
PRIMARY_TOOLS: tuple[str, ...] = ("binwalk", "emba", "firmae", "ghidra")


def _default_workspace() -> Path:
    """The same workspace the firmware CLI and services use."""
    try:
        from ...firmware.artifacts import DEFAULT_WORKSPACE

        return Path(DEFAULT_WORKSPACE)
    except Exception:  # pragma: no cover - the module ships with the package
        return Path(".kamkatz-firmware")


def _as_mapping(value: Any) -> dict[str, Any]:
    if isinstance(value, Mapping):
        return dict(value)
    if value is None:
        return {}
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        try:
            data = to_dict()
        except Exception:
            return {}
        return dict(data) if isinstance(data, Mapping) else {}
    return {}


class FirmwareScreen(Screen):
    """List/detail viewer over stored firmware analysis documents."""

    title = "Firmware workspace"

    def __init__(
        self,
        workspace: str | Path | None = None,
        *,
        documents: Iterable[Mapping[str, Any]] | None = None,
        loader: Callable[[], Iterable[Mapping[str, Any]]] | None = None,
        tools: Mapping[str, bool] | None = None,
    ) -> None:
        super().__init__()
        self.workspace = Path(workspace) if workspace is not None else _default_workspace()
        self._documents = list(documents) if documents is not None else None
        self._loader = loader
        self._tools = dict(tools) if tools is not None else None
        self.documents: list[dict[str, Any]] = []
        self.tools: dict[str, bool] = dict(self._tools or {})
        self.detail: dict[str, Any] | None = None
        self.detail_scroll = 0
        self.refresh_count = 0
        self.reload()

    # ------------------------------------------------------------------ data
    def reload(self) -> None:
        """Re-read the local analysis source; never runs any firmware tool."""
        self.refresh_count += 1
        try:
            if self._documents is not None:
                raw = list(self._documents)
            elif self._loader is not None:
                raw = list(self._loader())
            else:
                raw = self._load_stored()
        except Exception as exc:  # a broken workspace must not kill the TUI
            self.status_message = f"could not read firmware analyses: {exc}"
            raw = []
        documents = []
        for item in raw:
            document = _as_mapping(item)
            if document:
                documents.append(document)
        self.documents = sorted(
            documents, key=lambda document: str(document.get("analysis_id", ""))
        )
        self.selected = min(self.selected, max(0, len(self.documents) - 1))
        if self.detail is not None:
            current = str(self.detail.get("analysis_id", ""))
            self.detail = next(
                (doc for doc in self.documents if str(doc.get("analysis_id", "")) == current),
                None,
            )
        if self._tools is None:
            self.tools = self._live_tools()

    def _load_stored(self) -> list[dict[str, Any]]:
        from ...firmware.analysis import ANALYSES_SUBDIR, load_analysis_document

        directory = self.workspace / ANALYSES_SUBDIR
        if not directory.is_dir():
            return []
        documents = []
        for path in sorted(directory.glob("*.json")):
            document = load_analysis_document(self.workspace, path.stem)
            if document is not None:
                documents.append(document)
        return documents

    def _live_tools(self) -> dict[str, bool]:
        """Current tool availability - a PATH lookup, run on refresh only."""
        try:
            from ...firmware.analysis import tool_availability

            return tool_availability()
        except Exception:
            return {}

    @property
    def item_count(self) -> int:
        return 0 if self.detail is not None else len(self.documents)

    @property
    def selected_document(self) -> dict[str, Any] | None:
        if 0 <= self.selected < len(self.documents):
            return self.documents[self.selected]
        return None

    # ------------------------------------------------------------------ actions
    def activate(self) -> Action:
        if self.detail is None and self.selected_document is not None:
            self.detail = self.selected_document
            self.detail_scroll = 0
        return Action.NONE

    def handle_key(self, key: str) -> Action | None:
        normalized = self.normalize_key(key)
        if self.detail is not None:
            if normalized in ("\x1b", "Esc"):
                self.detail = None
                self.detail_scroll = 0
                return Action.NONE
            if normalized == "j":
                self.detail_scroll += 1
                return Action.NONE
            if normalized == "k":
                self.detail_scroll = max(0, self.detail_scroll - 1)
                return Action.NONE
            if normalized == "g":
                self.detail_scroll = 0
                return Action.NONE
            if normalized == "G":
                self.detail_scroll = 1_000_000
                return Action.NONE
            if normalized == "r":
                self.reload()
                return Action.REFRESH
            return None
        action = super().handle_key(key)
        if action is Action.REFRESH:
            self.reload()
        return action

    # ------------------------------------------------------------------ render
    def render(self, width: int, height: int) -> list[str]:
        width, height = self.begin_render(width, height)
        if self.help_visible:
            return self.render_help(width, height)
        if self.detail is not None:
            return self._render_detail(width, height)

        lines = [
            self.title_line(f"Firmware workspace ({len(self.documents)} analyses)", width),
            self.separator(width),
            self.truncate(self._tools_line(), width),
            self.separator(width),
        ]
        if not self.documents:
            lines.append("  no stored firmware analyses")
            lines.append("  import an artifact and run the firmware pipeline first")
        else:
            visible = max(1, height - 5)
            start, end = self.window(len(self.documents), visible)
            for index in range(start, end):
                document = self.documents[index]
                marker = "▸ " if index == self.selected else "  "
                lines.append(marker + self.truncate(self._row_summary(document), max(1, width - 2)))
                if width >= 80:
                    lines.append("    " + self.truncate(self._row_secondary(document), max(1, width - 4)))
        lines.append(self.prompt_line() or self.status_line())
        return self.fit(lines, width, height)

    def _tools_line(self) -> str:
        if not self.tools:
            return "tools: not probed"
        cells = []
        for name in (*PRIMARY_TOOLS, *sorted(set(self.tools) - set(PRIMARY_TOOLS))):
            if name in self.tools:
                cells.append(f"{name} {'✓' if self.tools[name] else '✗'}")
        return "tools: " + "  ".join(cells)

    def _row_summary(self, document: Mapping[str, Any]) -> str:
        analysis_id = str(document.get("analysis_id") or "(unnamed)")
        artifact = _as_mapping(document.get("artifact"))
        findings = document.get("findings") or []
        highest = _highest_severity(findings)
        vendor = artifact.get("vendor_hint") or ""
        return (
            f"{analysis_id:<28} {vendor or '-':<14} "
            f"findings:{len(findings):<3} highest:{highest}"
        )

    def _row_secondary(self, document: Mapping[str, Any]) -> str:
        artifact = _as_mapping(document.get("artifact"))
        return joined(
            part
            for part in (
                str(artifact.get("source_path") or ""),
                str(artifact.get("architecture") or ""),
                str(document.get("created_at") or ""),
            )
            if part
        )

    def _render_detail(self, width: int, height: int) -> list[str]:
        document = self.detail
        assert document is not None
        header = [
            self.title_line(
                f"Firmware / {document.get('analysis_id') or '(unnamed)'}", width
            ),
            self.separator(width),
        ]
        body = self._detail_lines(document)
        visible = max(1, height - len(header) - 1)
        max_scroll = max(0, len(body) - visible)
        self.detail_scroll = min(self.detail_scroll, max_scroll)
        lines = header + body[self.detail_scroll : self.detail_scroll + visible]
        lines.append(self.truncate("j/k scroll   r refresh   Esc back   ? help", width))
        return self.fit(lines, width, height)

    def _detail_lines(self, document: Mapping[str, Any]) -> list[str]:
        artifact = _as_mapping(document.get("artifact"))
        extraction = _as_mapping(document.get("extraction"))
        rootfs = _as_mapping(document.get("rootfs"))
        findings = [item for item in document.get("findings") or [] if isinstance(item, Mapping)]
        limitations = [str(item) for item in document.get("limitations") or []]

        lines: list[str] = []
        lines.append("[artifact]")
        lines.append(kv("analysis id", document.get("analysis_id", "")))
        lines.append(kv("artifact id", artifact.get("artifact_id", "")))
        lines.append(kv("source path", artifact.get("source_path", "")))
        lines.append(kv("sha256", short_hash(str(artifact.get("sha256", "")))))
        lines.append(kv("file type", artifact.get("file_type", "")))
        lines.append(kv("architecture", artifact.get("architecture", "")))
        lines.append(kv("vendor hint", artifact.get("vendor_hint", "")))
        lines.append(kv("model hint", artifact.get("model_hint", "")))
        lines.append(kv("version hint", artifact.get("version_hint", "")))
        lines.append("")

        lines.append("[tool availability]")
        tools = _as_mapping(document.get("tool_availability")) or self.tools
        if tools:
            for name in (*PRIMARY_TOOLS, *sorted(set(tools) - set(PRIMARY_TOOLS))):
                if name in tools:
                    lines.append(f"  {name:<10} {'✓ available' if tools[name] else '✗ missing'}")
        else:
            lines.append("  not recorded")
        lines.append("")

        lines.append("[extraction]")
        if extraction:
            lines.append(kv("entries", len(extraction.get("entries") or [])))
            lines.append(kv("files extracted", extraction.get("files_extracted", 0)))
            lines.append(kv("truncated", "yes" if extraction.get("truncated") else "no"))
            lines.append(kv("extracted root", extraction.get("extracted_root", "")))
            for error in extraction.get("errors") or []:
                lines.append(kv("error", error))
        else:
            lines.append("  no extraction recorded")
        lines.append(kv("rootfs files", rootfs.get("total_files", "n/a")))
        lines.append(kv("init services", len(rootfs.get("services") or [])))
        lines.append("")

        lines.append(f"[findings] {len(findings)}")
        for finding in findings:
            lines.append(
                "  "
                + self.truncate(
                    f"[{finding.get('severity', 'info')}] {finding.get('title', '')}"
                    f"  ({finding.get('finding_id', '')})",
                    200,
                )
            )
            evidence = str(finding.get("evidence") or "")
            if evidence:
                lines.append("      " + evidence)
        if not findings:
            lines.append("  none recorded")
        lines.append("")

        lines.append("[analysis report]")
        lines.append(kv("profile", document.get("profile", "")))
        lines.append(
            kv(
                "dynamic analysis",
                "performed" if document.get("dynamic_analysis") else "not performed",
            )
        )
        lines.append(kv("created at", document.get("created_at", "")))
        lines.append(kv("limitations", len(limitations)))
        for limitation in limitations:
            lines.append("  - " + limitation)
        return lines


def _highest_severity(findings: Any) -> str:
    order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    highest = ""
    rank = -1
    for finding in findings or []:
        if not isinstance(finding, Mapping):
            continue
        severity = str(finding.get("severity") or "info").lower()
        if order.get(severity, -1) > rank:
            rank = order.get(severity, -1)
            highest = severity
    return highest or "none"
