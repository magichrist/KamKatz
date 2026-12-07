"""Traffic workspace: conversations, protocols, streams and findings.

Read-only by construction.  The screen renders an already-computed
``TrafficReport`` (or whatever an injected loader returns); ``r`` re-reads the
loader explicitly, and ``render`` never re-analyzes the capture - it only
formats cached rows.  ``Enter`` opens the packet references stored with the
selected row, ``/`` filters the focused pane and ``h``/``l`` (or Tab) move
between panes.

Every row accessor is duck-typed, so the screen accepts the typed report
models and their ``to_dict()`` mapping forms alike.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any

from .base import Action, Screen

__all__ = ["PANES", "TrafficScreen"]

#: The report panes, in display order.
PANES: tuple[str, ...] = ("conversations", "protocols", "streams", "findings")

#: Report attribute backing each pane.
_PANE_ATTRS: dict[str, str] = {
    "conversations": "flows",
    "protocols": "observations",
    "streams": "streams",
    "findings": "findings",
}

#: Packet-reference cap in the detail view; the rest is summarized.
_MAX_REFS = 200


def _field(record: Any, name: str, default: Any = "") -> Any:
    if record is None:
        return default
    if isinstance(record, Mapping):
        return record.get(name, default)
    return getattr(record, name, default)


def _text(value: Any) -> str:
    value = getattr(value, "value", value)
    return "" if value is None else str(value)


def _endpoint_text(value: Any) -> str:
    if isinstance(value, Mapping):
        address = value.get("address", "?")
        port = value.get("port", 0) or 0
    else:
        address = getattr(value, "address", "?")
        port = getattr(value, "port", 0) or 0
    try:
        port = int(port)
    except (TypeError, ValueError):
        port = 0
    return f"{address}:{port}" if port else str(address)


def _flow_label(flow: Any) -> str:
    key = _field(flow, "key", None)
    if key is None:
        key = _field(flow, "flow", None)
    if key is None:
        return str(_field(flow, "label", "") or "flow")
    if isinstance(key, str):
        return key
    label = getattr(key, "label", "")
    if label:
        return str(label)
    endpoint_a = _field(key, "endpoint_a", None)
    endpoint_b = _field(key, "endpoint_b", None)
    if endpoint_a is None or endpoint_b is None:
        return str(key)
    protocol = _text(_field(key, "protocol_name", "") or _field(key, "protocol", ""))
    return f"{_endpoint_text(endpoint_a)} <-> {_endpoint_text(endpoint_b)} {protocol}".strip()


class TrafficScreen(Screen):
    """Four read-only panes over one cached traffic report."""

    title = "Traffic analysis"

    def __init__(
        self,
        report: Any | None = None,
        *,
        loader: Callable[[], Any] | None = None,
    ) -> None:
        super().__init__()
        self.report = report
        self._loader = loader
        self.detail: Any | None = None
        self.detail_scroll = 0
        self.refresh_count = 0
        self.set_focus_targets(PANES)
        if self.report is None and self._loader is not None:
            self.reload()

    # ------------------------------------------------------------------ data
    def reload(self) -> None:
        """Re-run the injected loader once; analysis itself stays elsewhere."""
        self.refresh_count += 1
        if self._loader is None:
            self.status_message = "no report loader attached"
            return
        try:
            self.report = self._loader()
        except Exception as exc:  # a broken loader must not kill the TUI
            self.status_message = f"could not load traffic report: {exc}"
            return
        self.status_message = f"report reloaded: {self._total_packets()} packet(s)"
        self._clamp()

    def _items(self, pane: str) -> list[Any]:
        report = self.report
        if report is None:
            return []
        name = _PANE_ATTRS[pane]
        value = (
            report.get(name, ()) if isinstance(report, Mapping) else getattr(report, name, ())
        )
        return list(value or ())

    def _total_packets(self) -> int:
        try:
            return int(_field(self.report, "packets", 0) or 0)
        except (TypeError, ValueError):
            return 0

    @staticmethod
    def row_text(pane: str, item: Any) -> str:
        """One-line summary for a pane row (never triggers analysis)."""
        if pane == "conversations":
            return (
                f"{_flow_label(item)}  pkts:{_field(item, 'packet_count', _field(item, 'packets', 0))} "
                f"bytes:{_field(item, 'byte_count', _field(item, 'bytes', 0))}"
            )
        if pane == "protocols":
            refs = _field(item, "packet_refs", ()) or ()
            return (
                f"{_text(_field(item, 'protocol', '?')):<8} "
                f"{_text(_field(item, 'confidence', '')):<9} "
                f"{_field(item, 'parser_id', '')}  "
                f"{_field(item, 'summary', '')}  frames:{len(refs)}"
            )
        if pane == "streams":
            return (
                f"{_field(item, 'stream_id', '?')} "
                f"{_endpoint_text(_field(item, 'source', ''))} -> "
                f"{_endpoint_text(_field(item, 'destination', ''))} "
                f"{_field(item, 'codec', '') or '-'} "
                f"pt:{_field(item, 'payload_type', '-')} "
                f"pkts:{_field(item, 'packets', 0)} gaps:{_field(item, 'sequence_gaps', 0)} "
                f"{_text(_field(item, 'reconstruction', ''))}"
            )
        evidence = _field(item, "evidence", ()) or ()
        return (
            f"[{_text(_field(item, 'category', ''))}] "
            f"{_text(_field(item, 'confidence', '')):<9} "
            f"{_field(item, 'title', '')}  asset:{_field(item, 'asset', '') or '?'} "
            f"frames:{len(evidence)}"
        )

    def _visible(self, pane: str) -> list[Any]:
        items = self._items(pane)
        needle = self.filter_text.strip().lower()
        if not needle:
            return items
        return [item for item in items if needle in self.row_text(pane, item).lower()]

    @property
    def pane_counts(self) -> dict[str, int]:
        return {pane: len(self._items(pane)) for pane in PANES}

    @property
    def item_count(self) -> int:
        if self.detail is not None:
            return 0
        return len(self._visible(self.focused))

    @property
    def selected_item(self) -> Any | None:
        rows = self._visible(self.focused)
        if 0 <= self.selected < len(rows):
            return rows[self.selected]
        return None

    def _clamp(self) -> None:
        self.selected = min(max(0, self.selected), max(0, len(self._visible(self.focused)) - 1))

    # ------------------------------------------------------------------ actions
    def activate(self) -> Action:
        item = self.selected_item
        if item is None:
            self.status_message = "nothing selected"
            return Action.NONE
        self.detail = item
        self.detail_scroll = 0
        return Action.NAVIGATE_FORWARD

    def packet_refs(self, pane: str, item: Any) -> list[Any]:
        """Packet references stored with one row; read-only extraction."""
        if pane == "findings":
            return list(_field(item, "evidence", ()) or ())
        if pane == "conversations":
            refs = []
            for name in ("first_packet", "last_packet"):
                ref = _field(item, name, None)
                if ref is not None:
                    refs.append(ref)
            return refs
        return list(_field(item, "packet_refs", ()) or ())

    def handle_key(self, key: str) -> Action | None:
        normalized = self.normalize_key(key)
        if self.detail is not None:
            return self._detail_key(normalized)
        action = super().handle_key(normalized)
        if action is Action.REFRESH:
            self.reload()
        return action

    def _detail_key(self, key: str) -> Action | None:
        if key in ("\x1b", "Esc"):
            self.detail = None
            self.detail_scroll = 0
            return Action.NAVIGATE_BACK
        if key == "j":
            self.detail_scroll += 1
            return Action.NONE
        if key == "k":
            self.detail_scroll = max(0, self.detail_scroll - 1)
            return Action.NONE
        if key == "g":
            self.detail_scroll = 0
            return Action.NONE
        if key == "G":
            self.detail_scroll = 1_000_000
            return Action.NONE
        return None

    def prompt_committed(self, mode: str, text: str) -> None:
        super().prompt_committed(mode, text)
        if mode == "filter":
            self._clamp()

    # ------------------------------------------------------------------ render
    def render_pane(self, pane: str, width: int, height: int) -> list[str]:
        """Body lines for one pane, bounded to ``height`` rows."""
        rows = self._visible(pane)
        lines = [self.truncate(f"{pane.upper()} ({len(rows)})", width)]
        visible = max(1, height - len(lines))
        if pane == self.focused:
            start, end = self.window(len(rows), visible)
        else:
            start, end = 0, min(len(rows), visible)
        for index in range(start, end):
            marker = "▸ " if pane == self.focused and index == self.selected else "  "
            lines.append(marker + self.truncate(self.row_text(pane, rows[index]), max(1, width - 2)))
        return self.fit(lines, width, height)

    def render(self, width: int, height: int) -> list[str]:
        width, height = self.begin_render(width, height)
        if self.help_visible:
            return self.render_help(width, height)
        if self.detail is not None:
            return self._render_detail(width, height)

        lines = [
            self.title_line("Traffic - capture analysis (read-only)", width),
            self.separator(width),
            self.truncate(self._pane_bar(), width),
            self.separator(width),
        ]
        if self.report is None:
            lines.append("  no traffic report loaded")
            lines.append("  run `kamkatz traffic` on a capture or inject a report")
        else:
            lines.extend(self.render_pane(self.focused, width, max(1, height - len(lines) - 1)))
        lines.append(self.prompt_line() or self.status_line())
        return self.fit(lines, width, height)

    def _pane_bar(self) -> str:
        counts = self.pane_counts
        cells = [
            f"[{pane}:{counts[pane]}]" if pane == self.focused else f" {pane}:{counts[pane]} "
            for pane in PANES
        ]
        text = "".join(cells)
        if len(text) > self.width:
            return f"pane {PANES.index(self.focused) + 1}/{len(PANES)}: {self.focused}"
        return text

    def _render_detail(self, width: int, height: int) -> list[str]:
        item = self.detail
        header = [
            self.title_line(f"Traffic / {self.focused}", width),
            self.separator(width),
        ]
        body = self._detail_lines(item)
        visible = max(1, height - len(header) - 1)
        max_scroll = max(0, len(body) - visible)
        self.detail_scroll = min(self.detail_scroll, max_scroll)
        lines = header + body[self.detail_scroll : self.detail_scroll + visible]
        lines.append(self.truncate("j/k scroll   Esc back   ? help", width))
        return self.fit(lines, width, height)

    def _detail_lines(self, item: Any) -> list[str]:
        if item is None:
            return ["(no row selected)"]
        lines = [
            f"pane: {self.focused}",
            f"row:  {self.row_text(self.focused, item)}",
            "",
        ]
        summary = (
            _field(item, "summary", "")
            or _field(item, "title", "")
            or _field(item, "description", "")
        )
        if summary:
            lines.extend([str(summary), ""])
        refs = self.packet_refs(self.focused, item)
        lines.append(f"packet references ({len(refs)}):")
        if not refs:
            lines.append("  (no packet references recorded)")
        for ref in refs[:_MAX_REFS]:
            lines.append(
                f"  frame {_field(ref, 'index', '?')}  t={_field(ref, 'timestamp', '')}"
            )
        if len(refs) > _MAX_REFS:
            lines.append(f"  ... {len(refs) - _MAX_REFS} more")
        return lines

    def status_line(self) -> str:
        base = super().status_line()
        return f"{base}  h/l panes  Enter packet refs  / filter  r reload"
