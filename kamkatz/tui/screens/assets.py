"""Asset inventory screen.

Rows come from the stored inventory/history layer
(:class:`kamkatz.storage.asset_history.AssetHistory`) or from an explicit
iterable of :class:`AssetRow`.  The screen never scans: pressing ``r`` only
re-reads the local history document, and the asset table is derived from
already-recorded snapshots.
"""

from __future__ import annotations

import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from ...storage.asset_history import AssetHistory, AssetSnapshot
from .base import Action, Screen

__all__ = ["AssetRow", "AssetsScreen", "rows_from_history"]

#: Width at which the six-column table replaces the compact two-line rows.
TABLE_WIDTH = 100


@dataclass(frozen=True, slots=True)
class AssetRow:
    """One row of the asset inventory table."""

    asset_id: str
    host: str = ""
    role: str = "unknown"
    identity_candidate: str = ""
    confidence: float = 0.0
    key_services: str = ""
    last_seen: str = ""


def _last_seen(timestamp: float) -> str:
    """UTC timestamp for a snapshot, independent of the operator's timezone."""
    return time.strftime("%Y-%m-%d %H:%M", time.gmtime(float(timestamp)))


def _identity_candidate(identity: Mapping[str, Any]) -> str:
    vendor = str(identity.get("vendor") or "").strip()
    model = str(identity.get("model") or "").strip()
    candidate = " ".join(part for part in (vendor, model) if part)
    if candidate:
        return candidate
    for fallback in ("serial", "mac", "ip"):
        value = str(identity.get(fallback) or "").strip()
        if value:
            return value
    return "unknown"


def _key_services(snapshot: AssetSnapshot, limit: int = 4) -> str:
    pairs = [f"{item.get('port')}/{item.get('protocol')}" for item in snapshot.services]
    shown = ", ".join(pairs[:limit])
    if len(pairs) > limit:
        shown += f" +{len(pairs) - limit}"
    return shown


def rows_from_history(history: AssetHistory) -> list[AssetRow]:
    """Latest known state of every asset recorded in ``history``."""
    rows: list[AssetRow] = []
    for asset_id in history.assets():
        timeline = history.timeline(asset_id)
        if not timeline:
            continue
        latest = timeline[-1]
        identity = latest.identity
        role = str(identity.get("role") or identity.get("device_type") or "unknown")
        if latest.is_retired:
            role = "retired"
        rows.append(
            AssetRow(
                asset_id=asset_id,
                host=str(identity.get("ip") or identity.get("host") or asset_id),
                role=role,
                identity_candidate=_identity_candidate(identity),
                confidence=Screen.confidence_value(identity.get("confidence")),
                key_services=_key_services(latest),
                last_seen=_last_seen(latest.timestamp),
            )
        )
    return sorted(rows, key=lambda row: row.asset_id)


def _coerce_row(row: Any) -> AssetRow:
    if isinstance(row, AssetRow):
        return row
    if isinstance(row, Mapping):
        known = set(AssetRow.__dataclass_fields__)
        return AssetRow(**{key: value for key, value in row.items() if key in known})
    return AssetRow(
        asset_id=str(getattr(row, "asset_id", "")),
        host=str(getattr(row, "host", "")),
        role=str(getattr(row, "role", "unknown")),
        identity_candidate=str(getattr(row, "identity_candidate", "")),
        confidence=Screen.confidence_value(getattr(row, "confidence", 0.0)),
        key_services=str(getattr(row, "key_services", "")),
        last_seen=str(getattr(row, "last_seen", "")),
    )


class AssetsScreen(Screen):
    """Asset table with role, identity candidate, confidence and services."""

    title = "Assets"

    def __init__(self, inventory: AssetHistory | Iterable[Any] | None = None) -> None:
        super().__init__()
        if inventory is None or isinstance(inventory, AssetHistory):
            self._inventory: AssetHistory | list[Any] | None = inventory
        else:
            # Materialize once so repeated local refreshes see the same rows.
            self._inventory = list(inventory)
        self.rows: list[AssetRow] = []
        self.reload()

    # ------------------------------------------------------------------ data
    def reload(self) -> None:
        """Re-read the local inventory source (never runs discovery)."""
        inventory = self._inventory
        if isinstance(inventory, AssetHistory):
            if inventory.path is not None and inventory.path.is_file():
                try:
                    inventory.load()
                except (OSError, ValueError) as exc:
                    # A corrupt history must not take the TUI down; keep the
                    # rows we already have and surface the problem.
                    self.status_message = f"could not reload inventory: {exc}"
                    return
            self.rows = rows_from_history(inventory)
        elif inventory is None:
            self.rows = []
        else:
            self.rows = sorted((_coerce_row(row) for row in inventory), key=lambda row: row.asset_id)
        self._clamp_selection()

    def _clamp_selection(self) -> None:
        self.selected = min(self.selected, max(0, len(self.filtered_rows) - 1))

    def prompt_committed(self, mode: str, text: str) -> None:
        super().prompt_committed(mode, text)
        if mode == "filter":
            self._clamp_selection()

    @property
    def filtered_rows(self) -> list[AssetRow]:
        needle = self.filter_text.strip().lower()
        if not needle:
            return list(self.rows)
        return [
            row
            for row in self.rows
            if needle
            in " ".join((row.asset_id, row.host, row.role, row.identity_candidate)).lower()
        ]

    @property
    def item_count(self) -> int:
        return len(self.filtered_rows)

    @property
    def selected_row(self) -> AssetRow | None:
        rows = self.filtered_rows
        if 0 <= self.selected < len(rows):
            return rows[self.selected]
        return None

    # ------------------------------------------------------------------ keys
    def activate(self) -> Action:
        return Action.NAVIGATE_FORWARD if self.selected_row is not None else Action.NONE

    def handle_key(self, key: str) -> Action | None:
        action = super().handle_key(key)
        if action is Action.REFRESH:
            self.reload()
        return action

    # ------------------------------------------------------------------ render
    def render(self, width: int, height: int) -> list[str]:
        width, height = self.begin_render(width, height)
        if self.help_visible:
            return self.render_help(width, height)

        rows = self.filtered_rows
        lines = [
            self.title_line(f"Assets ({len(rows)}/{len(self.rows)})", width),
            self.separator(width),
        ]
        if not rows:
            lines.append("  no assets recorded" if not self.rows else "  no asset matches the filter")
        elif width < TABLE_WIDTH:
            lines.extend(self._render_compact(rows, height))
        else:
            lines.extend(self._render_table(rows, height))

        lines.append(self.prompt_line() or self.status_line())
        return self.fit(lines, width, height)

    def _visible_rows(self, count: int, height: int) -> tuple[int, int]:
        # two lines per row in compact mode, one in table mode
        visible = max(1, height - 5)
        return self.window(count, visible)

    def _render_compact(self, rows: list[AssetRow], height: int) -> list[str]:
        lines: list[str] = []
        visible_rows = max(1, (height - 4) // 3)
        start, end = self.window(len(rows), visible_rows)
        for index in range(start, end):
            row = rows[index]
            marker = "▸ " if index == self.selected else "  "
            lines.append(marker + f"{row.asset_id}  [{row.role}]  conf {row.confidence:.2f}")
            lines.append("    " + (row.identity_candidate or "identity unknown"))
            detail = "  ".join(part for part in (row.key_services, row.last_seen) if part)
            if detail:
                lines.append("    " + detail)
        return lines

    def _render_table(self, rows: list[AssetRow], height: int) -> list[str]:
        widths = self._column_widths(self.width)
        lines = ["  " + self.columns(
            ("ASSET ID", "ROLE", "IDENTITY", "CONF", "SERVICES", "LAST SEEN"), widths
        )]
        start, end = self._visible_rows(len(rows), height)
        for index in range(start, end):
            row = rows[index]
            marker = "▸ " if index == self.selected else "  "
            lines.append(
                marker
                + self.columns(
                    (
                        row.asset_id,
                        row.role,
                        row.identity_candidate,
                        f"{row.confidence:.2f}",
                        row.key_services,
                        row.last_seen,
                    ),
                    widths,
                )
            )
        return lines

    @staticmethod
    def _column_widths(width: int) -> tuple[int, ...]:
        available = max(20, width - 2)  # selection marker
        fixed = (18, 9, 5, 16, 16)  # asset id, role, conf, services, last seen
        gaps = 2 * 5
        identity = max(10, available - sum(fixed) - gaps)
        return (18, 9, identity, 5, 16, 16)
