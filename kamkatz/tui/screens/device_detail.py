"""Device detail screen: identity evidence, capabilities, services, relationships.

The screen consumes an already-collected asset model - a
:class:`kamkatz.recon.models.Asset`, its ``to_dict()`` JSON form, or any
mapping with the same keys.  Nothing here resolves a hostname or opens a
socket; it is a multi-pane viewer over stored reconnaissance data.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from .base import Screen

__all__ = ["DeviceDetailScreen"]

#: Panes shown side by side (wide), stacked (medium) or one at a time (narrow).
PANES: tuple[str, ...] = ("identity", "capabilities", "services", "relationships")

#: Width at which the four panes are rendered as columns.
COLUMN_WIDTH = 110


class DeviceDetailScreen(Screen):
    """Multi-pane view of one asset's stored identity and capability evidence."""

    title = "Device detail"

    def __init__(self, asset: Any | None = None) -> None:
        super().__init__()
        self.asset = asset
        self.set_focus_targets(PANES)

    # ------------------------------------------------------------------ data access
    def _get(self, name: str, default: Any = None) -> Any:
        asset = self.asset
        if asset is None:
            return default
        if isinstance(asset, Mapping):
            return asset.get(name, default)
        return getattr(asset, name, default)

    def _items(self, name: str) -> list[Any]:
        value = self._get(name)
        if value is None:
            return []
        if isinstance(value, (list, tuple)):
            return list(value)
        return [value]

    @property
    def asset_id(self) -> str:
        return self.text_value(self._get("asset_id") or self._get("host")) or "unknown"

    # ------------------------------------------------------------------ panes
    def pane_lines(self, pane: str) -> list[str]:
        """Plain-text lines for one pane (never network-backed)."""
        if pane == "identity":
            return self._identity_lines()
        if pane == "capabilities":
            return self._capability_lines()
        if pane == "services":
            return self._service_lines()
        if pane == "relationships":
            return self._relationship_lines()
        return []

    def _identity_lines(self) -> list[str]:
        role = self.text_value(self._get("role")) or "unknown"
        confidence = self.confidence_value(self._get("confidence"))
        status = self.text_value(self._get("status")) or "unknown"
        lines = [f"role: {role}", f"confidence: {confidence:.2f}", f"status: {status}"]
        lines.extend(self._hypothesis_lines("vendor", self._items("vendor_hypotheses"), self._get("vendor")))
        lines.extend(self._hypothesis_lines("oem", self._items("oem_hypotheses"), self._get("oem")))
        for label, field in (
            ("model", "model"),
            ("firmware", "firmware"),
            ("soc", "soc_family"),
            ("stack", "embedded_stack"),
        ):
            value = self.text_value(self._get(field))
            if value:
                lines.append(f"{label}: {value}")
        for label, field in (("first seen", "first_seen"), ("last seen", "last_seen")):
            value = self._timestamp(self._get(field))
            if value:
                lines.append(f"{label}: {value}")
        return lines

    def _hypothesis_lines(self, label: str, items: Sequence[Any], fallback: Any) -> list[str]:
        entries: list[str] = []
        for item in items:
            if isinstance(item, Mapping):
                name = item.get("name") or item.get("value") or item.get("vendor") or "?"
                confidence = item.get("confidence")
                if confidence is None:
                    entries.append(str(name))
                else:
                    entries.append(f"{name} ({self.confidence_value(confidence):.2f})")
            elif item:
                entries.append(str(item))
        if not entries and fallback:
            entries.append(str(fallback))
        return [f"{label}: " + ", ".join(entries)] if entries else []

    def _capability_lines(self) -> list[str]:
        lines: list[str] = []
        for capability in self._items("capabilities"):
            if isinstance(capability, Mapping):
                kind = capability.get("capability_type") or capability.get("type") or capability.get("name")
                state = capability.get("state", "unknown")
                confidence = capability.get("confidence", 0.0)
                evidence = capability.get("evidence", "")
            else:
                kind = getattr(capability, "capability_type", "?")
                state = getattr(capability, "state", "unknown")
                confidence = getattr(capability, "confidence", 0.0)
                evidence = getattr(capability, "evidence", "")
            line = (
                f"{self.text_value(kind) or '?':<12} {self.text_value(state) or 'unknown':<13} "
                f"{self.confidence_value(confidence):.2f}"
            )
            evidence_text = self.text_value(evidence)
            if evidence_text:
                line += f"  {evidence_text}"
            lines.append(line)
        return lines or ["(no stored capabilities)"]

    def _service_lines(self) -> list[str]:
        lines: list[str] = []
        for service in self._items("services"):
            if isinstance(service, Mapping):
                port = service.get("port", "?")
                protocol = service.get("protocol") or service.get("transport") or "tcp"
                state = service.get("state", "unknown")
                name = service.get("service_name") or service.get("name") or ""
                version = service.get("version") or service.get("product") or ""
                confidence = service.get("confidence", 0.0)
            else:
                port = getattr(service, "port", "?")
                protocol = getattr(service, "protocol", None) or getattr(service, "transport", "tcp")
                state = getattr(service, "state", "unknown")
                name = getattr(service, "service_name", "") or getattr(service, "name", "")
                version = getattr(service, "version", "") or getattr(service, "product", "")
                confidence = getattr(service, "confidence", 0.0)
            detail = " ".join(
                part for part in (self.text_value(name), self.text_value(version)) if part
            )
            line = (
                f"{port}/{self.text_value(protocol) or 'tcp':<5} "
                f"{self.text_value(state) or 'unknown':<13} "
                f"conf {self.confidence_value(confidence):.2f}"
            )
            if detail:
                line += f"  {detail}"
            lines.append(line)
        return lines or ["(no stored services)"]

    def _relationship_lines(self) -> list[str]:
        lines: list[str] = []
        for relationship in self._items("relationships"):
            if isinstance(relationship, Mapping):
                kind = relationship.get("relationship_type") or relationship.get("type") or "unknown"
                target = relationship.get("target_asset_id") or relationship.get("target") or "?"
                confidence = relationship.get("confidence", 0.0)
                evidence = relationship.get("evidence", "")
            else:
                kind = getattr(relationship, "relationship_type", "unknown")
                target = getattr(relationship, "target_asset_id", "?")
                confidence = getattr(relationship, "confidence", 0.0)
                evidence = getattr(relationship, "evidence", "")
            line = (
                f"{self.text_value(kind) or 'unknown'} -> {self.text_value(target) or '?'}  "
                f"conf {self.confidence_value(confidence):.2f}"
            )
            evidence_text = self.text_value(evidence)
            if evidence_text:
                line += f"  {evidence_text}"
            lines.append(line)
        return lines or ["(no stored relationships)"]

    @staticmethod
    def _timestamp(value: Any) -> str:
        if isinstance(value, datetime):
            return value.isoformat(timespec="seconds")
        return str(value) if value else ""

    # ------------------------------------------------------------------ render
    def render(self, width: int, height: int) -> list[str]:
        width, height = self.begin_render(width, height)
        if self.help_visible:
            return self.render_help(width, height)

        if self.single_pane():
            lines = self._render_single(width)
        elif width >= COLUMN_WIDTH:
            lines = self._render_columns(width)
        else:
            lines = self._render_stacked(width)
        lines.append(self.prompt_line() or self.status_line())
        return self.fit(lines, width, height)

    def _pane_block(self, pane: str, width: int) -> list[str]:
        marker = "▸ " if pane == self.focused else "  "
        header = marker + pane.upper()
        body = self.pane_lines(pane)
        return [self.truncate(header, width), self.truncate(self.separator(width), width)] + [
            self.truncate("  " + line, width) for line in body
        ]

    def _render_single(self, width: int) -> list[str]:
        lines = [self.title_line(f"Device {self.asset_id}", width), self.separator(width)]
        lines.append(f"pane: {self.focused}")
        lines.extend("  " + line for line in self.pane_lines(self.focused))
        return lines

    def _render_stacked(self, width: int) -> list[str]:
        lines = [self.title_line(f"Device {self.asset_id}", width), self.separator(width)]
        for pane in PANES:
            marker = "▸ " if pane == self.focused else "  "
            lines.append(marker + pane.upper())
            lines.extend("    " + line for line in self.pane_lines(pane))
        return lines

    def _render_columns(self, width: int) -> list[str]:
        """Two panes per row: four columns at typical widths truncate the evidence."""
        gap = 2
        column_width = max(12, (width - gap) // 2)
        lines = [self.title_line(f"Device {self.asset_id}", width), self.separator(width)]
        for start in range(0, len(PANES), 2):
            blocks = [
                self._pane_block(pane, column_width) for pane in PANES[start : start + 2]
            ]
            depth = max((len(block) for block in blocks), default=0)
            for index in range(depth):
                cells = [block[index] if index < len(block) else "" for block in blocks]
                lines.append((" " * gap).join(self.pad(cell, column_width) for cell in cells).rstrip())
        return lines
