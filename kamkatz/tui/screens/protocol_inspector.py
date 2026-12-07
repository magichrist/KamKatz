"""Protocol inspector: stored ONVIF, RTSP, vendor-API and recorder observations.

The inspector is strictly read-only.  It formats observations that were
already collected and stored (``kamkatz.recon.models.Observation`` objects
or their JSON form); it has no probe, socket or HTTP code path at all, so a
refresh key can never turn into another scan.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from typing import Any, Protocol

from .base import Screen

__all__ = ["SECTIONS", "ObservationsSource", "ProtocolInspectorScreen"]

#: Fixed section order shown by the inspector.
SECTIONS: tuple[str, ...] = (
    "ONVIF services",
    "RTSP streams",
    "Vendor API",
    "Recorder capabilities",
    "Other observations",
)


class ObservationsSource(Protocol):
    """Read-only service that returns stored observations for one asset."""

    def observations(self, asset_id: str) -> Sequence[Any]:
        """Return already-recorded observations; never probes the asset."""
        ...


def _field(observation: Any, name: str, default: Any = None) -> Any:
    if isinstance(observation, Mapping):
        return observation.get(name, default)
    return getattr(observation, name, default)


def _text(value: Any) -> str:
    return str(getattr(value, "value", value) or "")


def _attributes(observation: Any) -> dict[str, Any]:
    value = _field(observation, "attributes", None)
    if value is None:
        value = _field(observation, "request_metadata", None)
    if isinstance(value, Mapping):
        return {str(key): item for key, item in value.items()}
    return {}


def _sections_for(observation: Any) -> list[str]:
    """Classify one stored observation into the inspector's sections."""
    protocol = _text(_field(observation, "protocol", "")).lower()
    source = _text(_field(observation, "source_module", "")).lower()
    keys = " ".join(key.lower() for key in _attributes(observation))
    marker = f"{protocol} {source} {keys}"
    sections: list[str] = []
    if "onvif" in marker:
        sections.append("ONVIF services")
    if "rtsp" in marker or "stream" in marker or "sdp" in marker:
        sections.append("RTSP streams")
    if "vendor" in marker or "api" in marker or "dvrip" in marker or "dahua" in marker:
        sections.append("Vendor API")
    if "recorder" in marker or "channel" in marker or "playback" in marker or "nvr" in marker:
        sections.append("Recorder capabilities")
    return sections or ["Other observations"]


def _format_observation(observation: Any) -> list[str]:
    """Two-part line: identity header plus sorted ``key=value`` attributes."""
    observation_id = _text(_field(observation, "observation_id", "")) or "(no id)"
    protocol = _text(_field(observation, "protocol", "")) or "-"
    source = _text(_field(observation, "source_module", "")) or "-"
    confidence = _field(observation, "confidence", 0.0)
    try:
        confidence_text = f"{float(confidence):.2f}"
    except (TypeError, ValueError):
        confidence_text = "-"
    header = f"{observation_id}  {protocol}  {source}  conf {confidence_text}"
    attributes = _attributes(observation)
    detail = "  ".join(f"{key}={attributes[key]}" for key in sorted(attributes))
    return [header] + ([detail] if detail else [])


class ProtocolInspectorScreen(Screen):
    """Per-asset view of stored protocol surfaces with pane focus and scrolling."""

    title = "Protocol inspector"

    def __init__(
        self,
        asset_id: str = "",
        observations: Iterable[Any] | None = None,
        *,
        source: ObservationsSource | None = None,
    ) -> None:
        super().__init__()
        self.asset_id = str(asset_id)
        if observations is None and source is not None:
            observations = source.observations(self.asset_id)
        self.observations = list(observations or [])
        self._scrolls: dict[str, int] = {section: 0 for section in SECTIONS}
        self._sections: dict[str, list[str]] = {section: [] for section in SECTIONS}
        self._rebuild()

    # ------------------------------------------------------------------ data
    def load(self, observations: Iterable[Any]) -> None:
        """Replace the stored observations shown by the inspector."""
        self.observations = list(observations)
        self._rebuild()

    def _rebuild(self) -> None:
        self._sections = {section: [] for section in SECTIONS}
        for observation in self.observations:
            for section in _sections_for(observation):
                self._sections[section].extend(_format_observation(observation))
        self.set_focus_targets(self._non_empty_sections() or ["ONVIF services"])
        self.selected = self._scrolls.get(self.focused, 0)

    def _non_empty_sections(self) -> list[str]:
        return [section for section in SECTIONS if self._sections.get(section)]

    def section_lines(self, section: str) -> list[str]:
        return list(self._sections.get(section, []))

    @property
    def item_count(self) -> int:
        return len(self.section_lines(self.focused))

    # ------------------------------------------------------------------ movement
    def focus_next(self) -> None:
        super().focus_next()
        self.selected = self._scrolls.get(self.focused, 0)

    def focus_prev(self) -> None:
        super().focus_prev()
        self.selected = self._scrolls.get(self.focused, 0)

    def move_down(self) -> None:
        super().move_down()
        self._scrolls[self.focused] = self.selected

    def move_up(self) -> None:
        super().move_up()
        self._scrolls[self.focused] = self.selected

    def move_top(self) -> None:
        super().move_top()
        self._scrolls[self.focused] = self.selected

    def move_bottom(self) -> None:
        super().move_bottom()
        self._scrolls[self.focused] = self.selected

    # ------------------------------------------------------------------ render
    def render(self, width: int, height: int) -> list[str]:
        width, height = self.begin_render(width, height)
        if self.help_visible:
            return self.render_help(width, height)

        lines = [
            self.title_line(f"Protocol inspector / {self.asset_id or 'asset'}", width),
            self.separator(width),
        ]
        if not self.observations:
            lines.append("  no stored observations for this asset")
        elif self.single_pane():
            lines.extend(self._render_section(self.focused, width, height, expanded=True))
        else:
            for section in SECTIONS:
                expanded = section == self.focused
                lines.extend(self._render_section(section, width, height, expanded=expanded))
        lines.append(self.prompt_line() or self.status_line())
        return self.fit(lines, width, height)

    def _render_section(
        self, section: str, width: int, height: int, *, expanded: bool
    ) -> list[str]:
        body = self.section_lines(section)
        marker = "▸ " if section == self.focused else "  "
        lines = [self.truncate(f"{marker}{section} ({len(body)})", width)]
        if not body:
            if expanded:
                lines.append("    (none stored)")
            return lines
        if not expanded:
            lines.append(self.truncate("    " + body[0], width))
            return lines
        visible = max(1, height - len(SECTIONS) - 4)
        start = min(self._scrolls.get(section, 0), max(0, len(body) - 1))
        for line in body[start : start + visible]:
            lines.append(self.truncate("    " + line, width))
        return lines
