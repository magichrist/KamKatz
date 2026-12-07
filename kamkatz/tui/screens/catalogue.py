"""Module/check catalogue: checks, templates, Metasploit and PoC artifacts.

Four tabs (``h``/``l``) over the same kind of row: an identifier plus its
trust/safety label.  Untrusted or unaudited entries are always labelled in
text - never by color alone.  ``Enter`` opens the stored detail, ``e`` produces
an export of the selection through an injected exporter.

Data is read lazily from the shared modules that already own it (the check
registry, the template library, the Metasploit catalogue file and the PoC
store); the screen never runs a check or a module.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ._widgets import joined
from .base import Action, Screen

__all__ = ["TABS", "TAB_LABELS", "CatalogueEntry", "CatalogueScreen"]

TABS: tuple[str, ...] = ("checks", "templates", "metasploit", "poc")
TAB_LABELS: Mapping[str, str] = {
    "checks": "Built-in checks",
    "templates": "Templates",
    "metasploit": "Metasploit candidates",
    "poc": "PoC artifacts",
}
#: Below this width the tab bar collapses to a "tab n/m" line.
TAB_BAR_WIDTH = 60
_DEFAULT_MSF_CATALOGUE = Path(".kamkatz-msf") / "catalogue.json"


@dataclass(frozen=True, slots=True)
class CatalogueEntry:
    """One catalogue row: what it is, and how far it can be trusted."""

    identifier: str
    title: str = ""
    trust: str = "unaudited"
    safety: str = ""
    source: str = ""
    detail: str = ""

    @property
    def trust_label(self) -> str:
        """One-line trust/safety label, always textual."""
        return " · ".join(part for part in (self.trust, self.safety) if part)

    @property
    def is_untrusted(self) -> bool:
        """True when the label says the artifact has not been cleared."""
        label = self.trust_label.lower()
        return any(word in label for word in ("untrusted", "unreviewed", "unaudited", "blocked"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "identifier": self.identifier,
            "title": self.title,
            "trust": self.trust,
            "safety": self.safety,
            "source": self.source,
            "detail": self.detail,
        }

    def to_export_text(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True)


def _coerce_entry(value: Any) -> CatalogueEntry:
    """Accept a CatalogueEntry, a mapping or any object with similar fields."""
    if isinstance(value, CatalogueEntry):
        return value
    if isinstance(value, Mapping):
        identifier = next(
            (str(value[key]) for key in ("identifier", "id", "module_path", "artifact_id", "name")
             if value.get(key)),
            "(unnamed)",
        )
        return CatalogueEntry(
            identifier=identifier,
            title=str(value.get("title") or value.get("name") or ""),
            trust=str(value.get("trust") or value.get("trust_status") or "unaudited"),
            safety=str(value.get("safety") or ""),
            source=str(value.get("source") or value.get("uri") or value.get("path") or ""),
            detail=str(value.get("detail") or value.get("description") or ""),
        )
    identifier = next(
        (
            str(getattr(value, name))
            for name in ("identifier", "id", "module_path", "artifact_id", "name")
            if getattr(value, name, "")
        ),
        "(unnamed)",
    )
    return CatalogueEntry(
        identifier=identifier,
        title=str(getattr(value, "title", "") or getattr(value, "name", "") or ""),
        trust=str(getattr(value, "trust", "unaudited")),
        safety=str(getattr(value, "safety", "")),
        source=str(getattr(value, "source", "") or ""),
        detail=str(getattr(value, "detail", "") or ""),
    )


# --------------------------------------------------------------------- loaders
def _load_checks(screen: CatalogueScreen) -> list[CatalogueEntry]:
    from ...checks.base import available_checks, load_all

    load_all()
    return [
        CatalogueEntry(
            identifier=check_id,
            title="built-in check",
            trust="trusted: built-in",
            safety="audited source",
            source="kamkatz.checks",
            detail="Check registered in the built-in registry shipped with KAMKATZ.",
        )
        for check_id in available_checks()
    ]


def _load_templates(screen: CatalogueScreen) -> list[CatalogueEntry]:
    from ...templates.loader import TemplateConfig, catalogue

    entries: list[CatalogueEntry] = []
    for item in catalogue(TemplateConfig()):
        intrusive = bool(item.get("intrusive"))
        entries.append(
            CatalogueEntry(
                identifier=str(item.get("id") or "(unnamed)"),
                title=str(item.get("name") or ""),
                trust="shipped template",
                safety="intrusive" if intrusive else "non-intrusive",
                source="templates/library",
                detail=json.dumps(item, indent=2, sort_keys=True, default=str),
            )
        )
    return entries


def _load_metasploit(screen: CatalogueScreen) -> list[CatalogueEntry]:
    path = screen.msf_catalogue_path
    if not path.is_file():
        return []
    from ...integrations.metasploit.catalogue import ModuleCatalogue

    catalogue = ModuleCatalogue.load(path)
    entries: list[CatalogueEntry] = []
    for module in catalogue:
        entries.append(
            CatalogueEntry(
                identifier=module.module_path,
                title=module.name,
                trust="unreviewed: external module",
                safety=f"rank {module.rank or 'unknown'}",
                source=str(path),
                detail="\n".join(
                    [
                        f"name: {module.name}",
                        f"type: {module.module_type}",
                        f"rank: {module.rank or 'unknown'}",
                        f"platforms: {joined(module.platforms)}",
                        f"references: {joined(module.references)}",
                        f"description: {module.description}",
                    ]
                ),
            )
        )
    return entries


def _load_poc(screen: CatalogueScreen) -> list[CatalogueEntry]:
    from ...poc.store import DEFAULT_STORE_DIR, PoCStore

    directory = screen.poc_store_dir or Path(DEFAULT_STORE_DIR)
    if not directory.is_dir():
        return []
    store = PoCStore(directory)
    entries: list[CatalogueEntry] = []
    for artifact in store.all():
        entries.append(
            CatalogueEntry(
                identifier=artifact.artifact_id or "(unnamed)",
                title=artifact.kind.value,
                trust=f"trust: {artifact.trust.status.value}",
                safety="sandbox required" if artifact.trust.sandbox_required else "no sandbox",
                source=artifact.source.uri,
                detail=json.dumps(artifact.to_dict(), indent=2, sort_keys=True),
            )
        )
    return entries


_LOADERS: Mapping[str, Callable[[CatalogueScreen], list[CatalogueEntry]]] = {
    "checks": _load_checks,
    "templates": _load_templates,
    "metasploit": _load_metasploit,
    "poc": _load_poc,
}


class CatalogueScreen(Screen):
    """Tabbed catalogue with trust labels, a detail view and export."""

    title = "Catalogue"

    def __init__(
        self,
        sources: Mapping[str, Iterable[Any] | Callable[[], Iterable[Any]]] | None = None,
        *,
        msf_catalogue_path: str | Path | None = None,
        poc_store_dir: str | Path | None = None,
        exporter: Callable[[CatalogueEntry], Any] | None = None,
    ) -> None:
        super().__init__()
        #: Injected tab -> rows (or a zero-argument loader).  Overrides defaults.
        self._sources = dict(sources or {})
        self.msf_catalogue_path = (
            Path(msf_catalogue_path) if msf_catalogue_path is not None else _DEFAULT_MSF_CATALOGUE
        )
        self.poc_store_dir = Path(poc_store_dir) if poc_store_dir is not None else None
        self._exporter = exporter
        self._cache: dict[str, list[CatalogueEntry]] = {}
        self.tab_index = 0
        self.detail: CatalogueEntry | None = None
        self.detail_scroll = 0
        self.last_export: str | None = None
        self.refresh_count = 0

    # ------------------------------------------------------------------ data
    @property
    def tab(self) -> str:
        return TABS[self.tab_index]

    def _load_tab(self, tab: str) -> list[CatalogueEntry]:
        if tab in self._cache:
            return self._cache[tab]
        if tab in self._sources:
            source = self._sources[tab]
            values = source() if callable(source) else source
            entries = [_coerce_entry(value) for value in values]
        else:
            loader = _LOADERS.get(tab)
            try:
                entries = loader(self) if loader is not None else []
            except Exception as exc:  # a broken catalogue must not kill the TUI
                self.status_message = f"could not load {tab}: {exc}"
                entries = []
        self._cache[tab] = entries
        return entries

    @property
    def entries(self) -> list[CatalogueEntry]:
        return self._load_tab(self.tab)

    @property
    def item_count(self) -> int:
        return 0 if self.detail is not None else len(self.entries)

    @property
    def selected_entry(self) -> CatalogueEntry | None:
        entries = self.entries
        if 0 <= self.selected < len(entries):
            return entries[self.selected]
        return None

    def reload(self) -> None:
        """Drop the cached rows of the current tab and read the source again."""
        self.refresh_count += 1
        self._cache.pop(self.tab, None)
        self.status_message = ""
        entries = self._load_tab(self.tab)
        if not self.status_message:
            self.status_message = (
                f"catalogue refreshed ({len(entries)} entries, nothing executed)"
            )

    def switch_tab(self, delta: int) -> None:
        self.tab_index = (self.tab_index + delta) % len(TABS)
        self.selected = 0
        self.detail = None
        self.detail_scroll = 0

    # ------------------------------------------------------------------ actions
    def activate(self) -> Action:
        if self.detail is None and self.selected_entry is not None:
            self.detail = self.selected_entry
            self.detail_scroll = 0
        return Action.NONE

    def export_selected(self) -> str | None:
        """Produce export text for the selection and invoke the exporter seam."""
        entry = self.selected_entry if self.detail is None else self.detail
        if entry is None:
            self.status_message = "nothing to export"
            return None
        text = entry.to_export_text()
        self.last_export = text
        if self._exporter is None:
            self.status_message = f"export ready: {entry.identifier} ({len(text)} bytes)"
            return text
        try:
            result = self._exporter(entry)
        except Exception as exc:  # an exporter failure is reported, not raised
            self.status_message = f"export failed: {exc}"
            return text
        self.status_message = f"exported {entry.identifier}" + (
            f" -> {result}" if result else ""
        )
        return text

    # ------------------------------------------------------------------ keys
    def handle_key(self, key: str) -> Action | None:
        normalized = self.normalize_key(key)
        if self.detail is not None:
            return self._detail_key(normalized)
        if normalized == "h":
            self.switch_tab(-1)
            return Action.NONE
        if normalized == "l":
            self.switch_tab(1)
            return Action.NONE
        action = super().handle_key(key)
        if action is Action.REFRESH:
            self.reload()
        elif action is Action.EXPORT:
            self.export_selected()
        return action

    def _detail_key(self, key: str) -> Action | None:
        if key in ("h", "l"):
            self.switch_tab(-1 if key == "h" else 1)
            return Action.NONE
        if key in ("\x1b", "Esc"):
            self.detail = None
            self.detail_scroll = 0
            return Action.NONE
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
        if key == "e":
            self.export_selected()
            return Action.EXPORT
        return None

    # ------------------------------------------------------------------ render
    def render(self, width: int, height: int) -> list[str]:
        width, height = self.begin_render(width, height)
        if self.help_visible:
            return self.render_help(width, height)
        if self.detail is not None:
            return self._render_detail(width, height)

        entries = self.entries
        lines = [
            self.title_line(f"Catalogue - {TAB_LABELS[self.tab]} ({len(entries)})", width),
            self.separator(width),
            *self._tab_bar(width),
            self.separator(width),
        ]
        if not entries:
            lines.append("  no entries in this catalogue")
            lines.append("  (an empty tab is a valid, honest result)")
        else:
            visible = max(1, height - 5)
            start, end = self.window(len(entries), visible)
            for index in range(start, end):
                entry = entries[index]
                marker = "▸ " if index == self.selected else "  "
                label = entry.trust_label
                lines.append(
                    marker
                    + self.truncate(f"{entry.identifier:<40} [{label}]", max(1, width - 2))
                )
        lines.append(self.prompt_line() or self.status_line())
        return self.fit(lines, width, height)

    def _tab_bar(self, width: int) -> list[str]:
        if width < TAB_BAR_WIDTH:
            return [
                self.truncate(
                    f"tab {self.tab_index + 1}/{len(TABS)}: {TAB_LABELS[self.tab]}"
                    "   (h/l switch)",
                    width,
                )
            ]
        cells = [
            f"[{TAB_LABELS[tab]}]" if index == self.tab_index else f" {TAB_LABELS[tab]} "
            for index, tab in enumerate(TABS)
        ]
        return [self.truncate("".join(cells), width)]

    def _render_detail(self, width: int, height: int) -> list[str]:
        entry = self.detail
        assert entry is not None
        header = [
            self.title_line(f"Catalogue / {entry.identifier}", width),
            self.separator(width),
            self.truncate(f"trust:  {entry.trust_label}", width),
            self.truncate(f"source: {entry.source or self.tab}", width),
            self.truncate(f"title:  {entry.title}", width),
            "",
        ]
        body = entry.detail.splitlines() or ["(no stored detail)"]
        visible = max(1, height - len(header) - 1)
        max_scroll = max(0, len(body) - visible)
        self.detail_scroll = min(self.detail_scroll, max_scroll)
        lines = header + body[self.detail_scroll : self.detail_scroll + visible]
        lines.append(
            self.truncate("j/k scroll   e export   Esc back   ? help", width)
        )
        return self.fit(lines, width, height)

    def status_line(self) -> str:
        base = super().status_line()
        return f"{base}  h/l tabs"
