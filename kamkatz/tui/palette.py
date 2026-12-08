"""Command palette: search-first navigation over the TUI workspaces.

The palette is a plain state machine, independent of ``curses``: the shell
feeds it key strings and renders :meth:`CommandPalette.lines`.  It lists every
workspace from :mod:`kamkatz.tui.workspaces` plus any extra actions the shell
declares, filtered by a fuzzy substring query.

Keyboard contract (spec 09 section 5):
``:`` opens the palette, printable keys search, ``j``/``k`` or the arrow keys
move, ``Enter`` opens the selected entry, ``Esc`` (or ``q``) closes it.
"""

from __future__ import annotations

from dataclasses import dataclass

from .workspaces import WORKSPACES, Workspace

__all__ = ["CommandPalette", "PaletteEntry", "workspace_entries"]


@dataclass(frozen=True, slots=True)
class PaletteEntry:
    """One selectable palette row."""

    label: str
    target: str
    kind: str = "workspace"  # workspace | action | screen
    hint: str = ""

    def matches(self, needle: str) -> bool:
        needle = needle.strip().casefold()
        if not needle:
            return True
        return needle in f"{self.label} {self.hint} {self.target} {self.kind}".casefold()


def workspace_entries(workspaces: tuple[Workspace, ...] = WORKSPACES) -> list[PaletteEntry]:
    """One palette entry per workspace, numbered like the home menu."""
    entries: list[PaletteEntry] = []
    for index, item in enumerate(workspaces, start=1):
        entries.append(
            PaletteEntry(
                label=f"{index}. {item.title}",
                target=item.primary_screen,
                kind="workspace",
                hint=item.description,
            )
        )
    return entries


class CommandPalette:
    """Filterable list of workspaces and shell actions."""

    def __init__(
        self,
        workspaces: tuple[Workspace, ...] = WORKSPACES,
        extras: list[PaletteEntry] | tuple[PaletteEntry, ...] = (),
    ) -> None:
        self._workspaces = tuple(workspaces)
        self._extras = tuple(extras)
        self.query = ""
        self.selected = 0

    # ------------------------------------------------------------------ entries
    @property
    def all_entries(self) -> list[PaletteEntry]:
        return workspace_entries(self._workspaces) + list(self._extras)

    def entries(self) -> list[PaletteEntry]:
        """Entries matching the current query, in display order."""
        return [entry for entry in self.all_entries if entry.matches(self.query)]

    @property
    def item_count(self) -> int:
        return len(self.entries())

    @property
    def selected_entry(self) -> PaletteEntry | None:
        entries = self.entries()
        if 0 <= self.selected < len(entries):
            return entries[self.selected]
        return None

    # ------------------------------------------------------------------ movement
    def _clamp(self) -> None:
        self.selected = min(max(0, self.selected), max(0, self.item_count - 1))

    def move_down(self) -> None:
        if self.item_count:
            self.selected = (self.selected + 1) % self.item_count

    def move_up(self) -> None:
        if self.item_count:
            self.selected = (self.selected - 1) % self.item_count

    def type_text(self, text: str) -> None:
        self.query += text
        self.selected = 0

    def backspace(self) -> None:
        self.query = self.query[:-1]
        self._clamp()

    def reset(self) -> None:
        self.query = ""
        self.selected = 0

    # ------------------------------------------------------------------ keys
    def handle_key(self, key: str) -> PaletteEntry | None:
        """Handle one key.

        Returns the chosen entry on ``Enter``, otherwise ``None``.  ``Esc``
        clears the query and reports ``None``; the caller closes the palette.
        """
        if key in ("j", "Down", "\x1b[B"):
            self.move_down()
        elif key in ("k", "Up", "\x1b[A"):
            self.move_up()
        elif key in ("\x7f", "Backspace", "\x08"):
            self.backspace()
        elif key in ("\r", "Enter", "\n"):
            return self.selected_entry
        elif key in ("\x1b", "Esc"):
            self.reset()
        elif len(key) == 1 and key.isprintable():
            self.type_text(key)
        return None

    # ------------------------------------------------------------------ render
    def lines(self, width: int, limit: int | None = None) -> list[str]:
        """Plain-text palette rows, truncated to ``width``."""
        from .screens.base import Screen

        entries = self.entries()
        rows = [
            Screen.truncate(f"KAMKATZ / command palette  {len(entries)} match(es)", width),
            Screen.truncate(f"> {self.query}_", width),
            Screen.separator(width),
        ]
        if limit is not None and len(entries) > limit and limit > 0:
            offset = min(max(0, self.selected - limit // 2), len(entries) - limit)
            shown = entries[offset : offset + limit]
        else:
            offset = 0
            shown = entries if limit is None else entries[: max(0, limit)]
        if not shown:
            rows.append(Screen.truncate("  no matching workspace or action", width))
        for index, entry in enumerate(shown):
            marker = "▸ " if index + offset == self.selected else "  "
            hint = f"  - {entry.hint}" if entry.hint else ""
            rows.append(Screen.truncate(f"{marker}{entry.label}{hint}", width))
        return rows
