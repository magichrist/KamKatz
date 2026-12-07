"""Help overlay: the keymap reference, grouped by context and scrollable.

The overlay is a plain :class:`~kamkatz.tui.screens.base.Screen`: it renders
text lines, closes on ``?`` or ``Esc`` and never mutates anything outside its
own scroll position.  ``no_color`` switches to a plain-terminal rendering with
ASCII headings and no ANSI emphasis.
"""

from __future__ import annotations

from .keymap import Keymap
from .screens.base import Action, Screen

__all__ = ["HelpOverlay"]


class HelpOverlay(Screen):
    """Scrollable key-binding reference grouped by context."""

    title = "Help"

    def __init__(
        self,
        keymap: Keymap | None = None,
        *,
        no_color: bool = False,
        context: str | None = None,
    ) -> None:
        super().__init__()
        self.keymap = keymap if keymap is not None else Keymap()
        self.no_color = bool(no_color)
        #: When set, only this context's bindings are shown.
        self.context = context
        self.closed = False

    # ------------------------------------------------------------------ content
    def _contexts(self) -> list[str]:
        if self.context is not None:
            return [self.context]
        return [
            context
            for context in self.keymap.contexts()
            if self.keymap.bindings_for(context)
        ]

    def _entries(self) -> list[tuple[str, str]]:
        """``(kind, text)`` pairs: headings followed by their bindings."""
        entries: list[tuple[str, str]] = []
        for context in self._contexts():
            heading = f"[{context}]" if self.no_color else f"▌ {context}"
            entries.append(("heading", heading))
            for key, action in self.keymap.bindings_for(context).items():
                entries.append(("binding", f"  {key:<12} {self.keymap.describe(action)}"))
            entries.append(("blank", ""))
        return entries

    @property
    def item_count(self) -> int:
        return len(self._entries())

    # ------------------------------------------------------------------ keys
    def handle_key(self, key: str) -> Action | None:
        """Scroll with j/k/g/G; ``?`` or ``Esc`` closes the overlay."""
        if self.closed:
            return Action.NONE
        normalized = self.normalize_key(key)
        if normalized in ("?", "\x1b", "q"):
            self.closed = True
            return Action.NONE
        if normalized in ("j", "Down"):
            self.move_down()
            return Action.NONE
        if normalized in ("k", "Up"):
            self.move_up()
            return Action.NONE
        if normalized == "g":
            self.move_top()
            return Action.NONE
        if normalized == "G":
            self.move_bottom()
            return Action.NONE
        return None

    # ------------------------------------------------------------------ render
    def render(self, width: int, height: int) -> list[str]:
        width, height = self.begin_render(width, height)
        entries = self._entries()
        # title + separator + footer leave the rest of the height for bindings
        visible = max(1, height - 3)
        start, end = self.window(len(entries), visible)

        lines = [self.title_line("Help - key bindings", width), self.separator(width)]
        for kind, text in entries[start:end]:
            clipped = self.truncate(text, width)
            if kind == "heading" and not self.no_color and clipped == text:
                clipped = f"\x1b[1m{clipped}\x1b[0m"
            lines.append(clipped)
        lines.append(self.truncate("j/k scroll   g/G top/bottom   ?/Esc close", width))
        return self.fit(lines, width, height)

    def status_line(self) -> str:
        position = f"{min(self.selected + 1, self.item_count)}/{self.item_count}"
        scope = self.context if self.context is not None else "all contexts"
        return f"help: {scope}  {position}  ?/Esc close"
