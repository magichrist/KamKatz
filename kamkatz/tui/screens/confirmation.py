"""Review/confirmation screen for destructive or state-changing actions.

Spec 09 section 5 requires that any destructive or state-changing action show
a review screen with the **target**, the **operation**, the **scope** and the
**expected impact** before it is confirmed.  A screen never performs such an
action directly: it fills a :class:`ConfirmationRequest`, returns
:data:`~kamkatz.tui.screens.base.Action.CONFIRM`, and the shell renders this
screen.  Only an explicit ``y``/``Enter`` runs ``on_confirm``; ``n``/``Esc``/
``q`` runs ``on_cancel`` and changes nothing.

The screen is keyboard-only and pure: it renders the request and records a
decision.  The callback is executed by the shell (or by :meth:`resolve` when a
caller drives it headlessly).
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ._widgets import kv
from .base import Action, Screen

__all__ = ["ConfirmationRequest", "ConfirmationScreen"]


@dataclass(slots=True)
class ConfirmationRequest:
    """What is about to happen, and how to do it once the operator agrees."""

    target: str
    operation: str
    scope: str
    impact: str
    details: tuple[str, ...] = ()
    on_confirm: Callable[[], Any] | None = None
    on_cancel: Callable[[], Any] | None = None
    #: Filled by :meth:`ConfirmationScreen.resolve`.
    result: Any = field(default=None, init=False, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "operation": self.operation,
            "scope": self.scope,
            "impact": self.impact,
            "details": list(self.details),
        }


class ConfirmationScreen(Screen):
    """Review one :class:`ConfirmationRequest` and record a decision."""

    title = "Confirm action"

    def __init__(self, request: ConfirmationRequest) -> None:
        super().__init__()
        self.request = request
        self.decision: bool | None = None
        self.detail_scroll = 0

    # ------------------------------------------------------------------ decision
    @property
    def decided(self) -> bool:
        return self.decision is not None

    def resolve(self) -> Any:
        """Run the callback for the recorded decision; returns its result."""
        if self.decision is None:
            return None
        if self.decision:
            if self.request.on_confirm is not None:
                self.request.result = self.request.on_confirm()
            return self.request.result
        if self.request.on_cancel is not None:
            self.request.on_cancel()
        return None

    # ------------------------------------------------------------------ keys
    def handle_key(self, key: str) -> Action | None:
        normalized = self.normalize_key(key)
        if normalized in ("y", "Y", "\r", "Enter"):
            self.decision = True
            return Action.NONE
        if normalized in ("n", "N", "\x1b", "Esc", "q"):
            self.decision = False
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
        return None

    # ------------------------------------------------------------------ render
    def review_lines(self) -> list[str]:
        request = self.request
        lines = [
            kv("operation", request.operation),
            kv("target", request.target or "(none)"),
            kv("scope", request.scope or "(not stated)"),
            kv("impact", request.impact or "(not stated)"),
        ]
        if request.details:
            lines.append("")
            lines.append("[details]")
            lines.extend(f"  {detail}" for detail in request.details)
        return lines

    def render(self, width: int, height: int) -> list[str]:
        width, height = self.begin_render(width, height)
        header = [
            self.title_line("Review before confirming", width),
            self.separator(width),
        ]
        body = self.review_lines()
        visible = max(1, height - len(header) - 3)
        max_scroll = max(0, len(body) - visible)
        self.detail_scroll = min(self.detail_scroll, max_scroll)
        lines = header + body[self.detail_scroll : self.detail_scroll + visible]
        lines.append(self.separator(width))
        if self.decision is None:
            footer = "y / Enter confirm    n / Esc cancel    j/k scroll"
        elif self.decision:
            footer = "confirmed - the action is being applied"
        else:
            footer = "cancelled - nothing changed"
        lines.append(self.truncate(footer, width))
        return self.fit(lines, width, height)

    def status_line(self) -> str:
        state = "pending" if self.decision is None else ("confirmed" if self.decision else "cancelled")
        return f"confirm: {state}  {self.request.operation} -> {self.request.target}"
