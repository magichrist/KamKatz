"""Small plain-text rendering helpers shared by the workspace screens.

Nothing here touches a terminal or a service: the helpers only format values
that a screen already holds, so rendering stays pure and headlessly testable.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from typing import Any

__all__ = [
    "joined",
    "json_lines",
    "kv",
    "percent",
    "progress_bar",
    "short_hash",
]


def progress_bar(done: int, total: int, width: int = 18) -> str:
    """Unicode progress bar, e.g. ``[██████░░░░░░]``.

    A ``total`` of zero is rendered as an empty bar rather than a division
    error; the count text is the caller's job.
    """
    width = max(1, int(width))
    done = max(0, int(done))
    total = max(0, int(total))
    filled = 0 if total <= 0 else min(width, round(width * min(done, total) / total))
    return "[" + "█" * filled + "░" * (width - filled) + "]"


def percent(done: int, total: int) -> int:
    """Integer percentage clamped to 0..100 (0 when ``total`` is unknown)."""
    if total <= 0:
        return 0
    return max(0, min(100, round(100 * done / total)))


def kv(label: str, value: Any, *, label_width: int = 18) -> str:
    """One ``label: value`` line with a stable label column."""
    text = "" if value is None else str(value)
    return f"{label + ':':<{label_width}} {text}".rstrip()


def short_hash(value: str, length: int = 12) -> str:
    """First ``length`` characters of a digest, for compact display."""
    text = str(value or "")
    return text if len(text) <= length else text[:length]


def joined(value: Any, separator: str = ", ") -> str:
    """Render a list/tuple/set as one line; scalars pass through as text."""
    if value is None:
        return ""
    if isinstance(value, (list, tuple, set, frozenset)):
        return separator.join(str(item) for item in value)
    return str(value)


def json_lines(data: Mapping[str, Any] | Iterable[Any]) -> list[str]:
    """Pretty-printed JSON as plain lines (stable key order for mappings)."""
    payload = dict(data) if isinstance(data, Mapping) else list(data)
    return json.dumps(payload, indent=2, sort_keys=True, default=str).splitlines()
