"""Canonical TUI workspace set (spec 09-cli-tui-ux section 4).

The TUI is one terminal interface over the shared application services, not a
second application layer.  This module is the single source of truth for the
ten workspaces the shell exposes and for which registered screens belong to
each one.  It is pure data - importing it touches no terminal, no network and
no filesystem - so the home menu, the command palette and the tests all read
the same definition.

A workspace groups one or more screens.  ``primary_screen`` is what the home
menu and palette open; the remaining screens stay reachable through the
palette (and through ``Esc`` back to the workspace list).
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = [
    "WORKSPACES",
    "Workspace",
    "workspace",
    "workspace_ids",
    "workspace_screen_names",
]


@dataclass(frozen=True, slots=True)
class Workspace:
    """One consolidated workspace: a title plus the screens that serve it."""

    workspace_id: str
    title: str
    description: str
    primary_screen: str
    screens: tuple[str, ...]

    def __post_init__(self) -> None:
        if not self.screens:
            raise ValueError(f"workspace {self.workspace_id!r} has no screens")
        if self.primary_screen not in self.screens:
            raise ValueError(
                f"workspace {self.workspace_id!r}: primary screen "
                f"{self.primary_screen!r} is not in {self.screens!r}"
            )

    @property
    def number(self) -> int:
        """1-based position in the canonical workspace list (0 when custom)."""
        try:
            return WORKSPACES.index(self) + 1
        except ValueError:
            return 0

    @property
    def shortcut(self) -> str:
        """Single-key shortcut: 1-9 then 0 for the tenth workspace."""
        number = self.number
        if number <= 0:
            return ""
        return str(number) if number < 10 else "0"

    def matches(self, needle: str) -> bool:
        """True when ``needle`` appears in the workspace's searchable text."""
        needle = needle.strip().casefold()
        if not needle:
            return True
        haystack = " ".join(
            (self.workspace_id, self.title, self.description, *self.screens)
        ).casefold()
        return needle in haystack


#: The ten workspaces of spec section 4, in display order.
WORKSPACES: tuple[Workspace, ...] = (
    Workspace(
        workspace_id="dashboard",
        title="Dashboard",
        description="Engagement overview: assets, runs, findings and jobs",
        primary_screen="dashboard",
        screens=("dashboard",),
    ),
    Workspace(
        workspace_id="assets",
        title="Assets & topology",
        description="Inventory, device detail, relationships and protocol surfaces",
        primary_screen="assets",
        screens=("assets", "device-detail", "protocol-inspector"),
    ),
    Workspace(
        workspace_id="runs",
        title="Discovery & assessment",
        description="Run progress, cancellation and the scope/plan editor",
        primary_screen="run-monitor",
        screens=("run-monitor", "scope-editor"),
    ),
    Workspace(
        workspace_id="vendors",
        title="Vendor / OEM intelligence",
        description="Vendor profiles, OEM hypotheses and identity evidence",
        primary_screen="vendor-intel",
        screens=("vendor-intel",),
    ),
    Workspace(
        workspace_id="findings",
        title="Vulnerability findings",
        description="Findings with evidence, filters and false-positive triage",
        primary_screen="findings",
        screens=("findings",),
    ),
    Workspace(
        workspace_id="camera",
        title="Camera & media",
        description="Stream profiles, live view, playback sessions and hardware controls",
        primary_screen="live-view",
        screens=("live-view", "hardware"),
    ),
    Workspace(
        workspace_id="traffic",
        title="Traffic capture & analysis",
        description="Capture jobs, protocol analysis and the replay lab",
        primary_screen="capture",
        screens=("capture", "traffic", "replay-lab"),
    ),
    Workspace(
        workspace_id="firmware",
        title="Firmware analysis",
        description="Stored firmware analyses, inventory, findings and limitations",
        primary_screen="firmware",
        screens=("firmware",),
    ),
    Workspace(
        workspace_id="evidence",
        title="Evidence & reports",
        description="Run records, report previews, exports and diffs",
        primary_screen="reports",
        screens=("reports",),
    ),
    Workspace(
        workspace_id="integrations",
        title="Integrations, doctor & jobs",
        description="Tool availability, module catalogue and job control",
        primary_screen="integrations",
        screens=("integrations", "catalogue"),
    ),
)


def workspace(workspace_id: str) -> Workspace | None:
    """Look a workspace up by id, title or one of its screens."""
    needle = str(workspace_id).strip().casefold()
    for item in WORKSPACES:
        if needle in {item.workspace_id.casefold(), item.title.casefold()}:
            return item
        if needle in {screen.casefold() for screen in item.screens}:
            return item
    return None


def workspace_ids() -> tuple[str, ...]:
    """Every workspace id, in display order."""
    return tuple(item.workspace_id for item in WORKSPACES)


def workspace_screen_names() -> tuple[str, ...]:
    """Every screen referenced by a workspace, de-duplicated, in order."""
    seen: dict[str, None] = {}
    for item in WORKSPACES:
        for screen in item.screens:
            seen.setdefault(screen, None)
    return tuple(seen)
