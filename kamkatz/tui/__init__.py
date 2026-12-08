"""Minimal keyboard-first TUI shell for KAMKATZ.

The TUI is a thin interactive client of shared services: it contains no
scanning logic of its own.  It is organised as the ten workspaces from the
product plan (dashboard, assets/topology, runs, vendor intelligence, findings,
camera/media, traffic, firmware, evidence/reports and integrations/doctor/jobs)
and exposes every one of them through a search-first command palette (``:``).

Key bindings (documented on screen):

  j / k   next / previous item        /   search / filter
  Tab     focus next control         Shift-Tab  focus previous control
  Enter   open / inspect             Esc   back / cancel
  :       command palette            q     close screen / quit
  ?       help

On terminals narrower than 80 columns the layout collapses to a single-pane
list/detail navigation mode.
"""

from __future__ import annotations

from .app import KAMKATZTUI, main

__all__ = ["KAMKATZTUI", "main"]
