"""Minimal keyboard-first TUI shell for KAMKATZ.

The TUI is a thin interactive client of shared services: it contains no
scanning logic of its own.  It offers three views:

  * dry-run plan      — target count, protocol set, profile, concurrency
                        (no active network I/O)
  * view reports      — list files in ``kamkatz-out/``
  * diagnostics       — dependency availability (httpx, PyYAML, rich, node,
                        playwright, nmap, binwalk, …)

Key bindings (documented on screen):

  j / k   next / previous item        /   filter
  Enter   open / select               Esc   back / cancel
  q       quit                        ?     help

On terminals narrower than 80 columns the layout collapses to a single-pane
list/detail navigation mode.
"""

from __future__ import annotations

from .app import KAMKATZTUI, main

__all__ = ["KAMKATZTUI", "main"]
