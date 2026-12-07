"""Minimal keyboard-first TUI application.

Uses only the standard library (``curses``) plus ``rich`` for the initial
banner.  No scanning logic lives here — the dry-run plan reuses shared target
and port-profile helpers, reports are listed from the filesystem, and
diagnostics simply probe importability of optional dependencies.
"""

from __future__ import annotations

import importlib
import shutil
import sys
from pathlib import Path

try:
    import curses
except ImportError:  # pragma: no cover - curses unavailable on some platforms
    curses = None  # type: ignore[assignment]

from ..core.net import profile_ports
from ..core.runmeta import default_operator
from ..services import ScopeService
from .screens.base import Action, Screen

DEFAULT_OUTDIR = Path("kamkatz-out")
NARROW_WIDTH = 80

#: Dependencies the diagnostics view reports on.  (module_name, human label,
#: is_runtime_dep)
_DEPS = [    ("httpx", "httpx HTTP client", True),
    ("yaml", "PyYAML", True),
    ("rich", "rich terminal rendering", True),
    ("node", "Node.js (screenshots)", False),
    ("playwright", "Playwright browser (screenshots)", False),
    ("nmap", "nmap network scanner", False),
    ("binwalk", "binwalk firmware analyzer", False),
]


def _module_available(name: str) -> bool:
    """Return True when ``name`` can be imported."""
    try:
        importlib.import_module(name)
        return True
    except ImportError:
        return False


def _binary_available(name: str) -> bool:
    """Return True when ``name`` resolves on PATH."""
    return shutil.which(name) is not None


class KAMKATZTUI:
    """Minimal TUI: dry-run plan, reports listing, diagnostics.

    Parameters are plain values (no argparse coupling) so the same class can be
    driven from the CLI subcommand, tests, or any future entry point.
    """

    def __init__(
        self,
        targets: list[str] | None = None,
        profile: str = "quick",
        concurrency: int = 300,
        outdir: Path = DEFAULT_OUTDIR,
    ) -> None:
        self.targets = list(targets or [])
        self.profile = profile
        self.concurrency = concurrency
        self.outdir = Path(outdir)

        self.stdscr = None
        self.screen = "home"  # home | plan | reports | diagnostics | detail | help | <registered>
        self.selected = 0
        self.scroll = 0
        self.filter_text = ""
        self.filtering = False
        self.reports: list[Path] = []
        self.detail_text: str = ""
        self.detail_scroll = 0

        #: Workspace screens registered by the Phase 12 screen packages.
        self.status_note = ""
        self.screens: dict[str, Screen] = {}
        self._register_workspace()

    # ------------------------------------------------------------------ screen registry
    def register_screen(self, name: str, screen: Screen) -> None:
        """Register a workspace screen under ``name`` (duck-typed registry hook)."""
        self.screens[str(name)] = screen

    def _register_workspace(self) -> None:
        """Register the core and workspace screens, degrading if unavailable."""
        try:
            from .screens.core import register_core_screens
            from .screens.workspace import register_workspace_screens

            register_core_screens(self)
            register_workspace_screens(self)
        except Exception as exc:  # the minimal TUI must never fail to start
            self.status_note = f"workspace screens unavailable: {type(exc).__name__}: {exc}"

    # ------------------------------------------------------------------ run
    def run(self) -> int:
        """Enter the curses main loop.  Returns a process exit code."""
        if curses is None:
            print("curses is unavailable on this platform", file=sys.stderr)
            return 1
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            print("the TUI requires a terminal; run `kamkatz tui` interactively",
                  file=sys.stderr)
            return 1

        try:
            return curses.wrapper(self._curses_main)
        except KeyboardInterrupt:
            return 130

    def _curses_main(self, stdscr) -> int:
        self.stdscr = stdscr
        curses.curs_set(0)          # hide cursor
        stdscr.keypad(True)
        stdscr.timeout(100)         # non-blocking getch, 100 ms tick
        curses.use_default_colors()

        while True:
            self._draw()
            try:
                key = stdscr.getch()
            except KeyboardInterrupt:
                return 130
            if key == -1:
                continue
            if not self._handle_key(key):
                return 0

    # ------------------------------------------------------------------ drawing
    def _draw(self) -> None:
        assert self.stdscr is not None
        self.stdscr.erase()
        height, width = self.stdscr.getmaxyx()
        narrow = width < NARROW_WIDTH

        # -------- header
        self._addstr(0, 0, "KAMKATZ TUI", attr=curses.A_BOLD)
        self._addstr(0, max(0, width - 24), "v0.1.0")
        self._addstr(1, 0, f"outdir: {self.outdir}", attr=curses.A_DIM)
        self._hline(2)

        # -------- body
        if self.screen == "home":
            self._draw_home(height, width, narrow)
        elif self.screen == "plan":
            self._draw_plan(height, width, narrow)
        elif self.screen == "reports":
            self._draw_reports(height, width, narrow)
        elif self.screen == "diagnostics":
            self._draw_diagnostics(height, width, narrow)
        elif self.screen == "detail":
            self._draw_detail(height, width, narrow)
        elif self.screen == "help":
            self._draw_help(height, width, narrow)
        elif self.screen in self.screens:
            self._draw_workspace_screen(height, width)

        # -------- footer
        self._hline(height - 2)
        if self.filtering:
            self._addstr(height - 1, 0, f"/ {self.filter_text}_", attr=curses.A_BOLD)
        elif self.screen in self.screens:
            self._footer_help(height - 1, self.screens[self.screen].status_line())
        elif self.screen == "home":
            self._footer_help(height - 1,
                              "j/k ↑/↓ next·prev   Enter open   Esc back   q quit   ? help")
        else:
            self._footer_help(height - 1,
                              "j/k ↑/↓ navigate   Enter open   Esc back   q quit   ? help")

        self.stdscr.refresh()

    def _hline(self, row: int) -> None:
        assert self.stdscr is not None
        _, width = self.stdscr.getmaxyx()
        self._addstr(row, 0, "─" * max(0, width - 1), attr=curses.A_DIM)

    def _footer_help(self, row: int, text: str) -> None:
        self._addstr(row, 0, text, attr=curses.A_DIM)

    def _addstr(self, row: int, col: int, text: str, attr: int = 0) -> None:
        assert self.stdscr is not None
        try:
            _, width = self.stdscr.getmaxyx()
            max_col = max(0, width - col - 1)
            if max_col <= 0:
                return
            self.stdscr.addstr(row, col, text[:max_col], attr)
        except curses.error:
            pass

    def _selected_attr(self, index: int) -> int:
        return curses.A_REVERSE if index == self.selected else 0

    # ------------------------------------------------------------------ views
    def _home_items(self) -> list[tuple[str, str, str]]:
        """Home menu entries as (title, action, description)."""
        items = [
            ("Dry-run plan", "plan", "target count · protocol set · profile · concurrency (no I/O)"),
            ("View reports", "reports", "list files in kamkatz-out/"),
            ("Diagnostics", "diagnostics", "dependency availability (httpx, PyYAML, rich, node, …)"),
        ]
        for name in self.screens:
            items.append((f"Workspace: {name}", f"screen:{name}", "keyboard-first screen"))
        items.append(("Quit", "quit", "exit the TUI"))
        return items

    def _draw_home(self, height: int, width: int, narrow: bool) -> None:
        items = self._home_items()
        start = 4
        for i, (title, _action, desc) in enumerate(items):
            row = start + i
            attr = self._selected_attr(i)
            prefix = "▸ " if i == self.selected else "  "
            self._addstr(row, 2, prefix + title, attr | curses.A_BOLD)
            self._addstr(row, 2 + len(prefix) + len(title) + 2, desc, attr | curses.A_DIM)
        if self.status_note:
            self._addstr(start + len(items) + 1, 2, self.status_note, attr=curses.A_DIM)

    def _draw_plan(self, height: int, width: int, narrow: bool) -> None:
        #: target count via the shared ScopeService (no active network I/O)
        try:
            target_count = len(ScopeService().expand(self.targets))
        except Exception:
            target_count = 0
        try:
            ports = profile_ports(self.profile)
        except Exception:
            ports = []
        port_count = len(ports)

        rows = [
            ("Targets", f"{target_count} host(s)" + (" — none specified" if target_count == 0 else "")),
            ("Profile", f"{self.profile} ({port_count} port(s))"),
            ("Concurrency", str(self.concurrency)),
            ("Operator", default_operator()),
            ("Outdir", str(self.outdir)),
        ]
        start = 4
        for i, (label, value) in enumerate(rows):
            row = start + i
            self._addstr(row, 2, label + ":", attr=curses.A_BOLD)
            self._addstr(row, 20, value, attr=curses.A_DIM)

        note = "No active network I/O — this is a plan only."
        self._addstr(start + len(rows) + 1, 2, note, attr=curses.A_BOLD)

    def _draw_reports(self, height: int, width: int, narrow: bool) -> None:
        self._refresh_reports()
        start = 4
        visible = height - start - 3
        if visible < 1:
            visible = 1
        if not self.reports:
            self._addstr(start, 2, "No reports found in " + str(self.outdir),
                         attr=curses.A_DIM)
            self._addstr(start + 2, 2, "Run a scan first: kamkatz <targets>",
                         attr=curses.A_DIM)
            return
        # clamp selection
        if self.selected >= len(self.reports):
            self.selected = len(self.reports) - 1
        if self.selected < self.scroll:
            self.scroll = self.selected
        if self.selected >= self.scroll + visible:
            self.scroll = self.selected - visible + 1
        for i in range(self.scroll, min(self.scroll + visible, len(self.reports))):
            row = start + (i - self.scroll)
            report = self.reports[i]
            attr = self._selected_attr(i)
            marker = "▸ " if i == self.selected else "  "
            self._addstr(row, 2, marker + report.name, attr | curses.A_BOLD)
            self._addstr(row, 40, f"({report.stat().st_size} bytes)", attr | curses.A_DIM)

    def _draw_diagnostics(self, height: int, width: int, narrow: bool) -> None:
        start = 4
        self._addstr(start, 2, "Dependency availability", attr=curses.A_BOLD)
        row = start + 1
        for mod, label, runtime in _DEPS:
            if mod == "node":
                ok = _binary_available("node")
            elif mod == "nmap":
                ok = _binary_available("nmap")
            elif mod == "binwalk":
                ok = _binary_available("binwalk")
            else:
                ok = _module_available(mod)
            mark = "✓" if ok else "✗"
            mark_attr = curses.A_BOLD | (curses.color_pair(1) if ok else curses.A_DIM)
            self._addstr(row, 2, mark, mark_attr)
            self._addstr(row, 5, label, attr=curses.A_BOLD)
            dep_kind = "runtime" if runtime else "optional"
            self._addstr(row, 40, f"[{dep_kind}]", attr=curses.A_DIM)
            row += 1
        self._addstr(row + 1, 2, "Screenshots are opt-in: the scan proceeds without "
                         "Playwright.  When Playwright is unavailable, "
                         "--screenshots reports a clear note and continues.",
                         attr=curses.A_DIM)

    def _draw_detail(self, height: int, width: int, narrow: bool) -> None:
        if not self.detail_text:
            self._addstr(4, 2, "(empty)", attr=curses.A_DIM)
            return
        lines = self.detail_text.splitlines()
        visible = height - 4 - 2
        if self.detail_scroll < 0:
            self.detail_scroll = 0
        if self.detail_scroll > max(0, len(lines) - visible):
            self.detail_scroll = max(0, len(lines) - visible)
        for i in range(self.detail_scroll, min(self.detail_scroll + visible, len(lines))):
            self._addstr(4 + (i - self.detail_scroll), 2, lines[i])

    def _draw_help(self, height: int, width: int, narrow: bool) -> None:
        bindings = [
            ("j / k", "next / previous item"),
            ("↑ / ↓", "next / previous item"),
            ("/", "filter current list"),
            ("Enter", "open / select"),
            ("Esc", "back / cancel filter"),
            ("q", "quit the TUI"),
            ("?", "show this help"),
        ]
        start = 4
        self._addstr(start, 2, "Key bindings", attr=curses.A_BOLD)
        row = start + 1
        for key, desc in bindings:
            self._addstr(row, 2, key, attr=curses.A_BOLD)
            self._addstr(row, 14, desc, attr=curses.A_DIM)
            row += 1

    def _draw_workspace_screen(self, height: int, width: int) -> None:
        """Render a registered workspace screen into the body area."""
        screen = self.screens[self.screen]
        body_height = max(1, height - 4)
        try:
            lines = screen.render(width, body_height)
        except Exception as exc:  # a broken screen must not take the TUI down
            lines = [f"screen {self.screen!r} failed to render: {type(exc).__name__}: {exc}"]
        for i, line in enumerate(lines[:body_height]):
            self._addstr(3 + i, 0, line)

    # ------------------------------------------------------------------ helpers
    def _refresh_reports(self) -> None:
        try:
            self.reports = sorted(
                p for p in self.outdir.iterdir() if p.is_file()
            )
        except FileNotFoundError:
            self.reports = []
        except NotADirectoryError:
            self.reports = []

    def _open_selected_report(self) -> None:
        if not self.reports or not (0 <= self.selected < len(self.reports)):
            return
        path = self.reports[self.selected]
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            text = f"could not read {path.name}: {exc}"
        # cap at 200KB to avoid freezing the UI on huge files
        if len(text) > 200_000:
            text = text[:200_000] + "\n… (truncated)"
        self.detail_text = text
        self.detail_scroll = 0
        self.screen = "detail"

    # ------------------------------------------------------------------ keys
    def _handle_key(self, key: int) -> bool:
        """Return False to quit the TUI."""
        if self.filtering:
            return self._handle_filter_key(key)

        screen = self.screen
        if screen == "home":
            return self._home_keys(key)
        if screen == "plan":
            return self._plan_keys(key)
        if screen == "reports":
            return self._reports_keys(key)
        if screen == "diagnostics":
            return self._diagnostics_keys(key)
        if screen == "detail":
            return self._detail_keys(key)
        if screen == "help":
            return self._help_keys(key)
        if screen in self.screens:
            return self._workspace_keys(key)
        return True

    @staticmethod
    def _curses_key_to_str(key: int) -> str | None:
        """Translate a curses key code into the screen layer's canonical string."""
        if key in (10, 13, curses.KEY_ENTER):
            return "\r"
        if key in (27, getattr(curses, "KEY_EXIT", 27)):
            return "\x1b"
        if key == 9:
            return "\t"
        if key == getattr(curses, "KEY_BTAB", -999):
            return "\x1b[Z"
        if key == curses.KEY_UP:
            return "k"
        if key == curses.KEY_DOWN:
            return "j"
        if key == curses.KEY_LEFT:
            return "h"
        if key == curses.KEY_RIGHT:
            return "l"
        if key in (curses.KEY_BACKSPACE, 127, 8):
            return "\x7f"
        if 32 <= key <= 126:
            return chr(key)
        return None

    def _workspace_keys(self, key: int) -> bool:
        """Forward a key press to the active workspace screen."""
        screen = self.screens[self.screen]
        key_str = self._curses_key_to_str(key)
        if key_str is None:
            return True
        try:
            action = screen.handle_key(key_str)
        except Exception as exc:  # a broken screen must not take the TUI down
            screen.status_message = f"screen error: {type(exc).__name__}: {exc}"
            return True
        if action is Action.QUIT:
            return False
        if action is Action.NAVIGATE_BACK:
            self.screen = "home"
            self.selected = 0
        return True

    def _home_keys(self, key: int) -> bool:
        items = self._home_items()
        n_items = len(items)
        if key in (ord("j"), curses.KEY_DOWN):
            self.selected = (self.selected + 1) % n_items
        elif key in (ord("k"), curses.KEY_UP):
            self.selected = (self.selected - 1) % n_items
        elif key in (curses.KEY_ENTER, 10, 13):
            action = items[min(self.selected, n_items - 1)][1]
            if action == "plan":
                self.screen = "plan"
            elif action == "reports":
                self.screen = "reports"
                self._refresh_reports()
                self.selected = 0
                self.scroll = 0
            elif action == "diagnostics":
                self.screen = "diagnostics"
            elif action == "quit":
                return False
            elif action.startswith("screen:"):
                self.screen = action.split(":", 1)[1]
                self.screens[self.screen].selected = 0
        elif key == ord("q"):
            return False
        elif key == ord("?"):
            self.screen = "help"
        elif key == ord("/"):
            self.filtering = True
            self.filter_text = ""
        return True

    def _plan_keys(self, key: int) -> bool:
        if key in (27, curses.KEY_EXIT):  # Esc
            self.screen = "home"
            self.selected = 0
        elif key == ord("q"):
            return False
        elif key == ord("?"):
            self.screen = "help"
        return True

    def _reports_keys(self, key: int) -> bool:
        n = len(self.reports)
        if n == 0:
            if key in (27, curses.KEY_EXIT):
                self.screen = "home"
                self.selected = 0
            elif key == ord("q"):
                return False
            elif key == ord("?"):
                self.screen = "help"
            return True
        if key in (ord("j"), curses.KEY_DOWN):
            self.selected = min(self.selected + 1, n - 1)
        elif key in (ord("k"), curses.KEY_UP):
            self.selected = max(self.selected - 1, 0)
        elif key in (curses.KEY_ENTER, 10, 13):
            self._open_selected_report()
        elif key in (27, curses.KEY_EXIT):
            self.screen = "home"
            self.selected = 1
        elif key == ord("q"):
            return False
        elif key == ord("?"):
            self.screen = "help"
        return True

    def _diagnostics_keys(self, key: int) -> bool:
        if key in (27, curses.KEY_EXIT):
            self.screen = "home"
            self.selected = 2
        elif key == ord("q"):
            return False
        elif key == ord("?"):
            self.screen = "help"
        return True

    def _detail_keys(self, key: int) -> bool:
        lines = self.detail_text.splitlines()
        visible = max(1, (self.stdscr.getmaxyx()[0] if self.stdscr else 24) - 6)
        if key in (ord("j"), curses.KEY_DOWN):
            self.detail_scroll = min(self.detail_scroll + 1, max(0, len(lines) - visible))
        elif key in (ord("k"), curses.KEY_UP):
            self.detail_scroll = max(self.detail_scroll - 1, 0)
        elif key in (curses.KEY_PPAGE,):
            self.detail_scroll = max(self.detail_scroll - visible, 0)
        elif key in (curses.KEY_NPAGE,):
            self.detail_scroll = min(self.detail_scroll + visible, max(0, len(lines) - visible))
        elif key in (27, curses.KEY_EXIT):
            self.screen = "reports"
        elif key == ord("q"):
            return False
        elif key == ord("?"):
            self.screen = "help"
        return True

    def _help_keys(self, key: int) -> bool:
        if key in (27, curses.KEY_EXIT, ord("q")) or key == ord("?"):
            self.screen = "home"
        return True

    # ------------------------------------------------------------------ filter
    def _handle_filter_key(self, key: int) -> bool:
        if key in (27, curses.KEY_EXIT):  # Esc -> cancel
            self.filtering = False
            self.filter_text = ""
        elif key in (curses.KEY_ENTER, 10, 13):  # Enter -> apply, leave filter mode
            self.filtering = False
        elif key in (curses.KEY_BACKSPACE, 127, 8):
            self.filter_text = self.filter_text[:-1]
        elif 32 <= key <= 126:
            self.filter_text += chr(key)
        return True


def main(targets: list[str] | None = None, profile: str = "quick",
         concurrency: int = 300, outdir: str | Path = DEFAULT_OUTDIR) -> int:
    """Entry point used by the CLI ``tui`` subcommand."""
    app = KAMKATZTUI(targets=targets, profile=profile,
                       concurrency=concurrency, outdir=Path(outdir))
    return app.run()
