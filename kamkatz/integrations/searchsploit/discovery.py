"""Locate a local SearchSploit install and Exploit-DB database, read-only.

Discovery only stats paths and runs ``searchsploit -h`` (the installed version
has no ``--version`` option - probing it errors with "illegal option").  From
the help text it reads which options exist (``-j/--json``, ``--cve``,
``-w/--www``, ...) and, if the help text exposes one, a version string.  A
version that cannot be determined is reported as ``None`` rather than guessed.

The Exploit-DB database is a directory containing ``files_exploits.csv`` and
``exploits/``; its age comes from the CSV's modification time.
"""

from __future__ import annotations

import os
import re
import shutil
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .runner import CommandResult, CommandRunner, SubprocessRunner

#: Common Exploit-DB locations, checked in order after any explicit path.
DEFAULT_DB_PATHS: tuple[str, ...] = (
    "/usr/share/exploitdb",
    "/usr/local/share/exploitdb",
    "/opt/exploitdb",
    "/opt/homebrew/share/exploitdb",
    "/usr/local/opt/exploitdb",
    "~/.local/share/exploitdb",
    "~/exploitdb",
)

#: Files whose presence marks a usable Exploit-DB checkout.
DB_MARKERS: tuple[str, ...] = ("files_exploits.csv",)

_VERSION_RE = re.compile(
    r"(?:searchsploit|version)\s*[: ]?\s*v?(\d{4}\.\d{2}\.\d{2}|\d+\.\d+(?:\.\d+)?)",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class SearchSploitOptions:
    """Options the installed searchsploit exposes, read from ``-h``."""

    json: bool = False
    cve: bool = False
    www: bool = False
    path: bool = False
    exploit_id: bool = False
    exact: bool = False
    strict: bool = False
    case: bool = False
    disable_colour: bool = False
    exclude: bool = False
    help_available: bool = False

    def to_dict(self) -> dict[str, bool]:
        return {
            "json": self.json,
            "cve": self.cve,
            "www": self.www,
            "path": self.path,
            "exploit_id": self.exploit_id,
            "exact": self.exact,
            "strict": self.strict,
            "case": self.case,
            "disable_colour": self.disable_colour,
            "exclude": self.exclude,
            "help_available": self.help_available,
        }


@dataclass(frozen=True, slots=True)
class SearchSploitInstall:
    """One discovered SearchSploit executable + Exploit-DB database."""

    executable: Path | None = None
    version: str | None = None
    database_path: Path | None = None
    database_csv: Path | None = None
    database_updated_at: str | None = None
    database_age_days: float | None = None
    options: SearchSploitOptions = field(default_factory=SearchSploitOptions)
    source_kind: str = "none"
    details: tuple[str, ...] = ()

    @property
    def available(self) -> bool:
        return self.executable is not None

    @property
    def database_present(self) -> bool:
        return self.database_path is not None

    def to_dict(self) -> dict[str, object]:
        return {
            "executable": str(self.executable) if self.executable else None,
            "version": self.version,
            "database_path": str(self.database_path) if self.database_path else None,
            "database_csv": str(self.database_csv) if self.database_csv else None,
            "database_updated_at": self.database_updated_at,
            "database_age_days": self.database_age_days,
            "options": self.options.to_dict(),
            "source_kind": self.source_kind,
            "details": list(self.details),
        }


def find_executable(explicit: str | Path | None = None, which=shutil.which) -> Path | None:
    """Return the searchsploit executable path, or ``None`` when absent."""
    if explicit is not None:
        candidate = Path(explicit).expanduser()
        return candidate if candidate.is_file() else None
    found = which("searchsploit")
    return Path(found) if found else None


def _is_database(path: Path) -> bool:
    try:
        return path.is_dir() and all((path / marker).is_file() for marker in DB_MARKERS)
    except OSError:
        return False


def detect_database(
    explicit: str | Path | None = None,
    *,
    search_paths: Sequence[str] = DEFAULT_DB_PATHS,
    home: str | Path | None = None,
    env: Mapping[str, str] | None = None,
) -> Path | None:
    """Find an Exploit-DB directory without modifying it."""
    env_map: Mapping[str, str] = os.environ if env is None else env
    home_dir = Path(home).expanduser() if home is not None else Path.home()
    candidates: list[Path] = []
    if explicit is not None:
        candidates.append(Path(explicit).expanduser())
    env_path = env_map.get("EXPLOITDB_PATH", "") or env_map.get("SEARCHSPLOIT_DB", "")
    if env_path:
        candidates.append(Path(env_path).expanduser())
    for entry in search_paths:
        candidates.append(home_dir / entry[2:] if entry.startswith("~/") else Path(entry))
    seen: set[Path] = set()
    for candidate in candidates:
        try:
            resolved = candidate.expanduser()
            if resolved in seen:
                continue
            seen.add(resolved)
        except OSError:
            continue
        if _is_database(resolved):
            return resolved
    return None


def database_timestamp(database: Path | None) -> str | None:
    """ISO-8601 UTC mtime of the Exploit-DB CSV, or ``None``."""
    if database is None:
        return None
    csv = database / "files_exploits.csv"
    try:
        stamp = csv.stat().st_mtime
    except OSError:
        return None
    return datetime.fromtimestamp(stamp, tz=timezone.utc).isoformat(timespec="seconds")


def database_age_days(database: Path | None, now: datetime | None = None) -> float | None:
    """Age of the Exploit-DB CSV in days, or ``None`` when unknown."""
    if database is None:
        return None
    try:
        stamp = (database / "files_exploits.csv").stat().st_mtime
    except OSError:
        return None
    current = now or datetime.now(timezone.utc)
    return max(0.0, (current.timestamp() - stamp) / 86400.0)


def parse_help(text: str) -> tuple[str | None, SearchSploitOptions]:
    """Extract an optional version and the supported options from ``-h``."""
    cleaned = _strip_ansi(text or "")
    version_match = _VERSION_RE.search(cleaned)
    version = version_match.group(1) if version_match else None
    lowered = cleaned.lower()

    def has(*tokens: str) -> bool:
        return any(token in lowered for token in tokens)

    options = SearchSploitOptions(
        json=has("-j", "--json"),
        cve=has("--cve"),
        www=has("-w", "--www"),
        path=has("-p", "--path"),
        exploit_id=has("--id"),
        exact=has("-e", "--exact"),
        strict=has("-s", "--strict"),
        case=has("-c", "--case"),
        disable_colour=has("--disable-colour", "--disable-color"),
        exclude=has("--exclude"),
        help_available=bool(cleaned.strip()),
    )
    return version, options


_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def detect_help(executable: Path, runner: CommandRunner) -> CommandResult:
    """Run ``searchsploit -h`` - the only supported way to probe the install."""
    return runner([str(executable), "-h"])


def discover_searchsploit(
    explicit_path: str | Path | None = None,
    *,
    database_path: str | Path | None = None,
    runner: CommandRunner | None = None,
    which=shutil.which,
    search_paths: Sequence[str] = DEFAULT_DB_PATHS,
    home: str | Path | None = None,
    env: Mapping[str, str] | None = None,
    probe: bool = True,
    now: datetime | None = None,
) -> SearchSploitInstall:
    """Discover the executable, its options/version and the Exploit-DB database.

    Never raises for a missing tool: absence is reported through the returned
    install (``executable=None``).  ``probe=False`` skips ``-h`` entirely.
    """
    executable = find_executable(explicit_path, which=which)
    database = detect_database(
        database_path, search_paths=search_paths, home=home, env=env
    )
    details: list[str] = []
    version: str | None = None
    options = SearchSploitOptions()
    if executable is not None and probe:
        command_runner = runner or SubprocessRunner()
        result = detect_help(executable, command_runner)
        combined = f"{result.stdout}\n{result.stderr}"
        if combined.strip():
            version, options = parse_help(combined)
        if not options.help_available:
            details.append("searchsploit -h produced no output; options unknown")
        if version is None:
            details.append("searchsploit version unknown (the tool exposes no --version)")
    elif executable is None:
        details.append("searchsploit executable not found on PATH")
    if database is None:
        details.append("Exploit-DB database not found (set EXPLOITDB_PATH or install it)")

    source_kind = "none"
    if executable is not None:
        text = executable.as_posix()
        source_kind = "homebrew" if "/Cellar/" in text or "homebrew" in text else "system"

    return SearchSploitInstall(
        executable=executable,
        version=version,
        database_path=database,
        database_csv=(database / "files_exploits.csv") if database else None,
        database_updated_at=database_timestamp(database),
        database_age_days=database_age_days(database, now),
        options=options,
        source_kind=source_kind,
        details=tuple(details),
    )
