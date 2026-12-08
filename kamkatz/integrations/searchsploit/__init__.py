"""SearchSploit / Exploit-DB integration.

Discovery is read-only (it probes ``searchsploit -h``, since the tool has no
``--version``), parsing is defensive and always keeps the raw output, and
neither search nor import nor preview ever executes an exploit file.
"""

from __future__ import annotations

from .discovery import (
    SearchSploitInstall,
    SearchSploitOptions,
    database_age_days,
    database_timestamp,
    detect_database,
    discover_searchsploit,
    find_executable,
    parse_help,
)
from .parser import (
    ExploitDBResult,
    SearchSploitOutput,
    SearchSploitParseError,
    looks_like_json,
    parse_json_output,
    parse_output,
    parse_text_output,
    strip_ansi,
)
from .provider import (
    DEFAULT_MAX_AGE_DAYS,
    SearchSploitError,
    SearchSploitProvider,
    SearchSploitSearchResult,
)
from .runner import CommandResult, CommandRunner, SubprocessRunner

__all__ = [
    "DEFAULT_MAX_AGE_DAYS",
    "CommandResult",
    "CommandRunner",
    "ExploitDBResult",
    "SearchSploitError",
    "SearchSploitInstall",
    "SearchSploitOptions",
    "SearchSploitOutput",
    "SearchSploitParseError",
    "SearchSploitProvider",
    "SearchSploitSearchResult",
    "SubprocessRunner",
    "database_age_days",
    "database_timestamp",
    "detect_database",
    "discover_searchsploit",
    "find_executable",
    "looks_like_json",
    "parse_help",
    "parse_json_output",
    "parse_output",
    "parse_text_output",
    "strip_ansi",
]
