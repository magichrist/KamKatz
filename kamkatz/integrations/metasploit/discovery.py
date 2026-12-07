"""Locate a local Metasploit Framework installation without touching it.

Discovery is strictly read-only: it stats candidate directories, reads the
framework version file as *text* and looks for an operator-configured RPC
endpoint.  It never imports Ruby, never runs ``msfconsole`` (which is not
assumed to be on ``PATH``) and never writes to the installation.

An RPC endpoint is detected separately from the module source because they are
independent: you can index modules without RPC, and an RPC daemon can exist
without a readable local module tree.  Only the endpoint URL is ever read from
configuration - the RPC token is never parsed, stored or displayed.
"""

from __future__ import annotations

import glob
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

#: Common framework roots, checked in order after any explicit path.
DEFAULT_SEARCH_PATHS: tuple[str, ...] = (
    "/usr/share/metasploit-framework",
    "/usr/local/share/metasploit-framework",
    "/opt/metasploit-framework",
    "/opt/metasploit-framework/embedded/framework",
    "/opt/homebrew/opt/metasploit-framework",
    "/opt/homebrew/share/metasploit-framework",
    "/usr/local/opt/metasploit-framework",
    "~/metasploit-framework",
)

#: Ruby-gem installations (glob patterns).
GEM_GLOBS: tuple[str, ...] = (
    "~/.gem/ruby/*/gems/metasploit-framework-*",
    "~/.local/share/gem/ruby/*/gems/metasploit-framework-*",
    "/var/lib/gems/*/gems/metasploit-framework-*",
    "/usr/local/lib/ruby/gems/*/gems/metasploit-framework-*",
)

#: Homebrew Cellar layouts (glob patterns).
HOMEBREW_GLOBS: tuple[str, ...] = (
    "/opt/homebrew/Cellar/metasploit-framework/*/libexec",
    "/usr/local/Cellar/metasploit-framework/*/libexec",
)

#: Files that carry the framework version, in priority order.
VERSION_FILES: tuple[str, ...] = ("lib/msf/core/version.rb", "lib/msf/version.rb")

#: Where Metasploit keeps per-user configuration (RPC endpoint hints only).
RPC_RC_FILE = "msf4/msfconsole.rc"
RPC_PID_FILE = "msf4/msfrpcd.pid"

_VERSION_RE = re.compile(r"""VERSION\s*=\s*['"]([^'"]+)['"]""")
_VERSION_PARTS_RE = re.compile(r"""(MAJOR|MINOR|PATCH)\s*=\s*['"]?(\d+)""")

_MAX_CONFIG_BYTES = 256 * 1024


@dataclass(frozen=True, slots=True)
class MetasploitInstall:
    """One discovered Metasploit Framework installation.

    ``root`` is the framework directory (the one containing ``modules/`` and
    ``lib/msf/`` for a source checkout, or the ``framework`` directory inside an
    omnibus package).  ``rpc_endpoint`` is an optional URL such as
    ``https://127.0.0.1:55553``; it never contains a token.
    """

    root: Path
    modules_path: Path | None
    version: str | None
    rpc_endpoint: str | None
    source_kind: str

    @property
    def auxiliary_path(self) -> Path | None:
        return self.modules_path / "auxiliary" if self.modules_path else None

    @property
    def exploit_path(self) -> Path | None:
        return self.modules_path / "exploit" if self.modules_path else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": str(self.root),
            "modules_path": str(self.modules_path) if self.modules_path else None,
            "version": self.version,
            "rpc_endpoint": self.rpc_endpoint,
            "source_kind": self.source_kind,
        }


def _read_text(path: Path, limit: int = _MAX_CONFIG_BYTES) -> str:
    """Read at most ``limit`` characters of a file as text; never executes it."""
    try:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            return handle.read(limit)
    except OSError:
        return ""


def _looks_like_framework(path: Path) -> bool:
    return (
        (path / "modules").is_dir()
        or (path / "lib" / "msf").is_dir()
        or (path / "msfconsole").is_file()
        or (path / "msfvenom").is_file()
    )


def _normalize_root(path: Path) -> Path | None:
    """Return the framework root for ``path``, unwrapping omnibus layouts."""
    try:
        if not path.is_dir():
            return None
        embedded = path / "embedded" / "framework"
        if _looks_like_framework(embedded):
            return embedded
        if _looks_like_framework(path):
            return path
    except OSError:
        return None
    return None


def _source_kind(root: Path) -> str:
    text = root.as_posix()
    if "/gems/" in text or root.name.startswith("metasploit-framework-"):
        return "gem"
    if root.name == "framework" and root.parent.name == "embedded":
        return "packaged"
    if (root / ".git").exists() or (root / "modules").is_dir():
        return "source-checkout"
    return "unknown"


def read_framework_version(root: Path) -> str | None:
    """Read the framework version textually from the installation.

    Checks ``lib/msf/core/version.rb`` (``VERSION = '...'``), a ``VERSION``
    file at the root and finally MAJOR/MINOR/PATCH constants.  Never evaluates
    the Ruby file.
    """
    for relative in VERSION_FILES:
        file = root / relative
        if not file.is_file():
            continue
        text = _read_text(file)
        match = _VERSION_RE.search(text)
        if match:
            return match.group(1).strip()
        parts = dict(_VERSION_PARTS_RE.findall(text))
        if {"MAJOR", "MINOR", "PATCH"} <= set(parts):
            return f"{parts['MAJOR']}.{parts['MINOR']}.{parts['PATCH']}"
    for name in ("VERSION", "VERSION.txt"):
        file = root / name
        if file.is_file():
            text = _read_text(file).strip()
            if text:
                return text.splitlines()[0].strip()
    return None


def detect_rpc_endpoint(
    home: str | Path | None = None,
    env: Mapping[str, str] | None = None,
) -> str | None:
    """Return a configured Metasploit RPC endpoint URL, or ``None``.

    Sources, in order: ``MSF_RPC_URL``, ``MSF_RPC_HOST``/``MSF_RPC_PORT``/
    ``MSF_RPC_SSL`` environment variables, the ``load msgrpc`` line in
    ``~/.msf4/msfconsole.rc`` and finally a ``~/.msf4/msfrpcd.pid`` hint.
    Credentials (``Pass=``, ``User=``) in the rc file are deliberately ignored.
    """
    env_map: Mapping[str, str] = os.environ if env is None else env
    url = str(env_map.get("MSF_RPC_URL", "")).strip()
    if url:
        return url
    host = str(env_map.get("MSF_RPC_HOST", "")).strip()
    port = str(env_map.get("MSF_RPC_PORT", "")).strip()
    ssl_text = str(env_map.get("MSF_RPC_SSL", "")).strip().lower()
    if host or port:
        scheme = "http" if ssl_text in {"0", "false", "no", "off"} else "https"
        return f"{scheme}://{host or '127.0.0.1'}:{port or '55553'}"

    home_dir = Path(home).expanduser() if home is not None else Path.home()
    rc_file = home_dir / RPC_RC_FILE
    if rc_file.is_file():
        text = _read_text(rc_file)
        host_match = re.search(
            r"(?:ServerHost|RpcHost|RHOST)\s*[:=]\s*['\"]?([A-Za-z0-9_.\-]+)", text
        )
        port_match = re.search(r"(?:ServerPort|RpcPort|RPORT)\s*[:=]\s*['\"]?(\d+)", text)
        ssl_match = re.search(r"\bSSL\s*[:=]\s*['\"]?(true|false|1|0)", text, re.IGNORECASE)
        if host_match or port_match:
            scheme = (
                "http"
                if ssl_match and ssl_match.group(1).lower() in {"false", "0"}
                else "https"
            )
            host_value = host_match.group(1) if host_match else "127.0.0.1"
            port_value = port_match.group(1) if port_match else "55553"
            return f"{scheme}://{host_value}:{port_value}"
    if (home_dir / RPC_PID_FILE).is_file():
        # A daemon was started at least once; report the documented default only.
        return "https://127.0.0.1:55553"
    return None


def _expand(pattern: str, home_dir: Path) -> str:
    if pattern.startswith("~/"):
        return str(home_dir / pattern[2:])
    return os.path.expanduser(pattern)


def _candidate_paths(
    search_paths: Sequence[str],
    home_dir: Path,
    glob_patterns: Sequence[str],
) -> list[Path]:
    candidates = [Path(entry).expanduser() for entry in search_paths]
    for pattern in glob_patterns:
        candidates.extend(Path(hit) for hit in sorted(glob.glob(_expand(pattern, home_dir))))
    return candidates


def discover_metasploit(
    explicit_path: str | Path | None = None,
    *,
    search_paths: Sequence[str] | None = None,
    glob_patterns: Sequence[str] | None = None,
    home: str | Path | None = None,
    env: Mapping[str, str] | None = None,
    rpc_url: str | None = None,
) -> MetasploitInstall | None:
    """Find a Metasploit Framework installation.

    With ``explicit_path`` only that path is considered (it may point at a
    source checkout, an omnibus root or its ``embedded/framework``).  Without
    it, common system, Homebrew and gem locations are probed.  Returns
    ``None`` when nothing valid is found; never raises for a missing install.
    """
    home_dir = Path(home).expanduser() if home is not None else Path.home()
    if explicit_path is not None:
        candidates = [Path(explicit_path).expanduser()]
    else:
        candidates = _candidate_paths(
            DEFAULT_SEARCH_PATHS if search_paths is None else search_paths,
            home_dir,
            GEM_GLOBS + HOMEBREW_GLOBS if glob_patterns is None else glob_patterns,
        )

    seen: set[Path] = set()
    for candidate in candidates:
        root = _normalize_root(candidate)
        if root is None:
            continue
        try:
            resolved = root.resolve()
        except OSError:
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        modules_path = resolved / "modules"
        endpoint = rpc_url or detect_rpc_endpoint(home=home_dir, env=env)
        return MetasploitInstall(
            root=resolved,
            modules_path=modules_path if modules_path.is_dir() else None,
            version=read_framework_version(resolved),
            rpc_endpoint=endpoint,
            source_kind=_source_kind(resolved),
        )
    return None
