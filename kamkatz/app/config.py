"""Operator configuration loaded from ``kamkatz.toml``.

The CLI consults this file for *defaults only*: an explicitly passed flag always
wins.  The file is optional and read from the working directory, so offline
operation and reproducibility are unaffected.  It never carries secrets - scope
files and credential references do that.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import tomllib

CONFIG_NAME = "kamkatz.toml"

#: Keys accepted in ``kamkatz.toml`` and their expected Python types.
KNOWN_KEYS: dict[str, type] = {
    "outdir": str,
    "profile": str,
    "format": str,
    "operator": str,
    "concurrency": int,
    "creds": bool,
    "screenshots": bool,
}

#: Port profiles the ``profile`` key may name.
VALID_PROFILES: tuple[str, ...] = ("quick", "standard", "full", "wide")


@dataclass(slots=True)
class OperatorConfig:
    """Typed defaults from an operator configuration file."""

    outdir: str = "kamkatz-out"
    profile: str = "quick"
    format: str = "json,md,html"
    operator: str = ""
    concurrency: int = 300
    creds: bool = False
    screenshots: bool = False
    source: str = ""

    def to_dict(self) -> dict[str, object]:
        return {key: getattr(self, key) for key in KNOWN_KEYS}


def find_config(start: Path | None = None) -> Path | None:
    """Return the configuration file in ``start`` (default: cwd) when it exists."""
    path = (start or Path.cwd()) / CONFIG_NAME
    return path if path.is_file() else None


def load_config(path: Path) -> OperatorConfig:
    """Load and type-filter ``path``; unknown or mistyped keys are ignored."""
    with open(path, "rb") as handle:
        data = tomllib.load(handle)
    table = data.get("kamkatz", data)
    cfg = OperatorConfig(source=str(path))
    if not isinstance(table, dict):
        return cfg
    for key, value in table.items():
        expected = KNOWN_KEYS.get(key)
        if expected is None:
            continue
        if expected is int and isinstance(value, bool):
            continue
        if isinstance(value, expected):
            setattr(cfg, key, value)
    return cfg


def validate_config_data(data: dict) -> list[str]:
    """Return a list of human-readable problems with a parsed configuration."""
    table = data.get("kamkatz", data)
    if not isinstance(table, dict):
        return ["configuration must be a table of keys"]
    errors: list[str] = []
    for key, value in table.items():
        expected = KNOWN_KEYS.get(key)
        if expected is None:
            errors.append(f"unknown key: {key}")
            continue
        if expected is int and isinstance(value, bool):
            errors.append(f"{key}: expected int, got bool")
        elif not isinstance(value, expected):
            errors.append(f"{key}: expected {expected.__name__}, got {type(value).__name__}")
    profile = table.get("profile")
    if isinstance(profile, str) and profile not in VALID_PROFILES:
        errors.append(f"profile: unknown profile {profile!r} (one of {', '.join(VALID_PROFILES)})")
    return errors


def validate_config_file(path: Path) -> list[str]:
    """Parse ``path`` as TOML and validate the KAMKATZ keys."""
    with open(path, "rb") as handle:
        data = tomllib.load(handle)
    return validate_config_data(data)


def config_template() -> str:
    """A commented starter file for ``kamkatz config init``."""
    return """\
# KAMKATZ operator configuration.
# Values here are defaults only: an explicit CLI flag always wins.
[kamkatz]
outdir = "kamkatz-out"
profile = "quick"          # quick | standard | full | wide
format = "json,md,html"     # json,csv,md,html
operator = ""
concurrency = 300
creds = false              # never guess credentials by default
screenshots = false
"""


def write_config(path: Path, force: bool = False) -> Path:
    """Write the starter template to ``path`` (refusing to clobber unless forced)."""
    if path.exists() and not force:
        raise FileExistsError(f"{path} already exists (use --force to overwrite)")
    path.write_text(config_template(), encoding="utf-8")
    return path
