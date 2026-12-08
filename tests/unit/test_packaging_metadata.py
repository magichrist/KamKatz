"""Packaging metadata and lock file checks.

These tests read configuration as data: nothing is installed and no network is
used.
"""

from __future__ import annotations

import fnmatch
import subprocess
import sys
from pathlib import Path

from kamkatz import __version__

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover - Python 3.10 uses the tomli backport from the dev extra
    import tomli as tomllib

ROOT = Path(__file__).resolve().parents[2]


def _pyproject() -> dict:
    with (ROOT / "pyproject.toml").open("rb") as handle:
        return tomllib.load(handle)


def _project() -> dict:
    return _pyproject()["project"]


def test_pyproject_parses_and_declares_the_project() -> None:
    project = _project()
    assert project["name"] == "kamkatz"
    assert project["requires-python"] == ">=3.10"
    assert project["version"] == __version__
    assert project["dependencies"]


def test_console_script_entry_point_is_stable() -> None:
    assert _project()["scripts"]["kamkatz"] == "kamkatz.cli:main"


def test_metadata_has_classifiers_and_urls() -> None:
    project = _project()
    classifiers = project["classifiers"]
    assert "Programming Language :: Python :: 3.10" in classifiers
    assert "Programming Language :: Python :: 3.14" in classifiers
    assert "Topic :: Security" in classifiers
    # A License :: classifier is mutually exclusive with the license field.
    assert not any(item.startswith("License ::") for item in classifiers)
    assert project["urls"]["Repository"].startswith("https://")
    assert project["urls"]["Issues"].startswith("https://")


def test_module_entry_point_prints_the_version() -> None:
    result = subprocess.run(
        [sys.executable, "-m", "kamkatz", "--version"],
        capture_output=True,
        text=True,
        timeout=180,
        cwd=ROOT,
    )
    assert result.returncode == 0, result.stderr
    assert __version__ in result.stdout


def test_version_subcommand_runs() -> None:
    from kamkatz.cli import main

    assert main(["version"]) == 0
    assert main(["version", "--json"]) == 0


def test_every_bundled_data_file_matches_a_package_data_pattern() -> None:
    """Wheel/sdist data inclusion is driven by package-data: nothing may be left out."""
    patterns = _pyproject()["tool"]["setuptools"]["package-data"]["kamkatz"]
    root = ROOT / "kamkatz"
    uncovered: list[str] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts:
            continue
        if path.suffix in {".py", ".pyc"}:
            continue
        relative = path.relative_to(root).as_posix()
        if not any(fnmatch.fnmatch(relative, pattern) for pattern in patterns):
            uncovered.append(relative)
    assert uncovered == [], f"not covered by package-data: {uncovered}"


def test_setuptools_discovers_the_kamkatz_packages() -> None:
    include = _pyproject()["tool"]["setuptools"]["packages"]["find"]["include"]
    assert include == ["kamkatz*"]


def test_requirements_lock_is_fully_pinned() -> None:
    lines = [
        line.strip()
        for line in (ROOT / "requirements.lock").read_text(encoding="utf-8").splitlines()
    ]
    pins = [line for line in lines if line and not line.startswith("#")]
    assert pins
    assert all("==" in pin for pin in pins)
    names = {pin.split("==")[0].lower() for pin in pins}
    assert {"httpx", "pyyaml", "rich", "pytest", "pytest-asyncio", "ruff"} <= names
    assert not any(pin.startswith("-e") for pin in pins)

