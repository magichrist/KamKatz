"""Regression tests proving the runtime package has no web server or dashboard.

This is a code test: it inspects imported modules, parser behavior and Python
source ASTs.  It never reads Markdown or other documentation files.
"""

from __future__ import annotations

import ast
import importlib.util
from pathlib import Path

import pytest

import kamkatz
from kamkatz.cli import build_parser

FORBIDDEN_MODULES = frozenset(
    {"http.server", "socketserver", "aiohttp", "flask", "fastapi", "uvicorn", "starlette"}
)
FORBIDDEN_NAMES = frozenset(
    {"HTTPServer", "SimpleHTTPRequestHandler", "ThreadingHTTPServer", "serve_forever", "dashboard"}
)


def _runtime_sources() -> list[Path]:
    root = Path(kamkatz.__file__).resolve().parent
    return sorted(path for path in root.rglob("*.py") if "__pycache__" not in path.parts)


def test_no_web_package_exists() -> None:
    assert importlib.util.find_spec("kamkatz.web") is None


def test_web_flag_is_rejected_by_the_argument_parser(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        build_parser().parse_args(["--web"])
    assert excinfo.value.code == 2
    captured = capsys.readouterr()
    assert "--web" in captured.err

    # Sanity check: the parser still works for ordinary invocations.
    assert build_parser().parse_args(["192.0.2.10"]).targets == ["192.0.2.10"]
    capsys.readouterr()


def test_runtime_sources_exist() -> None:
    assert _runtime_sources()


def test_no_runtime_module_imports_or_starts_a_web_server() -> None:
    root = Path(kamkatz.__file__).resolve().parent
    findings: list[str] = []
    for path in _runtime_sources():
        # The keyboard-first TUI ships a terminal "dashboard" workspace (plan
        # 09 section 4), which is not a web dashboard.  Web-server imports and
        # handler names are still forbidden everywhere; only the word-based
        # dashboard checks are scoped away from the terminal UI.
        is_tui = path.relative_to(root).parts[0] == "tui"
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                names = (alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = (node.module,)
            else:
                names = ()
            for module in names:
                if any(
                    module == forbidden or module.startswith(f"{forbidden}.")
                    for forbidden in FORBIDDEN_MODULES
                ):
                    findings.append(f"{path.name}: imports {module}")

            if (
                isinstance(node, ast.Name)
                and node.id in FORBIDDEN_NAMES
                and not (is_tui and node.id == "dashboard")
            ):
                findings.append(f"{path.name}: references {node.id}")
            if (
                isinstance(node, ast.Attribute)
                and node.attr in FORBIDDEN_NAMES
                and not (is_tui and node.attr == "dashboard")
            ):
                findings.append(f"{path.name}: references {node.attr}")
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and "dashboard" in node.value.lower()
                and not is_tui
            ):
                findings.append(f"{path.name}: mentions dashboard")
    assert findings == []


def test_no_web_static_packaging_data() -> None:
    """The sdist/wheel must not ship a dashboard static directory."""
    pyproject = Path(__file__).resolve().parents[2] / "pyproject.toml"
    text = pyproject.read_text(encoding="utf-8")
    assert "web/static" not in text
