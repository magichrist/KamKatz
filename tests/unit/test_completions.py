"""Unit tests for shell completion generation.

The scripts are rendered from the argparse parsers; no shell is executed and
no socket is opened.
"""

from __future__ import annotations

import subprocess
import sys

import pytest

from kamkatz.app.completions import SHELLS, CompletionError, generate_completion


@pytest.mark.parametrize("shell", SHELLS)
def test_each_shell_script_is_non_empty_and_names_the_program(shell: str) -> None:
    script = generate_completion(shell)
    assert script.strip()
    assert "kamkatz" in script
    assert script.endswith("\n")


def test_shells_are_stable() -> None:
    assert SHELLS == ("bash", "zsh", "fish")


def test_unknown_shell_is_rejected() -> None:
    with pytest.raises(CompletionError):
        generate_completion("powershell")
    with pytest.raises(ValueError):
        generate_completion("")


@pytest.mark.parametrize("shell", SHELLS)
def test_scripts_include_options_discovered_from_argparse(shell: str) -> None:
    script = generate_completion(shell)
    # --profile and --scope live on the main parser and must be discovered,
    # not hard-coded in a template.
    assert "--profile" in script
    assert "--scope" in script


def test_scripts_include_sub_commands_and_nested_commands() -> None:
    from kamkatz.cli import SUBCOMMANDS

    bash = generate_completion("bash")
    assert "firmware" in bash
    # Removed families must not be offered as top-level commands.
    for removed in (
        "plan",
        "scope",
        "export",
        "import",
        "suppress",
        "release",
        "assets",
        "data",
        "evidence",
        "inventory",
        "completion",
        "nse",
        "poc",
        "targets",
    ):
        assert removed not in SUBCOMMANDS
    # nested sub-command words come from the dedicated parsers
    assert "status" in bash and "coverage" in bash


def test_importing_completions_does_not_import_the_tui() -> None:
    code = (
        "import sys\n"
        "from kamkatz.app.completions import generate_completion\n"
        "generate_completion('bash')\n"
        "assert 'kamkatz.tui' not in sys.modules, 'the TUI was imported'\n"
    )
    result = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=180)
    assert result.returncode == 0, result.stderr
