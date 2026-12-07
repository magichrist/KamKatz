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
    bash = generate_completion("bash")
    assert "firmware" in bash
    assert "data" in bash
    # nested sub-command words come from the dedicated parsers
    assert "status" in bash and "rollback" in bash


def test_completion_cli_prints_the_script(capsys) -> None:
    from kamkatz.cli import main

    assert main(["completion", "bash"]) == 0
    output = capsys.readouterr().out
    assert "kamkatz" in output
    assert "complete -o default -F _kamkatz kamkatz" in output


def test_completion_cli_rejects_an_unknown_shell(capsys) -> None:
    from kamkatz.cli import main

    with pytest.raises(SystemExit) as excinfo:
        main(["completion", "powershell"])
    assert excinfo.value.code == 2


def test_importing_completions_does_not_import_the_tui() -> None:
    code = (
        "import sys\n"
        "from kamkatz.app.completions import generate_completion\n"
        "generate_completion('bash')\n"
        "assert 'kamkatz.tui' not in sys.modules, 'the TUI was imported'\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=180
    )
    assert result.returncode == 0, result.stderr
