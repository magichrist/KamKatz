"""Shell completion scripts for the kamkatz command line.

The scripts are rendered from the argparse parsers in :mod:`kamkatz.cli`, so
new flags and sub-commands appear in the completions without editing templates.
Importing this module never imports the TUI and never opens a socket: it is pure
string rendering over parser metadata.
"""

from __future__ import annotations

import argparse
import re
from collections.abc import Iterator
from typing import Any

__all__ = ["SHELLS", "CompletionError", "generate_completion"]

#: Shells with a generated completion script.
SHELLS: tuple[str, ...] = ("bash", "zsh", "fish")

#: One option and, when the option restricts values, its accepted choices.
_Option = tuple[tuple[str, ...], tuple[str, ...]]


class CompletionError(ValueError):
    """An unsupported shell was requested."""


#: Sub-command descriptions shown by the generated scripts.
_COMMAND_HELP: dict[str, str] = {
    "discover": "discover devices and services on targets",
    "inspect": "inspect one target without a full assessment",
    "inventory": "asset inventory: list, show, diff, history",
    "vendors": "vendor/OEM profiles: list, show, coverage, validate",
    "firmware": "offline firmware workspace",
    "msf": "Metasploit module catalogue and guarded RPC",
    "integrations": "optional external integrations",
    "templates": "template import, translation and validation",
    "nse": "NSE metadata index",
    "poc": "PoC artifact metadata and execution preview",
    "report": "immutable run records: list, show, export, diff",
    "evidence": "stored evidence artifacts",
    "suppress": "accepted-risk suppressions",
    "export": "export engagement bundles",
    "import": "import engagement bundles",
    "data": "offline data packs: list, validate, update, rollback",
    "completion": "print a shell completion script",
    "version": "print version and runtime information",
    "tui": "launch the TUI",
}

#: Dedicated parser builders per sub-command.  ``discover``, ``inspect`` and
#: ``tui`` reuse the top-level parser, so they are absent here on purpose.
_COMMAND_BUILDERS: dict[str, str] = {
    "inventory": "_build_inventory_parser",
    "vendors": "_build_vendors_parser",
    "firmware": "_build_firmware_parser",
    "msf": "_build_msf_parser",
    "integrations": "_build_integrations_parser",
    "templates": "_build_templates_parser",
    "nse": "_build_nse_parser",
    "poc": "_build_poc_parser",
    "report": "_build_report_parser",
    "evidence": "_build_evidence_parser",
    "suppress": "_build_suppress_parser",
    "export": "_build_export_parser",
    "import": "_build_import_parser",
    "data": "_build_data_parser",
    "release": "_build_release_parser",
    "completion": "_build_completion_parser",
    "version": "_build_version_parser",
}

#: Characters that are safe inside single-quoted zsh descriptions and fish
#: ``-d`` values; everything else is collapsed to a space.
_UNSAFE_TEXT = re.compile(r"[^A-Za-z0-9 _.,:/+()=-]")


# ------------------------------------------------------------------ internals
def _cli() -> Any:
    """Import the CLI lazily so this module stays import-light."""
    from kamkatz import cli

    return cli


def _commands() -> list[str]:
    cli = _cli()
    names = list(getattr(cli, "SUBCOMMANDS", ()))
    for implicit in ("tui",):
        if implicit not in names:
            names.append(implicit)
    return names


def _root_parser() -> argparse.ArgumentParser:
    return _cli().build_parser()


def _command_parser(name: str) -> argparse.ArgumentParser | None:
    cli = _cli()
    builder = getattr(cli, _COMMAND_BUILDERS.get(name, ""), None)
    if builder is None:
        return cli.build_parser()
    try:
        return builder()
    except Exception:  # an optional parser must never break completion generation
        return None


def _tree(parser: argparse.ArgumentParser | None) -> Iterator[argparse.ArgumentParser]:
    """Yield ``parser`` and every nested sub-parser exactly once."""
    if parser is None:
        return
    seen: set[int] = set()
    stack = [parser]
    while stack:
        current = stack.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        yield current
        for action in current._actions:  # argparse introspection: the standard way
            choices = getattr(action, "choices", None)
            if isinstance(choices, dict):
                stack.extend(choices.values())


def _options(parser: argparse.ArgumentParser | None) -> list[_Option]:
    result: list[_Option] = []
    for current in _tree(parser):
        for action in current._actions:
            if not action.option_strings:
                continue
            choices = tuple(str(choice) for choice in action.choices) if action.choices else ()
            result.append((tuple(action.option_strings), choices))
    return result


def _positional_words(parser: argparse.ArgumentParser | None) -> list[str]:
    words: list[str] = []
    for current in _tree(parser):
        for action in current._actions:
            if action.option_strings:
                continue
            choices = getattr(action, "choices", None)
            if isinstance(choices, dict):
                words.extend(str(key) for key in choices)
            elif choices:
                words.extend(str(choice) for choice in choices)
    return words


def _flags(options: list[_Option]) -> list[str]:
    seen: dict[str, None] = {}
    for flags, _choices in options:
        for flag in flags:
            seen.setdefault(flag, None)
    return list(seen)


def _words(values: list[str]) -> str:
    """Space-joined, de-duplicated words in stable order."""
    return " ".join(dict.fromkeys(value for value in values if value))


def _choice_pairs(options: list[_Option]) -> list[tuple[str, tuple[str, ...]]]:
    """Long-flag (or first flag) to choices, de-duplicated by flag."""
    pairs: dict[str, tuple[str, ...]] = {}
    for flags, choices in options:
        if not choices:
            continue
        flag = next((item for item in flags if item.startswith("--")), flags[0])
        pairs.setdefault(flag, choices)
    return list(pairs.items())


def _describe(text: str) -> str:
    return " ".join(_UNSAFE_TEXT.sub(" ", text).split())


def _command_words(name: str) -> list[str]:
    parser = _command_parser(name)
    return [*_flags(_options(parser)), *_positional_words(parser)]


def _all_choice_pairs(
    root: list[_Option], commands: list[str]
) -> list[tuple[str, tuple[str, ...]]]:
    """Option choices across the root parser and every sub-command parser."""
    options = list(root)
    for name in commands:
        options.extend(_options(_command_parser(name)))
    return _choice_pairs(options)


# ------------------------------------------------------------------- bash
def _bash() -> str:
    commands = _commands()
    root = _options(_root_parser())
    choice_lines = []
    for flag, choices in _all_choice_pairs(root, commands):
        choice_lines.append(
            f'        {flag}) COMPREPLY=( $(compgen -W "{_words(list(choices))}" -- "${{cur}}") ); '
            "return 0 ;;"
        )
    lines = [
        "# bash completion for kamkatz",
        "# generated by: kamkatz completion bash",
        "_kamkatz() {",
        "    local cur prev cmd i",
        "    COMPREPLY=()",
        '    cur="${COMP_WORDS[COMP_CWORD]}"',
        '    prev="${COMP_WORDS[COMP_CWORD-1]}"',
        '    cmd=""',
        "    for ((i = 1; i < COMP_CWORD; i++)); do",
        '        case "${COMP_WORDS[i]}" in',
        f"            {'|'.join(commands)})",
        '                cmd="${COMP_WORDS[i]}"',
        "                break",
        "                ;;",
        "        esac",
        "    done",
        '    case "${prev}" in',
        *choice_lines,
        "    esac",
        '    if [[ -z "${cmd}" ]]; then',
        '        if [[ "${cur}" == -* ]]; then',
        f'            COMPREPLY=( $(compgen -W "{_words(_flags(root))}" -- "${{cur}}") )',
        "        else",
        f'            COMPREPLY=( $(compgen -W "{_words([*commands, *_flags(root)])}" -- "${{cur}}") )',
        "        fi",
        "        return 0",
        "    fi",
        '    case "${cmd}" in',
    ]
    for name in commands:
        lines += [
            f"        {name})",
            f'            COMPREPLY=( $(compgen -W "{_words(_command_words(name))}" -- "${{cur}}") )',
            "            ;;",
        ]
    lines += [
        "    esac",
        "    return 0",
        "}",
        "complete -o default -F _kamkatz kamkatz",
        "",
    ]
    return "\n".join(lines)


# -------------------------------------------------------------------- zsh
def _zsh() -> str:
    commands = _commands()
    root = _options(_root_parser())
    command_entries = [
        f"        '{name}:{_describe(_COMMAND_HELP.get(name, '') or name)}'"
        for name in commands
    ]
    choice_lines = []
    for flag, choices in _all_choice_pairs(root, commands):
        choice_lines.append(f"        {flag}) compadd -- {_words(list(choices))}; return ;;")
    lines = [
        "#compdef kamkatz",
        "# generated by: kamkatz completion zsh",
        "_kamkatz() {",
        "    local -a commands",
        "    commands=(",
        *command_entries,
        "    )",
        '    local cmd="" i',
        "    for ((i = 2; i < CURRENT; i++)); do",
        '        case "${words[i]}" in',
        f"            {'|'.join(commands)}) cmd=\"${{words[i]}}\"; break ;;",
        "        esac",
        "    done",
        '    case "${words[CURRENT-1]}" in',
        *choice_lines,
        "    esac",
        '    if [[ -z "${cmd}" ]]; then',
        '        if [[ "${words[CURRENT]}" == -* ]]; then',
        f"            compadd -- {_words(_flags(root))}",
        "        else",
        "            _describe -t commands 'kamkatz command' commands",
        "        fi",
        "        return",
        "    fi",
        '    case "${cmd}" in',
    ]
    for name in commands:
        lines += [
            f"        {name})",
            f"            compadd -- {_words(_command_words(name))}",
            "            ;;",
        ]
    lines += [
        "    esac",
        "}",
        "_kamkatz \"$@\"",
        "",
    ]
    return "\n".join(lines)


# ------------------------------------------------------------------- fish
def _fish_option(flags: tuple[str, ...], choices: tuple[str, ...], takes_value: bool) -> str:
    parts: list[str] = []
    for flag in flags:
        if flag.startswith("--"):
            parts.append(f"-l {flag[2:]}")
        elif len(flag) == 2:
            parts.append(f"-s {flag[1:]}")
    if takes_value:
        parts.append("-r")
    if choices:
        parts.append(f'-a "{_words(list(choices))}"')
    return " ".join(parts)


def _fish_parser_options(parser: argparse.ArgumentParser | None) -> list[str]:
    lines: list[str] = []
    seen: set[tuple[str, ...]] = set()
    for current in _tree(parser):
        for action in current._actions:
            if not action.option_strings:
                continue
            key = tuple(action.option_strings)
            if key in seen:
                continue
            seen.add(key)
            choices = tuple(str(choice) for choice in action.choices) if action.choices else ()
            lines.append(_fish_option(key, choices, action.nargs != 0))
    return lines


def _fish() -> str:
    commands = _commands()
    lines = [
        "# fish completion for kamkatz",
        "# generated by: kamkatz completion fish",
        "complete -c kamkatz -f",
        "",
        "# sub-commands",
    ]
    for name in commands:
        description = _describe(_COMMAND_HELP.get(name, "") or name)
        lines.append(
            f'complete -c kamkatz -n "__fish_use_subcommand" -a "{name}" -d "{description}"'
        )
    lines += ["", "# top-level options"]
    for option in _fish_parser_options(_root_parser()):
        lines.append(f'complete -c kamkatz -n "__fish_use_subcommand" {option}')
    for name in commands:
        lines += ["", f"# {name}"]
        condition = f"__fish_seen_subcommand_from {name}"
        words = _command_words(name)
        if words:
            lines.append(f'complete -c kamkatz -n "{condition}" -a "{_words(words)}"')
        for option in _fish_parser_options(_command_parser(name)):
            lines.append(f'complete -c kamkatz -n "{condition}" {option}')
    lines.append("")
    return "\n".join(lines)


# -------------------------------------------------------------------- public
def generate_completion(shell: str) -> str:
    """Return the completion script for ``shell`` (bash, zsh or fish).

    Raises :class:`CompletionError` for an unsupported shell.  No parser is
    imported for an invalid request.
    """
    normalized = (shell or "").strip().lower()
    if normalized not in SHELLS:
        raise CompletionError(
            f"unsupported shell {shell!r}: choose from {', '.join(SHELLS)}"
        )
    renderers = {"bash": _bash, "zsh": _zsh, "fish": _fish}
    return renderers[normalized]()
