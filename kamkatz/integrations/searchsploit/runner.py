"""Bounded, shell-free execution of the ``searchsploit`` command.

Only the ``searchsploit`` executable itself is ever run.  Exploit files that a
search returns are never executed - not during search, import, indexing or
preview.  Commands are argv arrays (never ``shell=True``) with a timeout and
captured output.
"""

from __future__ import annotations

import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

#: Default timeout for one searchsploit invocation.
DEFAULT_TIMEOUT = 20.0


@dataclass(frozen=True, slots=True)
class CommandResult:
    """Captured result of one argv invocation."""

    argv: tuple[str, ...]
    returncode: int
    stdout: str = ""
    stderr: str = ""

    @property
    def ok(self) -> bool:
        return self.returncode == 0


class CommandRunner(Protocol):
    """Callable seam so tests can answer without the real binary."""

    def __call__(
        self, argv: Sequence[str], *, timeout: float = DEFAULT_TIMEOUT
    ) -> CommandResult: ...


class SubprocessRunner:
    """Default runner: argv array, no shell, bounded timeout."""

    def __init__(self, timeout: float = DEFAULT_TIMEOUT) -> None:
        self.timeout = timeout

    def __call__(
        self, argv: Sequence[str], *, timeout: float | None = None
    ) -> CommandResult:
        args = tuple(str(part) for part in argv)
        if not args:
            return CommandResult(argv=(), returncode=2, stderr="empty argv")
        try:
            completed = subprocess.run(
                list(args),
                capture_output=True,
                text=True,
                timeout=timeout if timeout is not None else self.timeout,
                check=False,
                shell=False,
            )
        except FileNotFoundError:
            return CommandResult(argv=args, returncode=127, stderr=f"not found: {args[0]}")
        except subprocess.TimeoutExpired:
            return CommandResult(argv=args, returncode=124, stderr="command timed out")
        except OSError as exc:
            return CommandResult(argv=args, returncode=126, stderr=str(exc))
        return CommandResult(
            argv=args,
            returncode=completed.returncode,
            stdout=completed.stdout or "",
            stderr=completed.stderr or "",
        )
