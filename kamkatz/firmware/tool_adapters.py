"""Adapters for the external extraction backends (Binwalk, unblob).

An adapter never assumes a tool exists and never invents a version.  It probes
``PATH``, asks the binary for its version and its ``--help`` text, and records
exactly what was verified.  A missing tool becomes a clear optional-capability
state (``available=False``, empty version, no capabilities, a human note) so the
rest of the pipeline can degrade instead of failing or pretending.

Every probe runs without a shell, with an argument list and a wall-clock
timeout.  Nothing here executes firmware; only the tool binaries are queried.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from collections.abc import Callable
from dataclasses import dataclass

#: Wall-clock cap for one version/help probe.
DEFAULT_PROBE_TIMEOUT = 10.0

_VERSION_RE = re.compile(
    r"(?<![0-9A-Za-z])v?(\d+\.\d+(?:\.\d+)?(?:[-.][A-Za-z0-9.]+)?)\b"
)


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """How to recognise and verify one extraction backend."""

    name: str
    binary: str
    version_args: tuple[str, ...] = ("--version",)
    help_args: tuple[str, ...] = ("--help",)
    #: capability -> argument tokens that must all appear in the help text.
    required_args: tuple[tuple[str, tuple[str, ...]], ...] = ()


@dataclass(frozen=True, slots=True)
class ToolState:
    """Verified state of one optional tool at probe time.

    ``version`` is ``""`` when it could not be determined; ``capabilities`` only
    contains entries whose arguments were actually seen in the tool's help
    output.  ``notes`` explains every missing or unverified piece.
    """

    name: str
    binary: str
    available: bool = False
    version: str = ""
    capabilities: tuple[str, ...] = ()
    unverified: tuple[str, ...] = ()
    notes: tuple[str, ...] = ()

    def supports(self, capability: str) -> bool:
        return self.available and capability in self.capabilities

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "binary": self.binary,
            "available": self.available,
            "version": self.version,
            "capabilities": list(self.capabilities),
            "unverified": list(self.unverified),
            "notes": list(self.notes),
        }


#: Binwalk v3 keeps ``-e`` for extraction and takes ``-C`` for the output dir.
BINWALK_SPEC = ToolSpec(
    name="binwalk",
    binary="binwalk",
    required_args=(("identify", ()), ("extract", ("-e",))),
)
#: unblob extracts recursively and takes ``-e/--extract-dir`` for the output.
UNBLOW_SPEC = ToolSpec(
    name="unblob",
    binary="unblob",
    required_args=(("extract", ("-e",)),),
)


def probe_tool(
    spec: ToolSpec,
    *,
    which: Callable[[str], str | None] = shutil.which,
    run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
) -> ToolState:
    """Probe one tool and return its verified state (never raises).

    ``which`` and ``run`` are injectable so callers (and tests) can control how
    the environment is observed without touching the real host.
    """
    binary_path = which(spec.binary)
    if binary_path is None:
        return ToolState(
            name=spec.name,
            binary=spec.binary,
            available=False,
            notes=(f"{spec.binary} is not installed (not found on PATH)",),
        )

    notes: list[str] = []
    version = ""
    version_output = _capture(run, [binary_path, *spec.version_args], timeout)
    if version_output is None:
        notes.append(f"{spec.binary} did not answer {list(spec.version_args)!r}")
    else:
        match = _VERSION_RE.search(version_output)
        if match:
            version = match.group(1)
        else:
            notes.append("version could not be determined from the tool output")

    help_output = _capture(run, [binary_path, *spec.help_args], timeout)
    capabilities: list[str] = []
    unverified: list[str] = []
    if help_output is None:
        notes.append(f"{spec.binary} did not answer {list(spec.help_args)!r}")
        unverified.extend(capability for capability, _tokens in spec.required_args)
    else:
        for capability, tokens in spec.required_args:
            missing = [token for token in tokens if token not in help_output]
            if missing:
                unverified.append(capability)
                notes.append(
                    f"{spec.binary} help does not advertise {capability} "
                    f"(missing {missing!r})"
                )
            else:
                capabilities.append(capability)
    return ToolState(
        name=spec.name,
        binary=spec.binary,
        available=True,
        version=version,
        capabilities=tuple(capabilities),
        unverified=tuple(unverified),
        notes=tuple(notes),
    )


def probe_extraction_tools(
    *,
    which: Callable[[str], str | None] = shutil.which,
    run: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    timeout: float = DEFAULT_PROBE_TIMEOUT,
) -> dict[str, ToolState]:
    """Probe every extraction backend, keyed by tool name, in stable order."""
    states = (
        probe_tool(BINWALK_SPEC, which=which, run=run, timeout=timeout),
        probe_tool(UNBLOW_SPEC, which=which, run=run, timeout=timeout),
    )
    return {state.name: state for state in states}


def _capture(
    run: Callable[..., subprocess.CompletedProcess[str]],
    argv: list[str],
    timeout: float,
) -> str | None:
    """Run one probe and return its combined output, or ``None`` on failure."""
    try:
        completed = run(
            argv,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    return (completed.stdout or "") + (completed.stderr or "")


__all__ = [
    "BINWALK_SPEC",
    "DEFAULT_PROBE_TIMEOUT",
    "UNBLOW_SPEC",
    "ToolSpec",
    "ToolState",
    "probe_extraction_tools",
    "probe_tool",
]
