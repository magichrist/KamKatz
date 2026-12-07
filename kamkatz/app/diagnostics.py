"""Tool and dependency diagnostics (``kamkatz doctor``).

Probes every tool KAMKATZ can use - required runtime libraries and optional
external binaries - and reports what was found, its version, and what to do
when it is missing.  Probing is read-only: binaries are asked for their version
with a short timeout and are never otherwise invoked.

Importing this module performs no I/O.
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import shutil
import subprocess
from dataclasses import dataclass
from typing import Any

__all__ = [
    "ToolDiagnostic",
    "diagnose_tools",
    "diagnostics_report",
    "diagnostics_to_dict",
]

MODULE = "module"
BINARY = "binary"


@dataclass(frozen=True, slots=True)
class ToolDiagnostic:
    """The probe result for one tool."""

    name: str
    kind: str
    found: bool
    version: str = ""
    path: str = ""
    required: bool = False
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "found": self.found,
            "version": self.version,
            "path": self.path,
            "required": self.required,
            "note": self.note,
        }


@dataclass(frozen=True, slots=True)
class _ToolSpec:
    name: str
    kind: str
    required: bool = False
    #: distribution name when it differs from the import name (PyYAML -> yaml)
    distribution: str = ""
    #: argv suffix used to read the version; empty means "do not execute"
    version_args: tuple[str, ...] = ()
    hint: str = ""


_SPECS: tuple[_ToolSpec, ...] = (
    # runtime libraries - KAMKATZ cannot start without these
    _ToolSpec("httpx", MODULE, required=True, hint="pip install -e ."),
    _ToolSpec("yaml", MODULE, required=True, distribution="PyYAML", hint="pip install -e ."),
    _ToolSpec("rich", MODULE, required=True, hint="pip install -e ."),
    # optional external tools - each enables one capability
    _ToolSpec("node", BINARY, version_args=("--version",),
              hint="install Node.js to enable screenshot capture"),
    _ToolSpec("playwright", BINARY, version_args=("--version",),
              hint="npm install -g playwright && playwright install chromium"),
    _ToolSpec("nmap", BINARY, version_args=("--version",),
              hint="install nmap to enable NSE metadata workflows"),
    _ToolSpec("binwalk", BINARY, version_args=("--version",),
              hint="install binwalk for firmware extraction"),
    _ToolSpec("emba", BINARY, hint="install EMBA for deeper firmware analysis"),
    _ToolSpec("firmae", BINARY, hint="install FirmAE for firmware emulation"),
    _ToolSpec("ghidra", BINARY, hint="install Ghidra for decompilation handoff"),
    _ToolSpec("msfconsole", BINARY, version_args=("--version",),
              hint="install Metasploit Framework for module discovery"),
    _ToolSpec("tcpdump", BINARY, version_args=("--version",),
              hint="install tcpdump (needs privileges) for packet capture"),
    _ToolSpec("ffprobe", BINARY, version_args=("-version",),
              hint="install ffmpeg to inspect media streams"),
)


def _module_version(spec: _ToolSpec) -> str:
    try:
        return importlib.metadata.version(spec.distribution or spec.name)
    except importlib.metadata.PackageNotFoundError:
        return ""


def _binary_version(path: str, version_args: tuple[str, ...]) -> str:
    if not version_args:
        return ""
    try:
        completed = subprocess.run(
            [path, *version_args],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    output = (completed.stdout or completed.stderr or "").strip().splitlines()
    return output[0].strip() if output else ""


def _probe(spec: _ToolSpec, *, probe_versions: bool) -> ToolDiagnostic:
    if spec.kind == MODULE:
        found_spec = importlib.util.find_spec(spec.name)
        found = found_spec is not None
        path = (found_spec.origin or "") if found_spec is not None else ""
        version = _module_version(spec) if found and probe_versions else ""
    else:
        path = shutil.which(spec.name) or ""
        found = bool(path)
        version = _binary_version(path, spec.version_args) if found and probe_versions else ""
    return ToolDiagnostic(
        name=spec.name,
        kind=spec.kind,
        found=found,
        version=version,
        path=path,
        required=spec.required,
        note="" if found else spec.hint,
    )


def diagnose_tools(*, probe_versions: bool = True) -> list[ToolDiagnostic]:
    """Probe every known tool; required entries first, then optionals by name.

    ``probe_versions=False`` skips executing binaries (useful for fast startup
    checks and for tests that must not spawn processes).
    """
    results = [_probe(spec, probe_versions=probe_versions) for spec in _SPECS]
    required = [r for r in results if r.required]
    optional = sorted((r for r in results if not r.required), key=lambda r: r.name)
    return required + optional


def _summary(diags: list[ToolDiagnostic]) -> dict[str, int]:
    required = [d for d in diags if d.required]
    optional = [d for d in diags if not d.required]
    return {
        "required_found": sum(1 for d in required if d.found),
        "required_missing": sum(1 for d in required if not d.found),
        "optional_found": sum(1 for d in optional if d.found),
        "optional_missing": sum(1 for d in optional if not d.found),
    }


def diagnostics_report(diags: list[ToolDiagnostic] | None = None) -> str:
    """Human-readable report with a next-step hint for every missing tool."""
    rows = diags if diags is not None else diagnose_tools()
    lines: list[str] = ["KAMKATZ tool diagnostics", ""]
    for label, required in (("runtime (required)", True), ("optional tools", False)):
        group = [d for d in rows if d.required is required]
        if not group:
            continue
        lines.append(f"{label}:")
        for diag in group:
            marker = "[ok]" if diag.found else ("[MISSING]" if diag.required else "[--]")
            detail = diag.version or (diag.path if diag.found else diag.note)
            if diag.found and diag.version and diag.path:
                detail = f"{diag.version}  ({diag.path})"
            lines.append(f"  {marker:<9} {diag.name:<12} {detail}".rstrip())
        lines.append("")
    summary = _summary(rows)
    lines.append(
        "summary: "
        f"{summary['required_found']} required found, {summary['required_missing']} required missing; "
        f"{summary['optional_found']} optional found, {summary['optional_missing']} optional missing"
    )
    missing_required = [d for d in rows if d.required and not d.found]
    if missing_required:
        lines.append(
            "next step: install the runtime dependencies with `pip install -e .` "
            f"(missing: {', '.join(d.name for d in missing_required)})"
        )
    return "\n".join(lines)


def diagnostics_to_dict(diags: list[ToolDiagnostic] | None = None) -> dict[str, Any]:
    """Machine-readable form of the whole report (for ``doctor --json``)."""
    rows = diags if diags is not None else diagnose_tools()
    return {"tools": [d.to_dict() for d in rows], "summary": _summary(rows)}
