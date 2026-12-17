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
    "ACCESS_NETWORK",
    "ACCESS_READ_ONLY",
    "ACCESS_STATEFUL",
    "BINARY",
    "CAPABILITY_AVAILABLE",
    "CAPABILITY_UNAVAILABLE",
    "HEALTH_ABSENT",
    "HEALTH_OK",
    "HEALTH_PRESENT",
    "HEALTH_UNKNOWN",
    "MODULE",
    "ToolDiagnostic",
    "diagnose_tools",
    "diagnostics_report",
    "diagnostics_to_dict",
]

MODULE = "module"
BINARY = "binary"

#: Whether the operation a tool enables only reads, mutates state, or reaches
#: the network.  Reported per tool so an operator knows what a capability costs.
ACCESS_READ_ONLY = "read-only"
ACCESS_STATEFUL = "stateful"
ACCESS_NETWORK = "network-active"

#: Coarse availability of the capability the tool provides.
CAPABILITY_AVAILABLE = "available"
CAPABILITY_UNAVAILABLE = "unavailable"

#: Health-check outcomes.  ``absent`` is an honest statement about an optional
#: tool that is simply not installed on this host - it is never a failure.
HEALTH_OK = "ok"
HEALTH_PRESENT = "present"
HEALTH_UNKNOWN = "unknown"
HEALTH_ABSENT = "absent"


@dataclass(frozen=True, slots=True)
class ToolDiagnostic:
    """The probe result for one tool.

    The first seven fields are the original probe result.  The remaining fields
    are the central-registry metadata from the architecture plan (tool identity,
    capability, platform support, tested version window, permissions, license,
    health, access class and the version-detection result) so one object answers
    every question an operator has about a tool.
    """

    name: str
    kind: str
    found: bool
    version: str = ""
    path: str = ""
    required: bool = False
    note: str = ""
    capability: str = ""
    platforms: tuple[str, ...] = ("any",)
    min_tested_version: str = ""
    max_tested_version: str = ""
    permissions: str = "none"
    license_note: str = ""
    health: str = ""
    access: str = ACCESS_READ_ONLY
    version_detection: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "found": self.found,
            "version": self.version,
            "path": self.path,
            "required": self.required,
            "note": self.note,
            "capability": self.capability,
            "platforms": list(self.platforms),
            "min_tested_version": self.min_tested_version,
            "max_tested_version": self.max_tested_version,
            "permissions": self.permissions,
            "license_note": self.license_note,
            "health": self.health,
            "access": self.access,
            "version_detection": self.version_detection,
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
    # -- registry metadata -------------------------------------------------
    capability: str = ""
    platforms: tuple[str, ...] = ("any",)
    min_tested_version: str = ""
    max_tested_version: str = ""
    permissions: str = "none"
    license_note: str = ""
    access: str = ACCESS_READ_ONLY


_SPECS: tuple[_ToolSpec, ...] = (
    # runtime libraries - KAMKATZ cannot start without these
    _ToolSpec(
        "httpx",
        MODULE,
        required=True,
        hint="pip install -e .",
        capability="HTTP client",
        min_tested_version="0.27",
        license_note="BSD-3-Clause",
    ),
    _ToolSpec(
        "yaml",
        MODULE,
        required=True,
        distribution="PyYAML",
        hint="pip install -e .",
        capability="YAML parsing",
        min_tested_version="6.0",
        license_note="MIT",
    ),
    _ToolSpec(
        "rich",
        MODULE,
        required=True,
        hint="pip install -e .",
        capability="terminal rendering",
        min_tested_version="13.7",
        license_note="MIT",
    ),
    # optional external tools - each enables one capability
    _ToolSpec(
        "node",
        BINARY,
        version_args=("--version",),
        hint="install Node.js to enable screenshot capture",
        capability="headless screenshot capture (with playwright)",
        access=ACCESS_STATEFUL,
        license_note="MIT (Node.js)",
    ),
    _ToolSpec(
        "playwright",
        BINARY,
        version_args=("--version",),
        hint="npm install -g playwright && playwright install chromium",
        capability="browser automation for screenshots",
        access=ACCESS_NETWORK,
        license_note="Apache-2.0",
    ),
    _ToolSpec(
        "nmap",
        BINARY,
        version_args=("--version",),
        hint="install nmap to enable NSE metadata workflows",
        capability="NSE metadata and service discovery",
        access=ACCESS_NETWORK,
        permissions="raw sockets or root for SYN/UDP scans",
        license_note="Nmap Public Source License (not OSI-approved)",
    ),
    _ToolSpec(
        "binwalk",
        BINARY,
        version_args=("--version",),
        hint="install binwalk for firmware extraction",
        capability="firmware extraction",
        license_note="MIT",
    ),
    _ToolSpec(
        "emba",
        BINARY,
        hint="install EMBA for deeper firmware analysis",
        capability="deep firmware analysis",
        platforms=("linux",),
        permissions="may need root to mount firmware images",
        license_note="GPL-3.0",
    ),
    _ToolSpec(
        "firmae",
        BINARY,
        hint="install FirmAE for firmware emulation",
        capability="firmware emulation",
        platforms=("linux",),
        permissions="root and Docker for emulation",
        access=ACCESS_STATEFUL,
        license_note="GPL-3.0",
    ),
    _ToolSpec(
        "ghidra",
        BINARY,
        hint="install Ghidra for decompilation handoff",
        capability="decompilation handoff",
        license_note="Apache-2.0",
    ),
    _ToolSpec(
        "msfconsole",
        BINARY,
        version_args=("--version",),
        hint="install Metasploit Framework for module discovery",
        capability="Metasploit module discovery",
        access=ACCESS_NETWORK,
        min_tested_version="6.0",
        license_note="BSD-3-Clause",
    ),
    _ToolSpec(
        "tcpdump",
        BINARY,
        version_args=("--version",),
        hint="install tcpdump (needs privileges) for packet capture",
        capability="packet capture",
        platforms=("darwin", "linux"),
        access=ACCESS_NETWORK,
        permissions="root or CAP_NET_RAW",
        license_note="BSD-3-Clause",
    ),
    _ToolSpec(
        "ffprobe",
        BINARY,
        version_args=("-version",),
        hint="install ffmpeg to inspect media streams",
        capability="media stream inspection",
        license_note="LGPL-2.1+ (FFmpeg)",
    ),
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


def _version_detection(*, found: bool, probe_versions: bool, has_version_args: bool, version: str) -> str:
    """Honest label for how the version field was (or was not) obtained."""
    if not found:
        return "unavailable"
    if not probe_versions:
        return "not-probed"
    if not has_version_args:
        return "not-supported"
    return "reported" if version else "failed"


def _health(*, found: bool, version: str, detection: str) -> str:
    """Health-check result: absent is honest, never a failure for optional tools."""
    if not found:
        return HEALTH_ABSENT
    if version:
        return HEALTH_OK
    if detection in {"failed", "not-supported"}:
        return HEALTH_UNKNOWN
    return HEALTH_PRESENT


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
    detection = _version_detection(
        found=found,
        probe_versions=probe_versions,
        has_version_args=bool(spec.version_args),
        version=version,
    )
    return ToolDiagnostic(
        name=spec.name,
        kind=spec.kind,
        found=found,
        version=version,
        path=path,
        required=spec.required,
        note="" if found else spec.hint,
        capability=CAPABILITY_AVAILABLE if found else CAPABILITY_UNAVAILABLE,
        platforms=spec.platforms,
        min_tested_version=spec.min_tested_version,
        max_tested_version=spec.max_tested_version,
        permissions=spec.permissions,
        license_note=spec.license_note,
        health=_health(found=found, version=version, detection=detection),
        access=spec.access,
        version_detection=detection,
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
            tags = [diag.access] if diag.access else []
            if diag.health:
                tags.append(f"health={diag.health}")
            suffix = f"  [{' '.join(tags)}]" if tags else ""
            lines.append(f"  {marker:<9} {diag.name:<12} {detail}{suffix}".rstrip())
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
