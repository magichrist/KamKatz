"""Offline firmware analysis orchestration.

Runs the static workspace pipeline over one imported artifact::

    artifact -> binwalk extraction -> rootfs inventory -> ELF inventory -> SBOM -> findings

Every stage degrades gracefully.  A missing tool, an empty extraction or a
truncated tree becomes a recorded limitation, never a silent success.  No
firmware code is executed, and dynamic analysis is never claimed: emulation is
a separate, explicitly gated workflow and ``dynamic_analysis`` stays ``False``
unless it actually ran.
"""

from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ._paths import secure_dir, secure_write_text
from .artifacts import DEFAULT_WORKSPACE, FirmwareArtifact, check_store_component, utc_now
from .elf_inventory import ELFInfo, inventory_elf, summarize_elf_inventory
from .extraction import BinwalkRunner, ExtractionResult
from .filesystem import RootfsInventory, analyze_rootfs
from .inventory import FirmwareInventory, build_firmware_inventory
from .sbom import SBOMComponent, generate_sbom, generate_sbom_with_tools

#: Only the offline static profile exists in this build.
DEFAULT_PROFILE = "offline"
#: Subdirectory of the workspace holding stored analysis documents.
ANALYSES_SUBDIR = "analyses"
#: Subdirectory of the workspace holding extraction trees.
EXTRACTIONS_SUBDIR = "extractions"
#: External tools whose availability is reported (never assumed).
FIRMWARE_TOOLS = (
    "binwalk",
    "emba",
    "firmae",
    "ghidra",
    "readelf",
    "file",
    "strings",
    "objdump",
    "unsquashfs",
    "7z",
    "tar",
    "cpio",
)

#: Directory names that mark an extracted root filesystem.
_ROOTFS_MARKERS = ("etc", "bin", "sbin", "usr", "lib", "var", "www", "htdocs")
_ROOTFS_MAX_DEPTH = 4
_CLEARTEXT_SERVICES = frozenset({"telnetd", "telnet", "ftpd", "ftp", "tftpd", "tftp"})

_SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(frozen=True, slots=True)
class FirmwareFinding:
    """One static observation with the evidence that produced it."""

    finding_id: str
    title: str
    severity: str = "info"
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "title": self.title,
            "severity": self.severity,
            "evidence": self.evidence,
        }


@dataclass(frozen=True, slots=True)
class FirmwareAnalysis:
    """Complete static workspace result for one artifact.

    ``dynamic_analysis`` is always ``False`` here: no emulation ran, so no
    dynamic claim is made.  ``limitations`` records every stage that could not
    run or was truncated.
    """

    analysis_id: str
    artifact: FirmwareArtifact
    profile: str = DEFAULT_PROFILE
    extraction: ExtractionResult | None = None
    elf_inventory: tuple[ELFInfo, ...] = ()
    rootfs: RootfsInventory | None = None
    sbom: tuple[SBOMComponent, ...] = ()
    inventory: FirmwareInventory | None = None
    findings: tuple[FirmwareFinding, ...] = ()
    tool_availability: dict[str, bool] = field(default_factory=dict)
    limitations: tuple[str, ...] = ()
    dynamic_analysis: bool = False
    created_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "analysis_id": self.analysis_id,
            "profile": self.profile,
            "dynamic_analysis": self.dynamic_analysis,
            "created_at": self.created_at,
            "artifact": self.artifact.to_dict(),
            # Top-level pointers so sibling firmware commands (secrets, correlate,
            # handoff) can resolve this document without knowing the nested shape.
            "firmware_path": self.artifact.source_path,
            "rootfs_path": self.rootfs.root if self.rootfs is not None else "",
            "extraction": self.extraction.to_dict() if self.extraction is not None else None,
            "elf_inventory": [entry.to_dict() for entry in self.elf_inventory],
            "elf_summary": summarize_elf_inventory(self.elf_inventory),
            "rootfs": self.rootfs.to_dict() if self.rootfs is not None else None,
            "sbom": [component.to_dict() for component in self.sbom],
            "inventory": self.inventory.to_dict() if self.inventory is not None else None,
            "findings": [finding.to_dict() for finding in self.findings],
            "tool_availability": dict(sorted(self.tool_availability.items())),
            "limitations": list(self.limitations),
        }


def tool_availability() -> dict[str, bool]:
    """Which optional firmware tools exist on this host right now."""
    return {name: shutil.which(name) is not None for name in FIRMWARE_TOOLS}


def analyze_artifact(
    artifact: FirmwareArtifact,
    profile: str = DEFAULT_PROFILE,
    *,
    workspace: str | Path = DEFAULT_WORKSPACE,
    extract: bool = True,
    runner: BinwalkRunner | None = None,
    use_syft: bool = False,
) -> FirmwareAnalysis:
    """Run the static workspace pipeline for one artifact.

    ``runner`` may be injected (tests use a fake); by default a real
    :class:`BinwalkRunner` is used, and when binwalk is absent the extraction
    stage records a limitation instead of failing the analysis.
    """
    workspace = Path(workspace)
    analysis_id = make_analysis_id(artifact, profile)
    limitations: list[str] = []
    if profile != DEFAULT_PROFILE:
        limitations.append(
            f"profile {profile!r} is not available in this build; only offline static analysis ran"
        )
    limitations.append("no firmware code was executed: static inspection only")
    limitations.append("dynamic analysis was not performed (no emulation ran)")

    extraction: ExtractionResult | None = None
    extracted_root: Path | None = None
    if not extract:
        limitations.append("extraction disabled by the caller")
    else:
        runner = runner or BinwalkRunner()
        if not runner.available():
            limitations.append(runner.missing_message())
        else:
            extraction_dir = secure_dir(workspace / EXTRACTIONS_SUBDIR / analysis_id)
            extraction = runner.extract(Path(artifact.source_path), extraction_dir)
            limitations.extend(extraction.errors)
            limitations.extend(extraction.warnings)
            if extraction.truncated:
                limitations.append("extraction was truncated by the configured limits")
            if extraction.extracted_root:
                candidate = Path(extraction.extracted_root)
                if candidate.is_dir():
                    extracted_root = candidate

    rootfs: RootfsInventory | None = None
    elf_inventory: tuple[ELFInfo, ...] = ()
    sbom: tuple[SBOMComponent, ...] = ()
    inventory: FirmwareInventory | None = None
    if extracted_root is None:
        if extraction is not None:
            limitations.append("extraction produced no files to analyse")
    else:
        rootfs_dir = _find_rootfs(extracted_root)
        if rootfs_dir is None:
            limitations.append("no filesystem layout found in the extraction; rootfs analysis skipped")
        else:
            if rootfs_dir == extracted_root:
                limitations.append(
                    "no standard rootfs layout detected; inventorying the extraction tree as-is"
                )
            rootfs = analyze_rootfs(rootfs_dir)
            if rootfs.truncated:
                limitations.append("rootfs inventory was truncated by the configured limits")
            limitations.extend(rootfs.warnings)
            elf_inventory = tuple(inventory_elf(rootfs_dir))
            if use_syft:
                sbom_result = generate_sbom_with_tools(rootfs, source_sha256=artifact.sha256)
                sbom = sbom_result.components
                limitations.extend(sbom_result.warnings)
            else:
                sbom = tuple(generate_sbom(rootfs))
            inventory = build_firmware_inventory(
                rootfs_dir,
                source_sha256=artifact.sha256,
                image_path=artifact.source_path or None,
                elf_entries=elf_inventory,
                components=sbom,
            )
            limitations.extend(inventory.warnings)

    findings = _build_findings(rootfs, elf_inventory)
    return FirmwareAnalysis(
        analysis_id=analysis_id,
        artifact=artifact,
        profile=profile,
        extraction=extraction,
        elf_inventory=elf_inventory,
        rootfs=rootfs,
        sbom=sbom,
        inventory=inventory,
        findings=findings,
        tool_availability=tool_availability(),
        limitations=tuple(dict.fromkeys(limitations)),
        dynamic_analysis=False,
        created_at=utc_now(),
    )


def make_analysis_id(artifact: FirmwareArtifact, profile: str = DEFAULT_PROFILE) -> str:
    """Deterministic analysis id: artifact prefix plus a sanitized profile."""
    safe_profile = re.sub(r"[^A-Za-z0-9_.-]+", "-", profile).strip("-.") or DEFAULT_PROFILE
    return f"fa-{artifact.sha256[:12]}-{safe_profile}"


def analysis_path(workspace: str | Path, analysis_id: str) -> Path:
    """Path of the stored analysis document, rejecting traversal in the id."""
    component = check_store_component(analysis_id)
    return Path(workspace) / ANALYSES_SUBDIR / f"{component}.json"


def save_analysis(analysis: FirmwareAnalysis, workspace: str | Path = DEFAULT_WORKSPACE) -> Path:
    """Persist the analysis document with ``0600`` permissions."""
    path = analysis_path(workspace, analysis.analysis_id)
    secure_write_text(path, json.dumps(analysis.to_dict(), indent=2) + "\n")
    return path


def load_analysis_document(workspace: str | Path, analysis_id: str) -> dict[str, Any] | None:
    """Load one stored analysis document, or ``None`` when absent/corrupt."""
    path = analysis_path(workspace, analysis_id)
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def summarize_analysis(analysis: FirmwareAnalysis) -> dict[str, Any]:
    """Small operator-facing digest of one analysis."""
    severities: dict[str, int] = {}
    for finding in analysis.findings:
        severities[finding.severity] = severities.get(finding.severity, 0) + 1
    highest = max(
        (finding.severity for finding in analysis.findings),
        key=lambda severity: _SEVERITY_RANK.get(severity, -1),
        default="none",
    )
    return {
        "analysis_id": analysis.analysis_id,
        "artifact_id": analysis.artifact.artifact_id,
        "dynamic_analysis": analysis.dynamic_analysis,
        "extraction_entries": len(analysis.extraction.entries) if analysis.extraction else 0,
        "files_extracted": analysis.extraction.files_extracted if analysis.extraction else 0,
        "extraction_truncated": bool(analysis.extraction and analysis.extraction.truncated),
        "rootfs_files": analysis.rootfs.total_files if analysis.rootfs else 0,
        "elf_binaries": len(analysis.elf_inventory),
        "sbom_components": len(analysis.sbom),
        "init_services": len(analysis.rootfs.services) if analysis.rootfs else 0,
        "findings": len(analysis.findings),
        "highest_severity": highest,
        "limitations": len(analysis.limitations),
    }


# ------------------------------------------------------------------ internals
def _find_rootfs(root: Path) -> Path | None:
    """Pick the directory most likely to be the extracted root filesystem."""
    best: tuple[int, int, str, Path] | None = None
    stack: list[tuple[Path, int]] = [(root, 0)]
    while stack:
        directory, depth = stack.pop()
        try:
            children = [child for child in directory.iterdir() if child.is_dir() and not child.is_symlink()]
        except OSError:
            continue
        names = {child.name for child in children}
        score = sum(1 for marker in _ROOTFS_MARKERS if marker in names)
        if "etc" in names:
            score += 2
        if score > 0:
            candidate = (score, -depth, str(directory), directory)
            if best is None or candidate[:3] > best[:3]:
                best = candidate
        if depth < _ROOTFS_MAX_DEPTH:
            stack.extend((child, depth + 1) for child in children)
    if best is not None:
        return best[3]
    # Fall back to the extraction root only when it holds something analysable.
    try:
        if any(entry.is_file() for entry in root.iterdir()):
            return root
    except OSError:
        return None
    return None


def _build_findings(
    rootfs: RootfsInventory | None, elf_inventory: tuple[ELFInfo, ...]
) -> tuple[FirmwareFinding, ...]:
    findings: list[FirmwareFinding] = []

    def add(title: str, severity: str, evidence: str) -> None:
        findings.append(
            FirmwareFinding(
                finding_id=f"FW-{len(findings) + 1:03d}",
                title=title,
                severity=severity,
                evidence=evidence,
            )
        )

    if rootfs is not None:
        if rootfs.private_keys:
            add(
                "Private key material shipped in firmware",
                "high",
                f"{len(rootfs.private_keys)} private key file(s), e.g. {rootfs.private_keys[0]}",
            )
        cleartext = sorted(set(rootfs.services) & _CLEARTEXT_SERVICES)
        if cleartext:
            add(
                "Cleartext remote service enabled at boot",
                "medium",
                "init scripts start: " + ", ".join(cleartext),
            )
        if rootfs.web_roots:
            add(
                "Embedded web interface present",
                "info",
                "web root(s): " + ", ".join(rootfs.web_roots[:5]),
            )
        if rootfs.package_manifests:
            add(
                "Package manifest present (SBOM evidence)",
                "info",
                ", ".join(rootfs.package_manifests[:5]),
            )
    if elf_inventory:
        summary = summarize_elf_inventory(elf_inventory)
        hardening = summary["hardening"]
        if hardening["nx_disabled"]:
            add(
                "ELF binaries without NX",
                "low",
                f"{hardening['nx_disabled']} of {summary['total']} binaries have an executable stack",
            )
        if hardening["canary_present"] < summary["total"]:
            add(
                "ELF binaries without stack canaries",
                "low",
                f"{summary['total'] - hardening['canary_present']} of {summary['total']} "
                "binaries show no stack-canary symbol",
            )
        if hardening["pie_enabled"] == 0:
            add(
                "No PIE executables",
                "info",
                f"0 of {summary['total']} ELF binaries are position-independent executables",
            )
    return tuple(findings)


__all__ = [
    "ANALYSES_SUBDIR",
    "DEFAULT_PROFILE",
    "EXTRACTIONS_SUBDIR",
    "FIRMWARE_TOOLS",
    "FirmwareAnalysis",
    "FirmwareFinding",
    "analysis_path",
    "analyze_artifact",
    "load_analysis_document",
    "make_analysis_id",
    "save_analysis",
    "summarize_analysis",
    "tool_availability",
]
