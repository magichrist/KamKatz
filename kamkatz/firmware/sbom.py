"""Software bill of materials for an extracted firmware rootfs.

Components come from three kinds of evidence, each preserved on the component:

* package manifests (``opkg``/``dpkg`` status, ``apk`` installed database);
* shared-library filenames (``libssl.so.1.1`` -> ``libssl`` 1.1);
* version banners embedded in ELF binaries (``BusyBox v1.36.1``, ...).

Everything is parsed as data with regexes: no library, script or binary from the
firmware is ever loaded or executed.  A component is a *claim backed by a file*,
not a vulnerability finding.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from ._paths import is_within
from .filesystem import RootfsInventory, analyze_rootfs
from .tool_adapters import ToolSpec, ToolState, probe_tool

#: Export formats understood by :func:`export_sbom` and :func:`import_sbom`.
SBOM_FORMATS = ("cyclonedx-json", "spdx-json", "simple-json")

#: How strongly a component version is established by its evidence.
VERSION_CONFIDENCE_LEVELS = ("exact", "uncertain", "unknown")

#: Timestamp used when a caller does not supply one, so exports stay byte-stable.
DETERMINISTIC_TIMESTAMP = "1970-01-01T00:00:00Z"

#: Wall-clock cap for one Syft run.
SYFT_TIMEOUT = 300.0

#: Syft is optional: the adapter degrades to the built-in parsers when absent.
SYFT_SPEC = ToolSpec(
    name="syft",
    binary="syft",
    version_args=("version",),
    help_args=("--help",),
    required_args=(("sbom", ("-o",)),),
)

#: How many binaries are scanned for embedded version strings, and how much of
#: each is read.
DEFAULT_MAX_BINARY_SCANS = 200
DEFAULT_MAX_SCAN_BYTES = 16 * 1024 * 1024

_SO_VERSIONED_RE = re.compile(r"^(?P<name>lib.+?)\.so\.(?P<version>[0-9][0-9A-Za-z.]*)$")
_SO_DASH_RE = re.compile(r"^(?P<name>lib.+?)-(?P<version>\d+(?:\.\d+)+)\.so$")
_PURL_UNSAFE_RE = re.compile(r"[^A-Za-z0-9._+-]+")

_VERSION_STRING_PATTERNS: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("busybox", re.compile(rb"BusyBox v(\d+\.\d+\.\d+[^\s\x00]*)")),
    ("openssl", re.compile(rb"OpenSSL (\d+\.\d+\.\d+[a-z]?(?:[-+][A-Za-z0-9.]+)?)")),
    ("mbedtls", re.compile(rb"mbedTLS (\d+\.\d+\.\d+)")),
)


@dataclass(frozen=True, slots=True)
class SBOMComponent:
    """One software component with the evidence that justifies it.

    ``detection_method`` names *how* the component was found (package manifest,
    shared-library filename, embedded banner, Syft) and ``version_confidence``
    records whether that evidence proves the exact version (``exact``), only a
    partial/ABI version (``uncertain``) or none at all (``unknown``).  A
    component with an uncertain version is never treated as a proven version.
    """

    name: str
    version: str = ""
    source: str = ""
    identifier: str = ""
    evidence_path: str = ""
    detection_method: str = ""
    version_confidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "source": self.source,
            "identifier": self.identifier,
            "evidence_path": self.evidence_path,
            "detection_method": self.detection_method,
            "version_confidence": self.version_confidence,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SBOMComponent:
        if not isinstance(data, dict):
            raise TypeError("SBOM component must be a mapping")
        name = str(data.get("name") or "").strip()
        if not name:
            raise ValueError("SBOM component is missing a name")
        version = str(data.get("version") or "")
        return cls(
            name=name,
            version=version,
            source=str(data.get("source") or ""),
            identifier=str(data.get("identifier") or purl(name, version)),
            evidence_path=str(data.get("evidence_path") or ""),
            detection_method=str(data.get("detection_method") or ""),
            version_confidence=str(data.get("version_confidence") or ""),
        )


def version_confidence_for(source: str, version: str) -> str:
    """Classify how strongly ``source`` establishes ``version``.

    Package manifests and embedded banners name a concrete version, so they are
    ``exact``.  A shared-library filename only encodes the ABI/soname major (for
    example ``libssl.so.1.1``), so it is ``uncertain``.  A missing or
    ``unknown`` version is always ``unknown``.
    """
    text = str(version or "").strip()
    if not text or text.lower() in ("unknown", "n/a", "none"):
        return "unknown"
    if source in ("manifest", "binary", "syft"):
        return "exact"
    return "uncertain"


def purl(name: str, version: str) -> str:
    """A purl-like identifier: ``pkg:generic/<name>@<version>``."""
    safe_name = _PURL_UNSAFE_RE.sub("-", name.strip()).strip("-") or "unknown"
    safe_version = _PURL_UNSAFE_RE.sub("-", version.strip()) if version else ""
    return f"pkg:generic/{safe_name}@{safe_version}" if safe_version else f"pkg:generic/{safe_name}"


def generate_sbom(
    rootfs: RootfsInventory | str | Path | None,
    *,
    max_binary_scans: int = DEFAULT_MAX_BINARY_SCANS,
    max_scan_bytes: int = DEFAULT_MAX_SCAN_BYTES,
) -> list[SBOMComponent]:
    """Collect SBOM components from manifests, libraries and binary banners.
    ``rootfs`` may be an inventory or a path (which is inventoried first, read
    only).  Duplicate name/version pairs collapse to one component, keeping the
    first evidence path in sorted order.
    """
    if rootfs is None:
        return []
    if isinstance(rootfs, (str, Path)):
        rootfs = analyze_rootfs(rootfs)
    root = Path(rootfs.root)
    components: dict[tuple[str, str], SBOMComponent] = {}

    def add(component: SBOMComponent) -> None:
        components.setdefault((component.name.lower(), component.version), component)

    for relative in rootfs.package_manifests:
        path = root / relative
        if not _inside(root, path):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for name, version in parse_status_manifest(text):
            add(
                SBOMComponent(
                    name=name,
                    version=version,
                    source="manifest",
                    identifier=purl(name, version),
                    evidence_path=relative,
                    detection_method="package-manifest",
                    version_confidence=version_confidence_for("manifest", version),
                )
            )

    for relative in rootfs.libraries:
        parsed = parse_shared_library_name(PurePosixPath(relative).name)
        if parsed is None:
            continue
        name, version = parsed
        add(
            SBOMComponent(
                name=name,
                version=version,
                source="library",
                identifier=purl(name, version),
                evidence_path=relative,
                detection_method="shared-library-filename",
                version_confidence=version_confidence_for("library", version),
            )
        )

    for relative in rootfs.binaries[:max_binary_scans]:
        path = root / relative
        if not _inside(root, path):
            continue
        try:
            with open(path, "rb") as handle:
                data = handle.read(max_scan_bytes)
        except OSError:
            continue
        for name, pattern in _VERSION_STRING_PATTERNS:
            match = pattern.search(data)
            if not match:
                continue
            version = match.group(1).decode("utf-8", errors="replace")
            add(
                SBOMComponent(
                    name=name,
                    version=version,
                    source="binary",
                    identifier=purl(name, version),
                    evidence_path=relative,
                    detection_method="binary-version-banner",
                    version_confidence=version_confidence_for("binary", version),
                )
            )

    return sorted(
        components.values(),
        key=lambda component: (
            component.name.lower(),
            component.version,
            component.source,
            component.evidence_path,
        ),
    )


@dataclass(frozen=True, slots=True)
class SBOMResult:
    """Combined SBOM output with tool state and source lineage."""

    components: tuple[SBOMComponent, ...] = ()
    tools: tuple[ToolState, ...] = ()
    source_sha256: str = ""
    warnings: tuple[str, ...] = ()

    def tool_state(self, name: str) -> ToolState | None:
        return next((state for state in self.tools if state.name == name), None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_sha256": self.source_sha256,
            "components": [component.to_dict() for component in self.components],
            "tools": [state.to_dict() for state in self.tools],
            "warnings": list(self.warnings),
        }


def generate_sbom_with_tools(
    rootfs: RootfsInventory | str | Path | None,
    *,
    source_sha256: str = "",
    which=shutil.which,
    run=subprocess.run,
    syft_timeout: float = SYFT_TIMEOUT,
    max_binary_scans: int = DEFAULT_MAX_BINARY_SCANS,
    max_scan_bytes: int = DEFAULT_MAX_SCAN_BYTES,
) -> SBOMResult:
    """Build the SBOM with the built-in parsers plus Syft when it is present.

    Syft is optional.  When it is missing or cannot produce a document the
    built-in components are still returned, the tool state explains why, and a
    warning is recorded - the call never fails because of a missing tool.
    """
    local = generate_sbom(
        rootfs,
        max_binary_scans=max_binary_scans,
        max_scan_bytes=max_scan_bytes,
    )
    state = probe_tool(SYFT_SPEC, which=which, run=run)
    tools = (state,)
    warnings: list[str] = []
    extra: list[SBOMComponent] = []
    if not state.available:
        warnings.append("syft is not installed; only the built-in SBOM parsers ran")
    elif not state.supports("sbom"):
        warnings.append("syft is installed but does not advertise CycloneDX output; skipped")
    else:
        root = _root_path(rootfs)
        if root is None:
            warnings.append("syft was not run because no rootfs path was available")
        else:
            extra, note = _run_syft(root, which=which, run=run, timeout=syft_timeout)
            if note:
                warnings.append(note)

    merged: dict[tuple[str, str, str], SBOMComponent] = {}
    for component in (*local, *extra):
        key = (component.name.lower(), component.version, component.source)
        merged.setdefault(key, component)
    components = tuple(
        sorted(
            merged.values(),
            key=lambda component: (
                component.name.lower(),
                component.version,
                component.source,
                component.evidence_path,
            ),
        )
    )
    return SBOMResult(
        components=components,
        tools=tools,
        source_sha256=source_sha256,
        warnings=tuple(warnings),
    )


def _root_path(rootfs: RootfsInventory | str | Path | None) -> Path | None:
    if rootfs is None:
        return None
    if isinstance(rootfs, RootfsInventory):
        return Path(rootfs.root)
    return Path(rootfs)


def _run_syft(
    root: Path,
    *,
    which,
    run,
    timeout: float,
) -> tuple[list[SBOMComponent], str]:
    """Run Syft for CycloneDX output; return components and a failure note."""
    binary = which("syft")
    if binary is None:
        return [], "syft disappeared from PATH before it could run"
    argv = [binary, f"dir:{root}", "-o", "cyclonedx-json", "-q"]
    try:
        completed = run(
            argv,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return [], f"syft could not run: {exc}"
    if completed.returncode != 0:
        return [], f"syft exited with status {completed.returncode}; built-in SBOM kept"
    try:
        document = json.loads(completed.stdout or "{}")
    except ValueError:
        return [], "syft produced output that is not valid JSON; built-in SBOM kept"
    components: list[SBOMComponent] = []
    for item in document.get("components") or []:
        component = _from_cyclonedx(item)
        if component is None:
            continue
        components.append(
            SBOMComponent(
                name=component.name,
                version=component.version,
                source="syft",
                identifier=component.identifier,
                evidence_path=component.evidence_path,
                detection_method="syft-sbom",
                version_confidence=version_confidence_for("syft", component.version),
            )
        )
    return components, ""


def parse_status_manifest(text: str) -> list[tuple[str, str]]:
    """Parse an opkg/dpkg ``status`` document into ``(package, version)`` pairs."""
    entries: list[tuple[str, str]] = []
    name = ""
    version = ""
    for line in text.splitlines():
        if not line.strip():
            if name:
                entries.append((name, version or "unknown"))
            name = ""
            version = ""
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        if key == "package":
            name = value.strip()
        elif key == "version":
            version = value.strip()
    if name:
        entries.append((name, version or "unknown"))
    return entries


def parse_shared_library_name(filename: str) -> tuple[str, str] | None:
    """Split a shared-library filename into ``(name, version)``.

    ``libssl.so.1.1`` -> ``("libssl", "1.1")``; ``libc-2.31.so`` ->
    ``("libc", "2.31")``.  Unversioned names return ``None``.
    """
    match = _SO_DASH_RE.match(filename)
    if match:
        return match.group("name"), match.group("version")
    match = _SO_VERSIONED_RE.match(filename)
    if match:
        return match.group("name"), match.group("version")
    return None


# ------------------------------------------------------------------ export/import
def export_sbom(
    components: list[SBOMComponent],
    format: str = "cyclonedx-json",
    *,
    source_sha256: str = "",
    created: str = DETERMINISTIC_TIMESTAMP,
) -> str:
    """Serialize components to CycloneDX JSON, SPDX JSON or simple JSON text.

    ``source_sha256`` links the document to the original firmware artifact and
    ``created`` defaults to a fixed timestamp so repeated exports of the same
    components are byte-identical.
    """
    if format == "cyclonedx-json":
        document: Any = _cyclonedx(components, source_sha256=source_sha256)
    elif format == "spdx-json":
        document = _spdx(components, source_sha256=source_sha256, created=created)
    elif format == "simple-json":
        document = [component.to_dict() for component in components]
    else:
        raise ValueError(
            f"unsupported SBOM format: {format!r} (choose from {', '.join(SBOM_FORMATS)})"
        )
    return json.dumps(document, indent=2) + "\n"


def import_sbom(path: str | Path) -> list[SBOMComponent]:
    """Read a CycloneDX, SPDX or simple JSON SBOM into components.

    Malformed entries are skipped, never guessed: an imported SBOM is just as
    untrusted as the firmware it describes.
    """
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    components: list[SBOMComponent] = []
    if isinstance(data, dict) and data.get("bomFormat") == "CycloneDX":
        for item in data.get("components") or []:
            component = _from_cyclonedx(item)
            if component is not None:
                components.append(component)
        return components
    if isinstance(data, dict) and "spdxVersion" in data:
        for item in data.get("packages") or []:
            component = _from_spdx(item)
            if component is not None:
                components.append(component)
        return components
    if isinstance(data, list):
        for item in data:
            try:
                components.append(SBOMComponent.from_dict(item))
            except (TypeError, ValueError):
                continue
        return components
    raise ValueError(
        "unrecognized SBOM document: expected CycloneDX JSON, SPDX JSON or a component list"
    )


def _cyclonedx(components: list[SBOMComponent], *, source_sha256: str = "") -> dict[str, Any]:
    entries = []
    for component in components:
        entries.append(
            {
                "type": "library",
                "bom-ref": component.identifier,
                "name": component.name,
                "version": component.version,
                "purl": component.identifier,
                "properties": [
                    {"name": "kamkatz:source", "value": component.source},
                    {"name": "kamkatz:evidence_path", "value": component.evidence_path},
                    {"name": "kamkatz:detection_method", "value": component.detection_method},
                    {"name": "kamkatz:version_confidence", "value": component.version_confidence},
                ],
            }
        )
    metadata: dict[str, Any] = {"tools": [{"vendor": "KAMKATZ", "name": "kamkatz"}]}
    if source_sha256:
        metadata["properties"] = [{"name": "kamkatz:source_sha256", "value": source_sha256}]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": metadata,
        "components": entries,
    }


def _spdx(
    components: list[SBOMComponent],
    *,
    source_sha256: str = "",
    created: str = DETERMINISTIC_TIMESTAMP,
) -> dict[str, Any]:
    packages = []
    for index, component in enumerate(components):
        packages.append(
            {
                "name": component.name,
                "versionInfo": component.version,
                "SPDXID": f"SPDXRef-Package-{index}",
                "downloadLocation": "NOASSERTION",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": component.identifier,
                    }
                ],
                "comment": (
                    f"source={component.source} evidence={component.evidence_path} "
                    f"detection={component.detection_method} "
                    f"confidence={component.version_confidence}"
                ),
            }
        )
    digest = hashlib.sha256(
        "\n".join(
            sorted(
                [component.identifier for component in components]
                + ([f"source={source_sha256}"] if source_sha256 else [])
            )
        ).encode("utf-8")
    ).hexdigest()
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "kamkatz-firmware-sbom",
        "documentNamespace": f"https://kamkatz.local/spdx/{digest}",
        "comment": f"kamkatz:source_sha256={source_sha256}" if source_sha256 else "",
        "creationInfo": {
            "created": created,
            "creators": ["Tool: kamkatz"],
        },
        "packages": packages,
    }


_COMMENT_FIELDS = ("source", "evidence", "detection", "confidence")


def _comment_fields(comment: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    for token in str(comment or "").split():
        key, sep, value = token.partition("=")
        if sep and key in _COMMENT_FIELDS:
            fields[key] = value
    return fields


def _from_cyclonedx(item: Any) -> SBOMComponent | None:
    if not isinstance(item, dict):
        return None
    name = str(item.get("name") or "").strip()
    if not name:
        return None
    version = str(item.get("version") or "")
    properties = {
        str(prop.get("name")): str(prop.get("value") or "")
        for prop in item.get("properties") or []
        if isinstance(prop, dict)
    }
    evidence_path = properties.get("kamkatz:evidence_path", "")
    if not evidence_path:
        occurrences = (item.get("evidence") or {}).get("occurrences") or []
        for occurrence in occurrences:
            if isinstance(occurrence, dict) and occurrence.get("location"):
                evidence_path = str(occurrence["location"])
                break
    return SBOMComponent(
        name=name,
        version=version,
        source=properties.get("kamkatz:source", "imported"),
        identifier=str(item.get("purl") or purl(name, version)),
        evidence_path=evidence_path,
        detection_method=properties.get("kamkatz:detection_method", ""),
        version_confidence=properties.get("kamkatz:version_confidence", ""),
    )


def _from_spdx(item: Any) -> SBOMComponent | None:
    if not isinstance(item, dict):
        return None
    name = str(item.get("name") or "").strip()
    if not name:
        return None
    version = str(item.get("versionInfo") or "")
    locator = ""
    for reference in item.get("externalRefs") or []:
        if isinstance(reference, dict) and reference.get("referenceType") == "purl":
            locator = str(reference.get("referenceLocator") or "")
            break
    fields = _comment_fields(str(item.get("comment") or ""))
    return SBOMComponent(
        name=name,
        version=version,
        source=fields.get("source", "imported"),
        identifier=locator or purl(name, version),
        evidence_path=fields.get("evidence", ""),
        detection_method=fields.get("detection", ""),
        version_confidence=fields.get("confidence", ""),
    )


def _inside(root: Path, path: Path) -> bool:
    """Reject a joined path that resolves outside the rootfs (defense in depth)."""
    return is_within(root, path) if path.exists() else False


__all__ = [
    "DETERMINISTIC_TIMESTAMP",
    "SBOM_FORMATS",
    "SYFT_SPEC",
    "SYFT_TIMEOUT",
    "VERSION_CONFIDENCE_LEVELS",
    "SBOMComponent",
    "SBOMResult",
    "export_sbom",
    "generate_sbom",
    "generate_sbom_with_tools",
    "import_sbom",
    "parse_shared_library_name",
    "parse_status_manifest",
    "purl",
    "version_confidence_for",
]
