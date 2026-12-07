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
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from ._paths import is_within
from .filesystem import RootfsInventory, analyze_rootfs

#: Export formats understood by :func:`export_sbom` and :func:`import_sbom`.
SBOM_FORMATS = ("cyclonedx-json", "spdx-json", "simple-json")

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
    """One software component with the evidence that justifies it."""

    name: str
    version: str = ""
    source: str = ""
    identifier: str = ""
    evidence_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "source": self.source,
            "identifier": self.identifier,
            "evidence_path": self.evidence_path,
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
        )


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
                )
            )

    return sorted(components.values(), key=lambda component: (component.name.lower(), component.version))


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
def export_sbom(components: list[SBOMComponent], format: str = "cyclonedx-json") -> str:
    """Serialize components to CycloneDX JSON, SPDX JSON or simple JSON text."""
    if format == "cyclonedx-json":
        document: Any = _cyclonedx(components)
    elif format == "spdx-json":
        document = _spdx(components)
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


def _cyclonedx(components: list[SBOMComponent]) -> dict[str, Any]:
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
                ],
            }
        )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"tools": [{"vendor": "KAMKATZ", "name": "kamkatz"}]},
        "components": entries,
    }


def _spdx(components: list[SBOMComponent]) -> dict[str, Any]:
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
                "comment": f"source={component.source} evidence={component.evidence_path}",
            }
        )
    digest = hashlib.sha256(
        "\n".join(sorted(component.identifier for component in components)).encode("utf-8")
    ).hexdigest()
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "kamkatz-firmware-sbom",
        "documentNamespace": f"https://kamkatz.local/spdx/{digest}",
        "creationInfo": {
            "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "creators": ["Tool: kamkatz"],
        },
        "packages": packages,
    }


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
    return SBOMComponent(
        name=name,
        version=version,
        source=properties.get("kamkatz:source", "imported"),
        identifier=str(item.get("purl") or purl(name, version)),
        evidence_path=properties.get("kamkatz:evidence_path", ""),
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
    return SBOMComponent(
        name=name,
        version=version,
        source="imported",
        identifier=locator or purl(name, version),
        evidence_path="",
    )


def _inside(root: Path, path: Path) -> bool:
    """Reject a joined path that resolves outside the rootfs (defense in depth)."""
    return is_within(root, path) if path.exists() else False


__all__ = [
    "SBOM_FORMATS",
    "SBOMComponent",
    "export_sbom",
    "generate_sbom",
    "import_sbom",
    "parse_shared_library_name",
    "parse_status_manifest",
    "purl",
]
