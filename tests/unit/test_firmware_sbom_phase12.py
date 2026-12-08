"""SBOM v3 additions: detection method, version uncertainty, Syft, lineage."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from kamkatz.firmware.sbom import (
    SBOMComponent,
    export_sbom,
    generate_sbom,
    generate_sbom_with_tools,
    import_sbom,
    version_confidence_for,
)


def _write(root: Path, name: str, data: bytes, mode: int = 0o644) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)
    return path


def _rootfs(tmp_path: Path) -> Path:
    root = tmp_path / "rootfs"
    _write(root, "var/lib/opkg/status", b"Package: openssl\nVersion: 1.1.1k-r0\n\n")
    _write(root, "usr/lib/libssl.so.1.1", b"\x7fELF fake")
    _write(
        root,
        "bin/busybox",
        b"\x7fELF\x01\x01\x01" + b"\x00" * 32 + b"BusyBox v1.35.0 (2022) multi-call binary",
        mode=0o755,
    )
    return root


# ------------------------------------------------------------------ preservation
def test_generated_components_carry_detection_method_and_confidence(tmp_path: Path) -> None:
    components = {component.name: component for component in generate_sbom(_rootfs(tmp_path))}
    assert components["openssl"].detection_method == "package-manifest"
    assert components["openssl"].version_confidence == "exact"
    assert components["libssl"].detection_method == "shared-library-filename"
    assert components["libssl"].version_confidence == "uncertain"
    assert components["busybox"].detection_method == "binary-version-banner"


def test_uncertain_library_version_is_not_upgraded(tmp_path: Path) -> None:
    components = [c for c in generate_sbom(_rootfs(tmp_path)) if c.name == "libssl"]
    assert len(components) == 1
    assert components[0].version == "1.1"  # exactly what the soname proves, no more
    assert components[0].version_confidence == "uncertain"


def test_version_confidence_rules() -> None:
    assert version_confidence_for("manifest", "1.2.3") == "exact"
    assert version_confidence_for("binary", "1.2.3") == "exact"
    assert version_confidence_for("library", "1.1") == "uncertain"
    assert version_confidence_for("manifest", "unknown") == "unknown"
    assert version_confidence_for("library", "") == "unknown"


def test_roundtrip_preserves_path_evidence_and_detection(tmp_path: Path) -> None:
    components = [
        SBOMComponent(
            "openssl",
            "1.1.1k",
            "manifest",
            "pkg:generic/openssl@1.1.1k",
            "var/lib/opkg/status",
            "package-manifest",
            "exact",
        )
    ]
    for format in ("cyclonedx-json", "spdx-json", "simple-json"):
        path = tmp_path / f"sbom-{format}.json"
        path.write_text(export_sbom(components, format=format), encoding="utf-8")
        imported = import_sbom(path)
        assert imported[0].evidence_path == "var/lib/opkg/status"
        assert imported[0].detection_method == "package-manifest"
        assert imported[0].version_confidence == "exact"


# ------------------------------------------------------------------ Syft
def test_syft_absent_degrades_gracefully(tmp_path: Path) -> None:
    result = generate_sbom_with_tools(_rootfs(tmp_path), which=lambda _name: None)
    assert result.components  # built-in parsers still ran
    state = result.tool_state("syft")
    assert state is not None and state.available is False
    assert any("not installed" in warning for warning in result.warnings)


def _fake_syft(cyclonedx: dict) -> tuple:
    def which(name: str) -> str | None:
        return "/fake/syft" if name == "syft" else None

    def run(argv, **kwargs):
        if argv[1] == "version":
            return subprocess.CompletedProcess(argv, 0, "syft 1.4.0", "")
        if argv[1] == "--help":
            return subprocess.CompletedProcess(argv, 0, "Usage: syft -o <format>", "")
        assert argv[1].startswith("dir:")
        return subprocess.CompletedProcess(argv, 0, json.dumps(cyclonedx), "")

    return which, run


def test_syft_present_merges_components(tmp_path: Path) -> None:
    document = {
        "bomFormat": "CycloneDX",
        "components": [
            {
                "name": "zlib",
                "version": "1.2.11",
                "purl": "pkg:generic/zlib@1.2.11",
                "properties": [{"name": "kamkatz:evidence_path", "value": "usr/lib/libz.so.1"}],
            }
        ],
    }
    which, run = _fake_syft(document)
    result = generate_sbom_with_tools(_rootfs(tmp_path), which=which, run=run)
    syft_components = [c for c in result.components if c.source == "syft"]
    assert [(c.name, c.version, c.detection_method) for c in syft_components] == [
        ("zlib", "1.2.11", "syft-sbom")
    ]
    assert syft_components[0].version_confidence == "exact"
    assert result.tool_state("syft").version == "1.4.0"


def test_syft_failure_keeps_builtin_sbom(tmp_path: Path) -> None:
    def which(name: str) -> str | None:
        return "/fake/syft" if name == "syft" else None

    def run(argv, **kwargs):
        if argv[1] == "version":
            return subprocess.CompletedProcess(argv, 0, "syft 1.4.0", "")
        if argv[1] == "--help":
            return subprocess.CompletedProcess(argv, 0, "Usage: syft -o <format>", "")
        return subprocess.CompletedProcess(argv, 2, "", "boom")

    result = generate_sbom_with_tools(_rootfs(tmp_path), which=which, run=run)
    assert result.components
    assert any("exited with status 2" in warning for warning in result.warnings)


# ------------------------------------------------------------------ determinism/lineage
def test_component_ordering_is_deterministic(tmp_path: Path) -> None:
    root = _rootfs(tmp_path)
    first = generate_sbom(root)
    second = generate_sbom(root)
    assert [c.to_dict() for c in first] == [c.to_dict() for c in second]
    keys = [(c.name.lower(), c.version, c.source, c.evidence_path) for c in first]
    assert keys == sorted(keys)


def test_export_carries_source_hash_lineage() -> None:
    digest = "b" * 64
    cyclonedx = json.loads(
        export_sbom([SBOMComponent("x", "1")], source_sha256=digest)
    )
    assert cyclonedx["metadata"]["properties"] == [
        {"name": "kamkatz:source_sha256", "value": digest}
    ]
    spdx = json.loads(export_sbom([SBOMComponent("x", "1")], format="spdx-json", source_sha256=digest))
    assert spdx["comment"] == f"kamkatz:source_sha256={digest}"
    assert spdx["creationInfo"]["created"] == "1970-01-01T00:00:00Z"


def test_sbom_result_records_source_hash(tmp_path: Path) -> None:
    digest = "c" * 64
    result = generate_sbom_with_tools(_rootfs(tmp_path), source_sha256=digest, which=lambda _n: None)
    assert result.source_sha256 == digest
    assert result.to_dict()["source_sha256"] == digest
