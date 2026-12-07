"""SBOM generation from manifests/libraries/binaries and import/export formats."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kamkatz.firmware.filesystem import analyze_rootfs
from kamkatz.firmware.sbom import (
    SBOM_FORMATS,
    SBOMComponent,
    export_sbom,
    generate_sbom,
    import_sbom,
    parse_shared_library_name,
    parse_status_manifest,
    purl,
)

OPKG_STATUS = """\
Package: busybox
Version: 1.36.1-r0
Status: install user installed
Architecture: arm

Package: openssl
Version: 1.1.1k-r0

Package: dropbear
Version: 2022.82
"""


def _write(root: Path, name: str, data: bytes, mode: int = 0o644) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)
    return path


def _rootfs(tmp_path: Path) -> Path:
    root = tmp_path / "rootfs"
    _write(root, "var/lib/opkg/status", OPKG_STATUS.encode())
    _write(root, "usr/lib/libssl.so.1.1", b"\x7fELF fake")
    _write(root, "lib/libcrypto.so.1.1.1k", b"\x7fELF fake")
    _write(root, "lib/libc-2.31.so", b"\x7fELF fake")
    _write(root, "usr/lib/libssl.so", b"\x7fELF fake")  # unversioned: ignored
    busybox = _write(
        root,
        "bin/busybox",
        b"\x7fELF\x01\x01\x01"
        + b"\x00" * 32
        + b"BusyBox v1.35.0 (2022-01-01 00:00:00 UTC) multi-call binary"
        + b"\x00OpenSSL 1.1.1w  11 Sep 2023"
        + b"\x00mbedTLS 2.28.1",
        mode=0o755,
    )
    assert busybox.is_file()
    return root


# ------------------------------------------------------------------ parsing
def test_parse_status_manifest() -> None:
    assert parse_status_manifest(OPKG_STATUS) == [
        ("busybox", "1.36.1-r0"),
        ("openssl", "1.1.1k-r0"),
        ("dropbear", "2022.82"),
    ]
    assert parse_status_manifest("Package: x\n") == [("x", "unknown")]
    assert parse_status_manifest("") == []


def test_parse_shared_library_name() -> None:
    assert parse_shared_library_name("libssl.so.1.1") == ("libssl", "1.1")
    assert parse_shared_library_name("libcrypto.so.1.1.1k") == ("libcrypto", "1.1.1k")
    assert parse_shared_library_name("libc-2.31.so") == ("libc", "2.31")
    assert parse_shared_library_name("libstdc++.so.6") == ("libstdc++", "6")
    assert parse_shared_library_name("libssl.so") is None
    assert parse_shared_library_name("busybox") is None


def test_purl_quoting() -> None:
    assert purl("openssl", "1.1.1k") == "pkg:generic/openssl@1.1.1k"
    assert purl("my lib", "") == "pkg:generic/my-lib"


# ------------------------------------------------------------------ generation
def test_generate_sbom_from_manifest_library_and_binary(tmp_path: Path) -> None:
    components = generate_sbom(_rootfs(tmp_path))
    pairs = {(component.name, component.version) for component in components}
    # manifests
    assert ("busybox", "1.36.1-r0") in pairs
    assert ("openssl", "1.1.1k-r0") in pairs
    assert ("dropbear", "2022.82") in pairs
    # library filenames
    assert ("libssl", "1.1") in pairs
    assert ("libcrypto", "1.1.1k") in pairs
    assert ("libc", "2.31") in pairs
    # embedded version banners
    assert ("busybox", "1.35.0") in pairs
    assert ("openssl", "1.1.1w") in pairs
    assert ("mbedtls", "2.28.1") in pairs
    sources = {(component.name, component.source) for component in components}
    assert ("busybox", "manifest") in sources
    assert ("busybox", "binary") in sources
    assert ("libssl", "library") in sources
    assert all(component.identifier.startswith("pkg:generic/") for component in components)
    assert all(component.evidence_path for component in components)
    assert [component.name for component in components] == sorted(
        component.name for component in components
    )


def test_generate_sbom_accepts_inventory_and_none(tmp_path: Path) -> None:
    inventory = analyze_rootfs(_rootfs(tmp_path))
    assert generate_sbom(inventory) == generate_sbom(inventory.root)
    assert generate_sbom(None) == []


def test_generate_sbom_dedupes_same_name_and_version(tmp_path: Path) -> None:
    root = tmp_path / "rootfs"
    _write(root, "lib/libfoo.so.1.2", b"\x7fELF fake")
    _write(root, "usr/lib/libfoo.so.1.2", b"\x7fELF fake")
    components = [c for c in generate_sbom(root) if c.name == "libfoo"]
    assert len(components) == 1
    assert components[0].evidence_path == "lib/libfoo.so.1.2"


# ------------------------------------------------------------------ export/import
def _sample() -> list[SBOMComponent]:
    return [
        SBOMComponent("busybox", "1.36.1", "manifest", "pkg:generic/busybox@1.36.1", "var/lib/opkg/status"),
        SBOMComponent("openssl", "1.1.1k", "library", "pkg:generic/openssl@1.1.1k", "usr/lib/libssl.so.1.1"),
    ]


@pytest.mark.parametrize("format", SBOM_FORMATS)
def test_export_then_import_roundtrip(tmp_path: Path, format: str) -> None:
    components = _sample()
    text = export_sbom(components, format=format)
    json.loads(text)  # always valid JSON
    path = tmp_path / f"sbom-{format}.json"
    path.write_text(text, encoding="utf-8")
    imported = import_sbom(path)
    assert [(c.name, c.version) for c in imported] == [
        ("busybox", "1.36.1"),
        ("openssl", "1.1.1k"),
    ]
    assert all(c.identifier.startswith("pkg:generic/") for c in imported)


def test_export_default_is_cyclonedx() -> None:
    document = json.loads(export_sbom(_sample()))
    assert document["bomFormat"] == "CycloneDX"
    assert document["specVersion"] == "1.5"
    assert document["components"][0]["purl"] == "pkg:generic/busybox@1.36.1"


def test_export_spdx_shape() -> None:
    document = json.loads(export_sbom(_sample(), format="spdx-json"))
    assert document["spdxVersion"] == "SPDX-2.3"
    assert document["SPDXID"] == "SPDXRef-DOCUMENT"
    assert len(document["packages"]) == 2
    assert document["packages"][1]["versionInfo"] == "1.1.1k"


def test_export_unknown_format_raises() -> None:
    with pytest.raises(ValueError, match="unsupported SBOM format"):
        export_sbom(_sample(), format="pdf")


def test_import_skips_malformed_entries(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text(
        json.dumps([{"name": "good", "version": "1"}, {"version": "2"}, "not-a-dict"]),
        encoding="utf-8",
    )
    assert [(c.name, c.version) for c in import_sbom(path)] == [("good", "1")]


def test_import_unknown_document_raises(tmp_path: Path) -> None:
    path = tmp_path / "unknown.json"
    path.write_text(json.dumps({"something": "else"}), encoding="utf-8")
    with pytest.raises(ValueError, match="unrecognized SBOM"):
        import_sbom(path)


def test_component_from_dict_requires_name() -> None:
    with pytest.raises(ValueError):
        SBOMComponent.from_dict({"version": "1"})
    component = SBOMComponent.from_dict({"name": "x", "version": "1"})
    assert component.identifier == "pkg:generic/x@1"
