"""Firmware inventory (v3 plan 06 §5): evidence-only facts and determinism."""

from __future__ import annotations

import struct
from pathlib import Path

from kamkatz.firmware.inventory import (
    BUSYBOX_APPLETS,
    build_firmware_inventory,
    scan_partition_layout,
)


def _elf32(machine: int, *, big_endian: bool = False) -> bytes:
    data = 2 if big_endian else 1
    ident = b"\x7fELF" + bytes([1, data, 1, 0]) + b"\x00" * 8
    order = ">" if big_endian else "<"
    body = struct.pack(
        order + "HHIIIIIHHHHHH",
        2,  # e_type ET_EXEC
        machine,
        1,  # e_version
        0,  # e_entry
        0,  # e_phoff
        0,  # e_shoff
        0,  # e_flags
        52,  # e_ehsize
        0,  # e_phentsize
        0,  # e_phnum
        0,  # e_shentsize
        0,  # e_shnum
        0,  # e_shstrndx
    )
    return ident + body


def _elf64(machine: int) -> bytes:
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    body = struct.pack(
        "<HHIQQQIHHHHHH",
        2,
        machine,
        1,
        0,
        0,
        0,
        0,
        64,
        0,
        0,
        0,
        0,
        0,
    )
    return ident + body


def _write(root: Path, name: str, data: bytes, mode: int = 0o644) -> Path:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)
    return path


def _busybox(root: Path, *, version: bytes = b"BusyBox v1.36.1 (2023-01-01) multi-call binary") -> Path:
    path = _write(
        root,
        "bin/busybox",
        b"\x7fELF\x01\x01\x01" + b"\x00" * 32 + version + b"\x00ls\x00cat\x00sh\x00",
        mode=0o755,
    )
    (root / "bin" / "ls").symlink_to("busybox")
    (root / "bin" / "cat").symlink_to("busybox")
    return path


# ------------------------------------------------------------------ ELF architecture
def test_elf_architecture_endianness_and_class(tmp_path: Path) -> None:
    root = tmp_path / "rootfs"
    _write(root, "bin/arm-app", _elf32(40), mode=0o755)
    _write(root, "bin/mips-app", _elf32(8, big_endian=True), mode=0o755)
    _write(root, "bin/arm64-app", _elf64(183), mode=0o755)

    inventory = build_firmware_inventory(root)
    profiles = {
        (item.architecture, item.endianness, item.elf_class): item.binaries
        for item in inventory.architectures
    }
    assert profiles[("arm", "little", 32)] == 1
    assert profiles[("mips", "big", 32)] == 1
    assert profiles[("aarch64", "little", 64)] == 1


# ------------------------------------------------------------------ BusyBox
def test_busybox_applet_inventory_from_links_and_strings(tmp_path: Path) -> None:
    root = tmp_path / "rootfs"
    _busybox(root)
    inventory = build_firmware_inventory(root)
    assert inventory.busybox.present is True
    assert inventory.busybox.version == "1.36.1"
    assert inventory.busybox.version_uncertain is False
    assert set(inventory.busybox.applets) >= {"ls", "cat", "sh"}
    assert set(inventory.busybox.applets) <= BUSYBOX_APPLETS


def test_busybox_without_banner_stays_uncertain(tmp_path: Path) -> None:
    root = tmp_path / "rootfs"
    _busybox(root, version=b"multi-call binary")
    inventory = build_firmware_inventory(root)
    assert inventory.busybox.present is True
    assert inventory.busybox.version == ""
    assert inventory.busybox.version_uncertain is True


# ------------------------------------------------------------------ OS / metadata
def test_os_distribution_and_build_metadata(tmp_path: Path) -> None:
    root = tmp_path / "rootfs"
    _write(root, "etc/os-release", b'PRETTY_NAME="KamKatz Test OS 1.0"\nID=kamkatz\n')
    _write(root, "etc/build", b"BUILD_DATE=2024-05-01\nSDK=3.2\n")
    inventory = build_firmware_inventory(root)
    assert inventory.distribution == "KamKatz Test OS 1.0"
    assert ("ID", "kamkatz") in inventory.build_metadata
    assert ("SDK", "3.2") in inventory.build_metadata


# ------------------------------------------------------------------ rootfs/partitions
def test_partition_scan_reports_filesystems_in_offset_order(tmp_path: Path) -> None:
    image = tmp_path / "fw.bin"
    payload = bytearray(b"\x00" * 8192)
    payload[100:104] = b"hsqs"
    payload[1024 + 1080 : 1024 + 1082] = b"\x53\xef"
    payload[4096:4100] = b"UBI#"
    image.write_bytes(bytes(payload))

    layout = scan_partition_layout(image)
    assert [entry.offset for entry in layout] == sorted(entry.offset for entry in layout)
    kinds = {entry.kind for entry in layout}
    assert {"squashfs", "ext2/3/4 filesystem", "ubi"} <= kinds

    root = tmp_path / "rootfs"
    root.mkdir()
    inventory = build_firmware_inventory(root, image_path=image)
    assert "squashfs" in inventory.rootfs_types
    assert "ubi" in inventory.rootfs_types


def test_partition_scan_is_bounded(tmp_path: Path) -> None:
    image = tmp_path / "fw.bin"
    image.write_bytes(b"\x00" * 4096 + b"hsqs" + b"\x00" * 4096)
    assert scan_partition_layout(image, max_scan_bytes=4096) == ()
    assert [entry.kind for entry in scan_partition_layout(image, max_scan_bytes=8192)] == ["squashfs"]


# ------------------------------------------------------------------ components
def test_web_rtsp_crypto_ssh_components(tmp_path: Path) -> None:
    root = tmp_path / "rootfs"
    _write(root, "usr/lib/libhttpd.so.2", b"\x7fELF fake")
    _write(root, "usr/lib/liblive555.so.1.0", b"\x7fELF fake")
    _write(root, "lib/libssl.so.1.1", b"\x7fELF fake")
    _write(root, "sbin/dropbear", _elf32(40), mode=0o755)

    inventory = build_firmware_inventory(root)
    assert any("httpd" in item.name for item in inventory.web_servers)
    assert any("live555" in item.name for item in inventory.rtsp_servers)
    assert any("ssl" in item.name for item in inventory.crypto_components)
    assert any("dropbear" in item.name for item in inventory.ssh_components)


def test_certificates_and_trust_store(tmp_path: Path) -> None:
    root = tmp_path / "rootfs"
    _write(root, "etc/ssl/certs/ca-certificates.crt", b"-----BEGIN CERTIFICATE-----\n")
    root.joinpath("etc/ssl/certs/vendor.pem").write_bytes(b"-----BEGIN CERTIFICATE-----\n")
    inventory = build_firmware_inventory(root)
    assert "etc/ssl/certs/ca-certificates.crt" in inventory.certificates
    assert "etc/ssl/certs/ca-certificates.crt" in inventory.trust_stores


# ------------------------------------------------------------------ determinism/lineage
def test_inventory_is_deterministic_and_linked_to_source_hash(tmp_path: Path) -> None:
    root = tmp_path / "rootfs"
    _busybox(root)
    _write(root, "etc/os-release", b'PRETTY_NAME="Test"\n')
    _write(root, "bin/arm-app", _elf32(40), mode=0o755)

    first = build_firmware_inventory(root, source_sha256="a" * 64)
    second = build_firmware_inventory(root, source_sha256="a" * 64)
    assert first.to_dict() == second.to_dict()
    assert first.source_sha256 == "a" * 64
    assert first.to_dict()["source_sha256"] == "a" * 64
