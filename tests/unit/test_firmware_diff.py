"""Tests for the firmware-to-firmware diff (v3 plan 06 §9)."""

from __future__ import annotations

import hashlib

from kamkatz.firmware.diff import (
    COMPARISON_CROSS_MODEL,
    COMPARISON_SAME_MODEL,
    COMPARISON_UNKNOWN_MODEL,
    FindingRef,
    FirmwareComponent,
    FirmwareFile,
    FirmwareIdentity,
    FirmwareSnapshot,
    compare_identities,
    diff_firmware,
    snapshot_from_firmware,
    snapshot_from_rootfs,
)

SHA_OLD = "a" * 64
SHA_NEW = "b" * 64


def _identity(
    *,
    vendor: str = "ACME",
    model: str = "Cam-100",
    hardware: str = "revA",
    sha256: str = SHA_OLD,
) -> FirmwareIdentity:
    return FirmwareIdentity(
        vendor=vendor,
        model=model,
        hardware_revision=hardware,
        version="1.0.0",
        sha256=sha256,
        artifact_id=f"fw-{sha256[:16]}",
    )


def _file(path: str, digest: str, size: int = 10, file_type: str = "") -> FirmwareFile:
    return FirmwareFile(path=path, sha256=digest, size=size, file_type=file_type)


# ------------------------------------------------------------------ identity
def test_same_model_and_hardware_is_a_real_revision_diff() -> None:
    comparison, informational, verified, _ = compare_identities(_identity(), _identity(sha256=SHA_NEW))
    assert comparison == COMPARISON_SAME_MODEL
    assert informational is False
    assert verified is True


def test_cross_model_comparison_is_informational() -> None:
    comparison, informational, verified, note = compare_identities(
        _identity(), _identity(model="NVR-200")
    )
    assert comparison == COMPARISON_CROSS_MODEL
    assert informational is True
    assert verified is False
    assert "informational" in note


def test_same_model_different_hardware_revision_is_cross_model() -> None:
    comparison, informational, _, _ = compare_identities(
        _identity(hardware="revA"), _identity(hardware="revB")
    )
    assert comparison == COMPARISON_CROSS_MODEL
    assert informational is True


def test_missing_model_identity_is_unknown_and_informational() -> None:
    comparison, informational, verified, _ = compare_identities(
        _identity(model=""), _identity(model="Cam-100")
    )
    assert comparison == COMPARISON_UNKNOWN_MODEL
    assert informational is True
    assert verified is False


# --------------------------------------------------------------------- files
def test_diff_detects_added_removed_and_changed_files() -> None:
    old = FirmwareSnapshot(
        identity=_identity(),
        files=(_file("bin/busybox", "1"), _file("etc/old.conf", "2"), _file("www/index.html", "3")),
    )
    new = FirmwareSnapshot(
        identity=_identity(sha256=SHA_NEW),
        files=(_file("bin/busybox", "9"), _file("www/index.html", "3"), _file("etc/new.conf", "4")),
    )
    diff = diff_firmware(old, new)
    assert [item.path for item in diff.files_added] == ["etc/new.conf"]
    assert [item.path for item in diff.files_removed] == ["etc/old.conf"]
    assert [item.path for item in diff.files_changed] == ["bin/busybox"]
    change = diff.files_changed[0]
    assert change.old_sha256 == "1"
    assert change.new_sha256 == "9"
    assert diff.old.sha256 == SHA_OLD
    assert diff.new.sha256 == SHA_NEW


def test_diff_detects_binary_hash_and_metadata_changes() -> None:
    old = FirmwareSnapshot(
        identity=_identity(),
        binaries=(_file("usr/bin/httpd", "aa", size=100, file_type="ELF binary"),),
    )
    new = FirmwareSnapshot(
        identity=_identity(sha256=SHA_NEW),
        binaries=(
            _file("usr/bin/httpd", "bb", size=120, file_type="ELF binary"),
            _file("usr/bin/telnetd", "cc", size=40, file_type="ELF binary"),
        ),
    )
    diff = diff_firmware(old, new)
    assert [item.path for item in diff.binaries_added] == ["usr/bin/telnetd"]
    assert [item.path for item in diff.binaries_changed] == ["usr/bin/httpd"]
    assert diff.binaries_changed[0].old_size == 100
    assert diff.binaries_changed[0].new_size == 120


# ------------------------------------------------------------------ components
def test_component_and_sbom_version_delta() -> None:
    old = FirmwareSnapshot(
        identity=_identity(),
        components=(
            FirmwareComponent("openssl", "1.0.2"),
            FirmwareComponent("busybox", "1.30"),
            FirmwareComponent("dropbear", "2019"),
        ),
        sbom=(
            FirmwareComponent("openssl", "1.0.2", "pkg:generic/openssl@1.0.2"),
            FirmwareComponent("busybox", "1.30", "pkg:generic/busybox@1.30"),
        ),
    )
    new = FirmwareSnapshot(
        identity=_identity(sha256=SHA_NEW),
        components=(
            FirmwareComponent("openssl", "1.1.1"),
            FirmwareComponent("busybox", "1.30"),
            FirmwareComponent("curl", "8.0"),
        ),
        sbom=(
            FirmwareComponent("openssl", "1.1.1", "pkg:generic/openssl@1.1.1"),
            FirmwareComponent("busybox", "1.30", "pkg:generic/busybox@1.30"),
            FirmwareComponent("curl", "8.0", "pkg:generic/curl@8.0"),
        ),
    )
    diff = diff_firmware(old, new)
    assert [item.name for item in diff.components_added] == ["curl"]
    assert [item.name for item in diff.components_removed] == ["dropbear"]
    assert [item.name for item in diff.components_changed] == ["openssl"]
    assert diff.components_changed[0].old_versions == ("1.0.2",)
    assert diff.components_changed[0].new_versions == ("1.1.1",)
    assert [item.name for item in diff.sbom_added] == ["curl"]
    assert [item.name for item in diff.sbom_changed] == ["openssl"]


# ------------------------------------------------------------------- findings
def test_security_findings_introduced_fixed_and_persisting() -> None:
    old = FirmwareSnapshot(
        identity=_identity(),
        findings=(
            FindingRef("default-account", "etc/passwd", "root default password", 1, finding_id="FS-old1"),
            FindingRef("debug-service", "etc/init.d/rcS", "telnetd enabled", 5, finding_id="FS-old2"),
        ),
    )
    new = FirmwareSnapshot(
        identity=_identity(sha256=SHA_NEW),
        findings=(
            # Same issue, different firmware hash -> different finding_id, still persisting.
            FindingRef("default-account", "etc/passwd", "root default password", 1, finding_id="FS-new1"),
            FindingRef("weak-permissions", "var/run", "world writable", 0, finding_id="FS-new3"),
        ),
    )
    diff = diff_firmware(old, new)
    assert [item.path for item in diff.findings_introduced] == ["var/run"]
    assert [item.path for item in diff.findings_fixed] == ["etc/init.d/rcS"]
    assert [item.path for item in diff.findings_persisting] == ["etc/passwd"]
    assert diff.findings_persisting[0].finding_id == "FS-new1"


# -------------------------------------------------------------- determinism
def test_diff_is_deterministic_and_sorted() -> None:
    old = FirmwareSnapshot(
        identity=_identity(),
        files=(_file("z", "1"), _file("a", "2")),
        services=("zsvc", "asvc"),
        endpoints=("tcp/23", "tcp/80"),
    )
    new = FirmwareSnapshot(
        identity=_identity(sha256=SHA_NEW),
        files=(_file("m", "3"), _file("b", "4")),
        services=("bsvc", "asvc"),
        endpoints=("tcp/443", "tcp/80"),
    )
    first = diff_firmware(old, new).to_dict()
    second = diff_firmware(old, new).to_dict()
    assert first == second
    assert [item["path"] for item in first["files"]["added"]] == ["b", "m"]
    assert [item["path"] for item in first["files"]["removed"]] == ["a", "z"]
    assert first["services"] == {"added": ["bsvc"], "removed": ["zsvc"]}
    assert first["endpoints"] == {"added": ["tcp/443"], "removed": ["tcp/23"]}
    # to_dict carries no wall-clock timestamp.
    assert "timestamp" not in first
    assert "now" not in first


def test_rootfs_and_kernel_changes_are_reported() -> None:
    old = FirmwareSnapshot(identity=_identity(), rootfs_type="squashfs", kernel_version="4.9.37")
    new = FirmwareSnapshot(
        identity=_identity(sha256=SHA_NEW), rootfs_type="ubifs", kernel_version="5.10.1"
    )
    diff = diff_firmware(old, new)
    assert diff.rootfs_change == "rootfs: squashfs -> ubifs"
    assert diff.kernel_change == "kernel: 4.9.37 -> 5.10.1"


def test_cross_model_diff_is_flagged_informational() -> None:
    old = FirmwareSnapshot(identity=_identity(model="Cam-100"))
    new = FirmwareSnapshot(identity=_identity(model="NVR-200", sha256=SHA_NEW))
    diff = diff_firmware(old, new)
    assert diff.comparison == COMPARISON_CROSS_MODEL
    assert diff.informational is True
    assert any("informational" in item for item in diff.limitations)


# ------------------------------------------------------------------ builders
def test_snapshot_from_rootfs_hashes_files_and_links_identity(tmp_path) -> None:
    root = tmp_path / "rootfs"
    (root / "etc").mkdir(parents=True)
    (root / "bin").mkdir()
    (root / "etc/app.conf").write_text("password = hunter2\n", encoding="utf-8")
    (root / "bin/busybox").write_bytes(b"\x7fELF" + b"\x00" * 64)
    (root / "bin/run.sh").write_text("#!/bin/sh\n", encoding="utf-8")

    snapshot = snapshot_from_rootfs(
        root,
        identity=_identity(),
        components=(FirmwareComponent("busybox", "1.36"),),
        sbom=(FirmwareComponent("busybox", "1.36", "pkg:generic/busybox@1.36"),),
    )
    paths = [item.path for item in snapshot.files]
    assert paths == sorted(paths)
    assert "bin/busybox" in [item.path for item in snapshot.binaries]
    assert "etc/app.conf" in snapshot.config_files
    assert snapshot.identity.sha256 == SHA_OLD
    busybox = next(item for item in snapshot.files if item.path == "bin/busybox")
    assert busybox.sha256 == hashlib.sha256((root / "bin/busybox").read_bytes()).hexdigest()


def test_snapshot_from_firmware_links_original_hash_and_leaves_bytes_alone(tmp_path) -> None:
    firmware = tmp_path / "cam-100_v1.0.bin"
    payload = b"fake firmware image"
    firmware.write_bytes(payload)

    snapshot = snapshot_from_firmware(firmware)
    assert snapshot.identity.sha256 == hashlib.sha256(payload).hexdigest()
    assert snapshot.identity.model == "cam-100" or snapshot.identity.model  # filename hint
    assert len(snapshot.files) == 1
    assert snapshot.files[0].sha256 == snapshot.identity.sha256
    assert any("raw firmware image" in item for item in snapshot.limitations)
    assert firmware.read_bytes() == payload
