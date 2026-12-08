"""Firmware artifact import: hashing, size cap, private store, no extraction."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path

import pytest

from kamkatz.firmware.artifacts import (
    DEFAULT_MAX_ARTIFACT_SIZE,
    FirmwareArtifact,
    FirmwareArtifactError,
    artifact_id_for,
    import_artifact,
    inspect_artifact,
    list_artifacts,
    load_artifact,
    model_hint,
    sniff_file_type,
    vendor_hint,
    version_hint,
)


def _firmware(tmp_path: Path, name: str = "fw.bin", payload: bytes = b"\x1f\x8bpayload" * 64) -> Path:
    path = tmp_path / "input" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    return path


# ------------------------------------------------------------------ inspection
def test_inspect_hashes_and_metadata_only(tmp_path: Path) -> None:
    payload = b"\x1f\x8b" + b"firmware" * 100
    path = _firmware(tmp_path, "Hikvision_DS-2CD2345_V5.5.82_firmware.bin", payload)
    artifact = inspect_artifact(path, source="https://vendor.example/fw.bin")
    assert artifact.sha256 == hashlib.sha256(payload).hexdigest()
    assert artifact.sha512 == hashlib.sha512(payload).hexdigest()
    assert artifact.size == len(payload)
    assert artifact.file_type == "gzip compressed data"
    assert artifact.source == "https://vendor.example/fw.bin"
    assert artifact.source_path == str(path)
    assert artifact.artifact_id == artifact_id_for(artifact.sha256)
    assert artifact.vendor_hint == "hikvision"
    assert artifact.model_hint == "DS-2CD2345"
    assert artifact.version_hint == "5.5.82"
    assert artifact.permissions_mode == ""
    # Inspection writes nothing next to the input.
    assert sorted(p.name for p in path.parent.iterdir()) == [path.name]


def test_inspect_missing_and_directory(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        inspect_artifact(tmp_path / "nope.bin")
    with pytest.raises(FirmwareArtifactError):
        inspect_artifact(tmp_path)


def test_size_cap_rejects_oversized(tmp_path: Path) -> None:
    path = _firmware(tmp_path, payload=b"x" * 128)
    with pytest.raises(FirmwareArtifactError, match="above the"):
        inspect_artifact(path, max_size_bytes=64)
    assert inspect_artifact(path, max_size_bytes=128).size == 128


def test_default_size_cap_is_512_mib() -> None:
    assert DEFAULT_MAX_ARTIFACT_SIZE == 512 * 1024 * 1024


def test_escaping_symlink_rejected_and_internal_symlink_allowed(tmp_path: Path) -> None:
    real = _firmware(tmp_path, "real.bin")
    outside = tmp_path / "outside" / "secret.bin"
    outside.parent.mkdir()
    outside.write_bytes(b"outside")
    escaping = tmp_path / "input" / "link.bin"
    escaping.symlink_to(outside)
    with pytest.raises(FirmwareArtifactError, match="symlink escapes"):
        inspect_artifact(escaping)
    internal = tmp_path / "input" / "internal.bin"
    internal.symlink_to(real)
    assert inspect_artifact(internal).sha256 == inspect_artifact(real).sha256


# ------------------------------------------------------------------ private store
@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
def test_import_stores_private_copy_and_metadata(tmp_path: Path) -> None:
    path = _firmware(tmp_path)
    store = tmp_path / "workspace"
    artifact = import_artifact(path, source="operator upload", store_dir=store)
    assert artifact.permissions_mode == "0400"
    assert artifact.read_only is True
    assert artifact.original_filename == path.name
    artifact_dir = store / "artifacts" / artifact.artifact_id
    stored = artifact_dir / path.name
    assert stored.read_bytes() == path.read_bytes()
    assert stat.S_IMODE(stored.stat().st_mode) == 0o400
    assert stat.S_IMODE(artifact_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE((store / "artifacts").stat().st_mode) == 0o700
    assert stat.S_IMODE(store.stat().st_mode) == 0o700
    metadata = json.loads((artifact_dir / "artifact.json").read_text(encoding="utf-8"))
    assert metadata["sha256"] == artifact.sha256
    assert metadata["source"] == "operator upload"
    # Nothing was extracted: only the copy and its metadata exist.
    assert sorted(p.name for p in artifact_dir.iterdir()) == sorted([path.name, "artifact.json"])


def test_import_is_idempotent_and_loadable(tmp_path: Path) -> None:
    path = _firmware(tmp_path)
    store = tmp_path / "workspace"
    first = import_artifact(path, store_dir=store)
    second = import_artifact(path, store_dir=store)
    assert first.artifact_id == second.artifact_id
    assert load_artifact(store, first.artifact_id) == second
    assert [item.artifact_id for item in list_artifacts(store)] == [first.artifact_id]
    assert load_artifact(store, "fw-0000000000000000") is None
    assert list_artifacts(tmp_path / "empty") == []


def test_load_artifact_rejects_traversal_ids(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        load_artifact(tmp_path, "../../etc")
    with pytest.raises(ValueError):
        load_artifact(tmp_path, "..")


def test_artifact_roundtrip_dict() -> None:
    artifact = FirmwareArtifact(
        artifact_id="fw-0123456789abcdef",
        source_path="/tmp/fw.bin",
        source="https://example.invalid/fw.bin",
        sha256="a" * 64,
        sha512="b" * 128,
        size=42,
        file_type="ELF binary",
        architecture="arm",
        vendor_hint="dahua",
        model_hint="IPC-HDW5231R-Z",
        version_hint="2.800.0",
        imported_at="2026-01-01T00:00:00+00:00",
        permissions_mode="0600",
    )
    assert FirmwareArtifact.from_dict(artifact.to_dict()) == artifact
    with pytest.raises(TypeError):
        FirmwareArtifact.from_dict(["not", "a", "mapping"])  # type: ignore[arg-type]


# ------------------------------------------------------------------ helpers
def test_hints_from_filenames() -> None:
    assert vendor_hint("Dahua_NVR5216_firmware.bin") == "dahua"
    assert vendor_hint("unknown_vendor.bin") == ""
    assert model_hint("Hikvision_DS-2CD2345_V5.5.82_firmware.bin") == "DS-2CD2345"
    assert model_hint("firmware_v1.2.3.bin") == ""
    assert version_hint("Hikvision_DS-2CD2345_V5.5.82_firmware.bin") == "5.5.82"
    assert version_hint("no-version-here.bin") == ""


def test_sniff_file_type_by_magic() -> None:
    assert sniff_file_type(b"\x7fELF\x02\x01\x01\x00") == "ELF binary"
    assert sniff_file_type(b"\x1f\x8b\x08") == "gzip compressed data"
    assert sniff_file_type(b"PK\x03\x04rest") == "Zip archive"
    assert sniff_file_type(b"hsqs" + b"\x00" * 10) == "SquashFS filesystem"
    assert sniff_file_type(b"UBI#") == "UBI image"
    assert sniff_file_type(b"070701") == "ASCII cpio archive"
    assert sniff_file_type(b"hello, plain text") == "text"
    assert sniff_file_type(b"\x00\x01\x02\x03") == "data"
