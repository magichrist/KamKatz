"""Firmware intake: provenance metadata, admission limits and quarantine."""

from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path

import pytest

from kamkatz.firmware.artifacts import FirmwareArtifact, import_artifact, inspect_artifact
from kamkatz.firmware.intake import (
    ACCEPTED,
    QUARANTINED,
    REJECTED,
    IntakeLimits,
    assess_intake,
    intake_artifact,
    quarantine_artifact,
)

PAYLOAD = b"\x1f\x8b" + b"firmware" * 32


def _firmware(tmp_path: Path, name: str = "Hikvision_DS-2CD_V5.5.82_fw.bin") -> Path:
    path = tmp_path / "input" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(PAYLOAD)
    return path


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


# ------------------------------------------------------------------ accepted
def test_accepted_intake_records_provenance_and_keeps_original(tmp_path: Path) -> None:
    path = _firmware(tmp_path)
    before = _digest(path)
    result = intake_artifact(
        path,
        source="vendor download",
        store_dir=tmp_path / "workspace",
        operator="alice",
        claimed_vendor="Hikvision",
        claimed_model="DS-2CD2345",
        claimed_version="5.5.82",
        acquired_at="2026-01-02T03:04:05+00:00",
        license_notes="evaluation only",
        scope_ref="ENG-42",
    )
    assert result.accepted
    artifact = result.artifact
    assert artifact.sha256 == before
    assert artifact.original_filename == path.name
    assert artifact.operator == "alice"
    assert artifact.claimed_vendor == "Hikvision"
    assert artifact.claimed_model == "DS-2CD2345"
    assert artifact.claimed_version == "5.5.82"
    assert artifact.acquired_at == "2026-01-02T03:04:05+00:00"
    assert artifact.license_notes == "evaluation only"
    assert artifact.scope_ref == "ENG-42"
    assert artifact.read_only is True
    assert artifact.permissions_mode == "0400"
    # The original input is byte-for-byte unchanged.
    assert _digest(path) == before
    stored = tmp_path / "workspace" / "artifacts" / artifact.artifact_id / path.name
    assert hashlib.sha256(stored.read_bytes()).hexdigest() == before
    if os.name == "posix":
        assert stat.S_IMODE(stored.stat().st_mode) == 0o400


def test_inspect_carries_metadata_without_storing(tmp_path: Path) -> None:
    path = _firmware(tmp_path)
    artifact = inspect_artifact(path, operator="bob", scope_ref="ENG-7")
    assert artifact.operator == "bob"
    assert artifact.scope_ref == "ENG-7"
    assert artifact.original_filename == path.name
    assert sorted(entry.name for entry in path.parent.iterdir()) == [path.name]


def test_reimport_is_idempotent_and_never_rewrites_read_only_copy(tmp_path: Path) -> None:
    path = _firmware(tmp_path)
    store = tmp_path / "workspace"
    first = import_artifact(path, store_dir=store)
    stored = store / "artifacts" / first.artifact_id / path.name
    inode_before = stored.stat().st_ino
    second = import_artifact(path, store_dir=store)
    assert first.artifact_id == second.artifact_id
    assert stored.stat().st_ino == inode_before
    assert stored.read_bytes() == PAYLOAD


# ------------------------------------------------------------------ quarantine
def test_oversized_file_is_quarantined_not_imported(tmp_path: Path) -> None:
    path = _firmware(tmp_path, "big.bin")
    store = tmp_path / "workspace"
    limits = IntakeLimits(max_size_bytes=8)
    result = intake_artifact(path, store_dir=store, limits=limits)
    assert result.artifact is None
    assert result.quarantine is not None
    assert result.assessment.status == QUARANTINED
    assert any("oversized" in reason for reason in result.quarantine.reasons)
    assert result.quarantine.stored_path == ""  # not copied: it is oversized
    assert result.quarantine.sha256_complete is False
    record = store / "quarantine" / result.quarantine.quarantine_id / "quarantine.json"
    assert json.loads(record.read_text(encoding="utf-8"))["reasons"]
    # Original untouched, no artifact directory created.
    assert path.read_bytes() == PAYLOAD
    assert not (store / "artifacts").exists()


def test_small_quarantined_file_is_copied_read_only(tmp_path: Path) -> None:
    path = _firmware(tmp_path, "evil\nname.bin")
    store = tmp_path / "workspace"
    record = quarantine_artifact(path, store)
    assert record.stored_path
    stored = Path(record.stored_path)
    assert stored.read_bytes() == PAYLOAD
    if os.name == "posix":
        assert stat.S_IMODE(stored.stat().st_mode) == 0o400
    assert path.read_bytes() == PAYLOAD


def test_empty_file_is_quarantined(tmp_path: Path) -> None:
    path = tmp_path / "empty.bin"
    path.write_bytes(b"")
    assessment = assess_intake(path)
    assert assessment.status == QUARANTINED
    assert any("empty" in reason for reason in assessment.reasons)
    assert assess_intake(path, IntakeLimits(allow_empty=True)).status == ACCEPTED


def test_symlink_is_quarantined_and_target_untouched(tmp_path: Path) -> None:
    target = _firmware(tmp_path)
    link = tmp_path / "input" / "link.bin"
    link.symlink_to(target)
    result = intake_artifact(link, store_dir=tmp_path / "workspace")
    assert result.quarantine is not None
    assert any("symlink" in reason for reason in result.quarantine.reasons)
    assert target.read_bytes() == PAYLOAD


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
def test_setuid_bit_is_quarantined(tmp_path: Path) -> None:
    path = _firmware(tmp_path, "suid.bin")
    os.chmod(path, 0o4755)
    assessment = assess_intake(path)
    assert assessment.status == QUARANTINED
    assert any("setuid" in reason for reason in assessment.reasons)


def test_missing_file_is_rejected(tmp_path: Path) -> None:
    result = intake_artifact(tmp_path / "does-not-exist.bin")
    assert result.artifact is None
    assert result.quarantine is None
    assert result.assessment.status == REJECTED
    assert any("does not exist" in reason for reason in result.assessment.reasons)


def test_non_regular_file_is_quarantined(tmp_path: Path) -> None:
    directory = tmp_path / "a-directory"
    directory.mkdir()
    assessment = assess_intake(directory)
    assert assessment.status == QUARANTINED
    assert any("not a regular file" in reason for reason in assessment.reasons)


# ------------------------------------------------------------------ metadata
def test_artifact_metadata_roundtrips_new_fields() -> None:
    artifact = FirmwareArtifact(
        artifact_id="fw-0123456789abcdef",
        sha256="a" * 64,
        original_filename="fw.bin",
        operator="carol",
        claimed_vendor="Dahua",
        claimed_model="NVR5216",
        claimed_version="4.0.0",
        acquired_at="2026-02-03T00:00:00+00:00",
        license_notes="NDA",
        scope_ref="ENG-9",
        read_only=True,
    )
    assert FirmwareArtifact.from_dict(artifact.to_dict()) == artifact
