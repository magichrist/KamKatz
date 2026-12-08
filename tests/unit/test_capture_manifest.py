"""Code-only tests for capture manifests and streaming integrity."""

from __future__ import annotations

import json
import os

import pytest

from kamkatz.network.capture.manifest import (
    CaptureManifest,
    CaptureManifestCounters,
    CaptureManifestIntegrity,
    CaptureManifestSource,
    CaptureManifestTiming,
    CaptureManifestTool,
    CaptureSegmentIntegrity,
    ManifestStatus,
    aggregate_segment_hash,
    hash_capture_file,
    integrity_for_files,
    load_manifest,
    verify_capture,
    write_manifest,
)
from kamkatz.network.capture.models import (
    CaptureManifestError,
    CaptureSourceType,
)


def _manifest(**overrides) -> CaptureManifest:
    values = {
        "capture_id": "cap-1",
        "asset_ids": ("asset-1",),
        "scope_id": "lab-01",
        "source": CaptureManifestSource(
            type=CaptureSourceType.INTERFACE,
            interface_id="mac-aabbccddeeff",
            interface_name_at_capture="en0",
            link_type="ethernet",
            visibility_note="host-local capture",
        ),
        "timing": CaptureManifestTiming(started_at="2026-01-01T00:00:00Z"),
        "capture": CaptureManifestCounters(
            format="pcapng", filter="tcp port 554", snaplen=128, packet_count=2, byte_count=64
        ),
        "integrity": CaptureManifestIntegrity(sha256="0" * 64, size_bytes=64),
        "tool": CaptureManifestTool(
            kamkatz_version="0.1.0", backend="dumpcap", backend_version="4.2.2"
        ),
        "status": ManifestStatus.RUNNING,
    }
    values.update(overrides)
    return CaptureManifest(**values)


def test_manifest_roundtrip(tmp_path):
    manifest = _manifest()
    path = tmp_path / "manifest.json"
    write_manifest(path, manifest)
    assert load_manifest(path) == manifest


def test_manifest_shape_matches_blueprint(tmp_path):
    path = tmp_path / "manifest.json"
    write_manifest(path, _manifest())
    document = json.loads(path.read_text())
    assert list(document) == [
        "schema_version",
        "capture_id",
        "asset_ids",
        "scope_id",
        "operator",
        "source",
        "timing",
        "capture",
        "integrity",
        "tool",
        "status",
    ]
    assert document["schema_version"] == "1.0"
    assert document["capture"]["dropped_packets"] is None


@pytest.mark.skipif(os.name != "posix", reason="file modes are POSIX-only")
def test_manifest_is_private(tmp_path):
    path = tmp_path / "private" / "manifest.json"
    write_manifest(path, _manifest())
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.parent.stat().st_mode & 0o777 == 0o700


def test_verify_capture_detects_modification(tmp_path):
    artifact = tmp_path / "capture.pcapng"
    artifact.write_bytes(b"authentic capture bytes")
    digest, size = hash_capture_file(artifact)
    manifest = _manifest(integrity=CaptureManifestIntegrity(sha256=digest, size_bytes=size))
    assert verify_capture(artifact, manifest) is True
    artifact.write_bytes(b"tampered capture bytes")
    assert verify_capture(artifact, manifest) is False
    assert verify_capture(tmp_path / "missing.pcapng", manifest) is False


def test_verify_capture_requires_recorded_hash(tmp_path):
    artifact = tmp_path / "capture.pcapng"
    artifact.write_bytes(b"data")
    assert verify_capture(artifact, _manifest(integrity=CaptureManifestIntegrity())) is False


def test_segment_integrity_and_aggregate_verification(tmp_path):
    directory = tmp_path / "ring"
    directory.mkdir()
    first = directory / "cap_00001.pcapng"
    second = directory / "cap_00002.pcapng"
    first.write_bytes(b"first segment")
    second.write_bytes(b"second segment")

    integrity = integrity_for_files([first, second])
    assert len(integrity.segments) == 2
    assert integrity.size_bytes == len(b"first segment") + len(b"second segment")
    assert integrity.sha256 == aggregate_segment_hash(integrity.segments)
    manifest = _manifest(integrity=integrity)

    assert verify_capture(directory, manifest) is True
    assert verify_capture(first, manifest) is True
    second.write_bytes(b"tampered segment")
    assert verify_capture(directory, manifest) is False


def test_single_file_integrity_has_no_segments(tmp_path):
    artifact = tmp_path / "one.pcapng"
    artifact.write_bytes(b"single file")
    integrity = integrity_for_files([artifact])
    assert integrity.segments == ()
    assert integrity.size_bytes == len(b"single file")
    assert integrity.sha256 == hash_capture_file(artifact)[0]


def test_empty_integrity_for_no_files():
    integrity = integrity_for_files([])
    assert integrity == CaptureManifestIntegrity()


def test_load_manifest_rejects_invalid_documents(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not json")
    with pytest.raises(CaptureManifestError):
        load_manifest(path)
    path.write_text(json.dumps({"schema_version": "99.0"}))
    with pytest.raises(CaptureManifestError):
        load_manifest(path)
    with pytest.raises(CaptureManifestError):
        load_manifest(tmp_path / "absent.json")


def test_manifest_rejects_unknown_status_and_bad_hash():
    with pytest.raises(CaptureManifestError):
        _manifest(status="banana")
    with pytest.raises(CaptureManifestError):
        CaptureManifestIntegrity(sha256="xyz")
    with pytest.raises(CaptureManifestError):
        _manifest(schema_version="2.0")


def test_segment_validation():
    with pytest.raises(CaptureManifestError):
        CaptureSegmentIntegrity(name="", sha256="0" * 64, size_bytes=1)
    with pytest.raises(CaptureManifestError):
        CaptureSegmentIntegrity(name="a.pcapng", sha256="0" * 64, size_bytes=-1)
