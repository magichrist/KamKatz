"""Code-only tests for offline capture import and inspection."""

from __future__ import annotations

import hashlib

import pytest

from kamkatz.app.audit import AuditLog
from kamkatz.evidence import EvidenceStore
from kamkatz.network.capture.backends import ImportedFileBackend
from kamkatz.network.capture.manifest import load_manifest, verify_capture
from kamkatz.network.capture.models import (
    CaptureBackendError,
    CaptureFilter,
    CaptureLimitError,
    CaptureLimits,
    CaptureRequest,
    CaptureSource,
    CaptureSourceType,
    CaptureStatus,
    CaptureValidationError,
)
from kamkatz.network.capture.pcapng import write_pcapng
from kamkatz.network.capture.service import CaptureService
from kamkatz.scope import ScopePolicy, parse_scope

PACKETS = [b"alpha", b"bravo", b"charlie"]
TIMESTAMPS = [10.0, 11.5, 13.25]


def _capture(tmp_path, name: str = "external.pcapng"):
    path = tmp_path / name
    write_pcapng(path, PACKETS, timestamps=TIMESTAMPS)
    return path


def _request(path):
    return CaptureRequest(
        source=CaptureSource(type=CaptureSourceType.IMPORT),
        output_path=path,
        filter=CaptureFilter(expression="ip or ip6 or arp"),
        limits=CaptureLimits(),
    )


def _scope_policy(tmp_path, authorized: list[str]) -> ScopePolicy:
    scope = parse_scope(
        {
            "schema_version": 1,
            "scope_id": "lab-01",
            "operator": "alice",
            "engagement": "owned camera lab",
            "authorized": authorized,
            "allowed_action_classes": ["passive"],
            "approvals": [{"approver": "alice", "decision": "approved"}],
            "max_hosts": 16,
            "max_requests": 10,
            "rate_limit": 10.0,
            "concurrency": 2,
            "max_response_bytes": 1024,
            "max_duration_seconds": 60,
        }
    )
    return ScopePolicy(scope)


def test_import_backend_needs_no_privileges(tmp_path):
    probe = ImportedFileBackend().probe()
    assert probe.available is True
    assert "privileges" in probe.reason


def test_import_backend_validates_hashes_and_measures(tmp_path):
    capture = _capture(tmp_path)
    backend = ImportedFileBackend()
    result = backend.start(_request(capture))
    assert result.started is True
    imported = backend.imported
    assert imported is not None
    assert imported.format == "pcapng"
    assert imported.size_bytes == capture.stat().st_size
    assert imported.sha256 == hashlib.sha256(capture.read_bytes()).hexdigest()
    assert backend.status().byte_count == imported.size_bytes
    assert backend.stop().stopped is True


def test_import_backend_rejects_missing_empty_and_invalid_files(tmp_path):
    backend = ImportedFileBackend()
    with pytest.raises(CaptureBackendError):
        backend.start(_request(tmp_path / "missing.pcapng"))

    empty = tmp_path / "empty.pcapng"
    empty.write_bytes(b"")
    with pytest.raises(CaptureBackendError):
        backend.start(_request(empty))

    garbage = tmp_path / "garbage.pcapng"
    garbage.write_bytes(b"this is not a capture file")
    with pytest.raises(CaptureBackendError):
        backend.start(_request(garbage))


def test_import_backend_enforces_size_limit(tmp_path):
    capture = _capture(tmp_path)
    backend = ImportedFileBackend(max_bytes=8)
    with pytest.raises(CaptureLimitError):
        backend.start(_request(capture))


def test_service_import_records_manifest_evidence_and_audit(tmp_path):
    capture = _capture(tmp_path)
    store = EvidenceStore(tmp_path / "evidence")
    audit = AuditLog()
    service = CaptureService(tmp_path / "root", evidence_store=store, audit_log=audit)
    job = service.import_file(capture, asset_ids=("asset-7",))

    assert job.status is CaptureStatus.COMPLETE
    manifest = load_manifest(job.manifest_path)
    assert manifest.status.value == "imported"
    assert manifest.asset_ids == ("asset-7",)
    assert manifest.capture.format == "pcapng"
    assert manifest.capture.packet_count is None  # unknown at import, never invented
    assert manifest.capture.dropped_packets is None
    assert manifest.integrity.sha256 == hashlib.sha256(capture.read_bytes()).hexdigest()
    assert verify_capture(capture, manifest) is True

    artifact = store.get(f"capture-{job.capture_id}")
    assert artifact is not None
    assert artifact.redaction_state == "withheld"
    assert artifact.retention_metadata["capture_sha256"] == manifest.integrity.sha256
    assert any(event.metadata.get("action") == "capture.import" for event in audit.events)


def test_import_does_not_require_scope(tmp_path):
    capture = _capture(tmp_path)
    service = CaptureService(
        tmp_path / "root", scope_policy=_scope_policy(tmp_path, ["192.0.2.0/29"])
    )
    job = service.import_file(capture)
    assert job.status is CaptureStatus.COMPLETE


def test_inspect_reports_counts_and_hashes(tmp_path):
    capture = _capture(tmp_path)
    service = CaptureService(tmp_path / "root")
    inspection = service.inspect(capture)
    assert inspection.format == "pcapng"
    assert inspection.record_count == len(PACKETS)
    assert inspection.byte_count == sum(len(packet) for packet in PACKETS)
    assert inspection.file_size == capture.stat().st_size
    assert inspection.first_timestamp == pytest.approx(TIMESTAMPS[0])
    assert inspection.last_timestamp == pytest.approx(TIMESTAMPS[-1])
    assert inspection.truncated is False
    assert inspection.sha256 == hashlib.sha256(capture.read_bytes()).hexdigest()
    assert inspection.interfaces[0].link_type == 1


def test_inspect_flags_truncated_files(tmp_path):
    capture = _capture(tmp_path)
    cut = tmp_path / "cut.pcapng"
    cut.write_bytes(capture.read_bytes()[:-6])
    inspection = CaptureService(tmp_path / "root").inspect(cut)
    assert inspection.truncated is True
    assert inspection.record_count == len(PACKETS) - 1


def test_inspect_rejects_invalid_and_missing_files(tmp_path):
    service = CaptureService(tmp_path / "root")
    garbage = tmp_path / "garbage.bin"
    garbage.write_bytes(b"nope")
    with pytest.raises(CaptureValidationError):
        service.inspect(garbage)
    with pytest.raises(CaptureValidationError):
        service.inspect(tmp_path / "missing.pcapng")
