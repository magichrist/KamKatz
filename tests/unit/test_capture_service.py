"""Code-only tests for capture service orchestration."""

from __future__ import annotations

from collections import namedtuple
from pathlib import Path

import pytest

from kamkatz.app.audit import AuditLog
from kamkatz.evidence import EvidenceStore
from kamkatz.network.capture import service as service_module
from kamkatz.network.capture.backends import (
    BackendProbe,
    BackendStartResult,
    BackendStatus,
    BackendStopResult,
)
from kamkatz.network.capture.filters import compile_filter
from kamkatz.network.capture.interfaces import InterfaceInfo
from kamkatz.network.capture.manifest import ManifestStatus, load_manifest, verify_capture
from kamkatz.network.capture.models import (
    CaptureBackendError,
    CaptureFilter,
    CaptureInterfaceError,
    CaptureLimits,
    CaptureScopeError,
    CaptureStatus,
    CaptureValidationError,
)
from kamkatz.network.capture.pcapng import write_pcapng
from kamkatz.network.capture.service import CaptureService
from kamkatz.scope import ScopePolicy, parse_scope

FILTER = CaptureFilter(expression="host 192.0.2.5")
Usage = namedtuple("Usage", "total used free")


class FakeBackend:
    name = "fake"
    version = "1.0"

    def __init__(self, *, available: bool = True, start_error: Exception | None = None):
        self.available = available
        self.start_error = start_error
        self.stop_error: Exception | None = None
        self.request = None
        self.running = False
        self.stopped = False
        self.packet_count: int | None = None
        self.dropped_packets: int | None = None
        self.rotation_segments: tuple[str, ...] = ()

    def probe(self) -> BackendProbe:
        return BackendProbe(
            available=self.available,
            reason="fake backend ready" if self.available else "fake backend missing",
            version=self.version,
        )

    def start(self, request) -> BackendStartResult:
        if self.start_error is not None:
            raise self.start_error
        self.request = request
        self.running = True
        write_pcapng(request.output_path, [b"packet-one", b"packet-two"], timestamps=[1.0, 2.0])
        return BackendStartResult(
            started=True,
            output_path=str(request.output_path),
            pid=4242,
            command=("fake",),
            message="fake started",
        )

    def stop(self) -> BackendStopResult:
        if self.stop_error is not None:
            raise self.stop_error
        self.stopped = True
        self.running = False
        return BackendStopResult(stopped=True, exit_code=0, message="fake stopped")

    def status(self) -> BackendStatus:
        size = None
        if self.request is not None and self.request.output_path.is_file():
            size = self.request.output_path.stat().st_size
        return BackendStatus(
            running=self.running,
            output_path=str(self.request.output_path) if self.request else "",
            byte_count=size,
            packet_count=self.packet_count,
            dropped_packets=self.dropped_packets,
            rotation_segments=self.rotation_segments,
        )


def _interface() -> InterfaceInfo:
    return InterfaceInfo(
        stable_id="mac-aabbccddeeff",
        name="eth0",
        index=1,
        mac="aa:bb:cc:dd:ee:ff",
        addresses=("192.0.2.5",),
        is_up=True,
        is_wireless=False,
        link_type_hint=1,
        platform="linux",
    )


def _patch_interface(monkeypatch, info: InterfaceInfo | None = None) -> None:
    resolved = info if info is not None else _interface()

    def resolve(selector, interfaces=None):
        if selector in (resolved.name, resolved.stable_id):
            return resolved
        raise CaptureInterfaceError(f"no capture interface matches {selector!r}")

    monkeypatch.setattr(service_module, "resolve_interface", resolve)


def _scope_policy(authorized: list[str]) -> ScopePolicy:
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


def _service(tmp_path, **kwargs) -> CaptureService:
    kwargs.setdefault("live_backend", FakeBackend())
    return CaptureService(tmp_path / "root", **kwargs)


def test_preflight_rejects_missing_interface(tmp_path):
    report = _service(tmp_path).preflight(interface=None)
    assert report.ok is False
    assert any("interface is required" in error for error in report.errors)
    assert report.interface is None


def test_preflight_rejects_unknown_interface(tmp_path, monkeypatch):
    _patch_interface(monkeypatch)
    report = _service(tmp_path).preflight(interface="wlan9")
    assert report.ok is False
    assert any("no capture interface matches" in error for error in report.errors)


def test_preflight_success_reports_interface_filter_and_visibility(tmp_path, monkeypatch):
    _patch_interface(monkeypatch)
    report = _service(tmp_path).preflight(
        interface="eth0",
        limits=CaptureLimits(max_bytes=1024),
        filter=compile_filter(asset_ips=["192.0.2.5"]),
    )
    assert report.ok is True
    assert report.interface is not None and report.interface.name == "eth0"
    assert report.addresses == ("192.0.2.5",)
    assert report.link_type == 1
    assert report.backend_available is True
    assert "SPAN" in report.visibility.note
    assert report.sensitive_warning
    assert report.errors == ()


def test_preflight_rejects_insufficient_disk_space(tmp_path, monkeypatch):
    _patch_interface(monkeypatch)
    monkeypatch.setattr(service_module.shutil, "disk_usage", lambda path: Usage(100, 99, 1))
    report = _service(tmp_path).preflight(
        interface="eth0",
        limits=CaptureLimits(min_free_bytes=1024),
        filter=FILTER,
    )
    assert report.ok is False
    assert any("insufficient free disk space" in error for error in report.errors)


def test_preflight_rejects_unavailable_backend(tmp_path, monkeypatch):
    _patch_interface(monkeypatch)
    service = _service(tmp_path, live_backend=FakeBackend(available=False))
    report = service.preflight(interface="eth0", filter=FILTER)
    assert report.ok is False
    assert any("unavailable" in error for error in report.errors)


def test_preflight_warns_for_broad_capture(tmp_path, monkeypatch):
    _patch_interface(monkeypatch)
    report = _service(tmp_path).preflight(interface="eth0")
    assert any("broad capture" in warning for warning in report.warnings)


def test_preflight_rejects_display_filter(tmp_path, monkeypatch):
    _patch_interface(monkeypatch)
    report = _service(tmp_path).preflight(
        interface="eth0", filter=CaptureFilter(expression="http.request", kind="display")
    )
    assert report.ok is False
    assert any("display filters" in error for error in report.errors)


def test_scope_denial_blocks_start_and_creates_no_job(tmp_path, monkeypatch):
    _patch_interface(monkeypatch)
    service = _service(tmp_path, scope_policy=_scope_policy(["192.0.2.0/29"]))
    with pytest.raises(CaptureScopeError):
        service.start(
            interface="eth0",
            asset_addresses=["198.51.100.7"],
            filter=compile_filter(asset_ips=["198.51.100.7"]),
        )
    assert service.list() == []


def test_scope_allows_start(tmp_path, monkeypatch):
    _patch_interface(monkeypatch)
    service = _service(tmp_path, scope_policy=_scope_policy(["192.0.2.0/29"]))
    job = service.start(
        interface="eth0",
        asset_addresses=["192.0.2.5"],
        filter=compile_filter(asset_ips=["192.0.2.5"]),
    )
    assert job.status is CaptureStatus.RUNNING


def test_backend_start_failure_finalizes_failed(tmp_path, monkeypatch):
    _patch_interface(monkeypatch)
    service = _service(tmp_path, live_backend=FakeBackend(start_error=RuntimeError("boom")))
    with pytest.raises(CaptureBackendError):
        service.start(interface="eth0", filter=FILTER)
    jobs = service.list()
    assert len(jobs) == 1
    assert jobs[0].status is CaptureStatus.FAILED
    assert "boom" in jobs[0].error
    manifest = load_manifest(jobs[0].manifest_path)
    assert manifest.status is ManifestStatus.FAILED


def test_start_then_stop_completes_and_verifies(tmp_path, monkeypatch):
    _patch_interface(monkeypatch)
    service = _service(tmp_path)
    job = service.start(interface="eth0", filter=FILTER)
    assert job.status is CaptureStatus.RUNNING
    assert load_manifest(job.manifest_path).status is ManifestStatus.RUNNING

    stopped = service.stop(job.capture_id)
    assert stopped.status is CaptureStatus.COMPLETE
    manifest = load_manifest(job.manifest_path)
    assert manifest.status is ManifestStatus.COMPLETE
    assert manifest.capture.dropped_packets is None
    assert manifest.integrity.sha256
    assert verify_capture(job.output_path, manifest) is True
    assert service.stop(job.capture_id) == stopped  # terminal job is idempotent


def test_backend_stop_failure_finalizes_failed(tmp_path, monkeypatch):
    _patch_interface(monkeypatch)
    backend = FakeBackend()
    service = _service(tmp_path, live_backend=backend)
    job = service.start(interface="eth0", filter=FILTER)
    backend.stop_error = CaptureBackendError("cannot stop")
    with pytest.raises(CaptureBackendError):
        service.stop(job.capture_id)
    assert service.status(job.capture_id).status is CaptureStatus.FAILED
    assert load_manifest(job.manifest_path).status is ManifestStatus.FAILED


def test_stop_without_live_backend_is_interrupted(tmp_path, monkeypatch):
    _patch_interface(monkeypatch)
    service = _service(tmp_path)
    job = service.start(interface="eth0", filter=FILTER)
    service._active.pop(job.capture_id)
    result = service.stop(job.capture_id)
    assert result.status is CaptureStatus.INTERRUPTED
    assert load_manifest(job.manifest_path).status is ManifestStatus.INTERRUPTED


def test_audit_log_receives_capture_actions(tmp_path, monkeypatch):
    _patch_interface(monkeypatch)
    audit = AuditLog()
    service = _service(tmp_path, audit_log=audit)
    service.preflight(interface="eth0", filter=FILTER)
    job = service.start(interface="eth0", filter=FILTER)
    service.stop(job.capture_id)
    actions = [event.metadata.get("action") for event in audit.events]
    assert "capture.preflight" in actions
    assert "capture.start" in actions
    assert "capture.finalize" in actions
    assert all(event.action_class == "passive" for event in audit.events)


def test_finished_capture_registers_withheld_evidence(tmp_path, monkeypatch):
    _patch_interface(monkeypatch)
    store = EvidenceStore(tmp_path / "evidence")
    service = _service(tmp_path, evidence_store=store)
    job = service.start(interface="eth0", filter=FILTER)
    service.stop(job.capture_id)
    artifact = store.get(f"capture-{job.capture_id}")
    assert artifact is not None
    assert artifact.redaction_state == "withheld"
    assert artifact.retention_metadata["capture_sha256"]


def test_recover_incomplete_after_crash(tmp_path, monkeypatch):
    _patch_interface(monkeypatch)
    first = _service(tmp_path)
    job = first.start(interface="eth0", filter=FILTER)
    second = CaptureService(tmp_path / "root")
    recovered = second.recover_incomplete()
    assert [item.capture_id for item in recovered] == [job.capture_id]
    assert recovered[0].status is CaptureStatus.INTERRUPTED


def test_start_rejects_missing_interface(tmp_path, monkeypatch):
    _patch_interface(monkeypatch)
    service = _service(tmp_path)
    with pytest.raises(CaptureValidationError):
        service.start(interface=None, filter=FILTER)


def test_ring_rotation_segments_are_finalized_into_manifest(tmp_path, monkeypatch):
    _patch_interface(monkeypatch)
    backend = FakeBackend()
    service = _service(tmp_path, live_backend=backend)
    job = service.start(interface="eth0", filter=FILTER)

    output = Path(job.output_path)
    first = output.parent / "camera_00001.pcapng"
    second = output.parent / "camera_00002.pcapng"
    write_pcapng(first, [b"one"], timestamps=[1.0])
    write_pcapng(second, [b"two"], timestamps=[2.0])
    output.unlink()
    backend.rotation_segments = (first.name, second.name)
    backend.packet_count = 2
    backend.dropped_packets = 0

    stopped = service.stop(job.capture_id)
    assert stopped.status is CaptureStatus.COMPLETE
    manifest = load_manifest(job.manifest_path)
    assert manifest.capture.rotation_segments == (first.name, second.name)
    assert manifest.capture.packet_count == 2
    assert manifest.capture.dropped_packets == 0
    assert verify_capture(output.parent, manifest) is True


def test_manifest_records_operator_interface_addresses_and_clock(tmp_path, monkeypatch):
    _patch_interface(monkeypatch)
    service = _service(tmp_path, operator="alice")
    job = service.start(
        interface="eth0",
        filter=FILTER,
        asset_addresses=["192.0.2.5"],
        scope_id="lab-01",
    )
    manifest = load_manifest(job.manifest_path)
    assert manifest.operator == "alice"
    assert manifest.scope_id == "lab-01"
    assert manifest.source.addresses == ("192.0.2.5",)
    assert manifest.timing.clock_source


def test_preflight_warns_when_ring_may_exhaust_disk(tmp_path, monkeypatch):
    _patch_interface(monkeypatch)
    monkeypatch.setattr(service_module.shutil, "disk_usage", lambda path: Usage(1000, 500, 500))
    report = _service(tmp_path).preflight(
        interface="eth0",
        filter=FILTER,
        limits=CaptureLimits(ring_max_bytes=400, ring_files=3, min_free_bytes=100),
    )
    assert report.ok is True
    assert any("may exhaust free disk space" in warning for warning in report.warnings)


def test_preflight_rejects_unsafe_capture_filter(tmp_path, monkeypatch):
    _patch_interface(monkeypatch)
    report = _service(tmp_path).preflight(
        interface="eth0", filter=CaptureFilter(expression="tcp; rm -rf /")
    )
    assert report.ok is False
    assert any("invalid capture filter" in error for error in report.errors)
