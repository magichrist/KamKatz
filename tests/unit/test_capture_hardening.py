"""Code-only Phase 7 hardening tests for the capture layer.

Everything here runs without a live interface: dumpcap invocations are faked,
the PCAPNG fixture is a static file, and the one real subprocess is a plain
``sleep`` used to prove cancellation reaps the process.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from kamkatz.network.capture.backends import dumpcap as dumpcap_module
from kamkatz.network.capture.backends.dumpcap import (
    DumpcapBackend,
    DumpcapInterface,
    DumpcapLinkType,
    ensure_private_output_directory,
    parse_dumpcap_interfaces,
    parse_dumpcap_link_types,
    parse_dumpcap_statistics,
)
from kamkatz.network.capture.manifest import (
    CaptureManifest,
    CaptureManifestCounters,
    CaptureManifestSource,
    CaptureManifestTiming,
    CaptureManifestTool,
    ManifestStatus,
    integrity_for_files,
    load_manifest,
    verify_capture,
    write_manifest,
)
from kamkatz.network.capture.models import (
    CaptureBackendError,
    CaptureFilter,
    CaptureLimits,
    CaptureRequest,
    CaptureSource,
    CaptureSourceType,
    CaptureValidationError,
)
from kamkatz.network.capture.pcapng import PcapReader, detect_format, write_pcapng
from kamkatz.network.capture.service import CaptureService
from kamkatz.network.capture.visibility import PROMISCUOUS_MODE_NOTE, advise

EXECUTABLE = "/usr/bin/dumpcap"
FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "capture" / "minimal.pcapng"


class FakeProcess:
    """Minimal Popen stand-in; never touches a real process."""

    def __init__(self, pid: int = 4242, wait_effects=None):
        self.pid = pid
        self.returncode: int | None = None
        self.terminated = 0
        self.killed = 0
        self.wait_calls: list[float | None] = []
        self._wait_effects = list(wait_effects or [])

    def poll(self) -> int | None:
        return self.returncode

    def terminate(self) -> None:
        self.terminated += 1

    def kill(self) -> None:
        self.killed += 1

    def wait(self, timeout=None):
        self.wait_calls.append(timeout)
        if self._wait_effects:
            effect = self._wait_effects.pop(0)
            if isinstance(effect, BaseException):
                raise effect
            self.returncode = effect
            return effect
        self.returncode = 0
        return 0


def _request(tmp_path, *, limits: CaptureLimits | None = None, expression="tcp port 554"):
    return CaptureRequest(
        source=CaptureSource(
            type=CaptureSourceType.INTERFACE, interface_name="eth0", link_type=1
        ),
        output_path=tmp_path / "captures" / "camera.pcapng",
        filter=CaptureFilter(expression=expression),
        limits=limits or CaptureLimits(),
    )


# --------------------------------------------------------------------------- argv


def test_argv_bounds_buffer_size_time_size_packets_snaplen_and_ring(tmp_path):
    backend = DumpcapBackend(executable=EXECUTABLE)
    limits = CaptureLimits(
        duration_seconds=0.2,
        max_bytes=10,
        max_packets=5,
        snaplen=64,
        buffer_bytes=4 * 1024 * 1024,
        ring_max_bytes=2048,
        ring_files=4,
    )
    argv = backend.build_argv(_request(tmp_path, limits=limits))

    assert isinstance(argv, list)
    assert argv[0] == EXECUTABLE
    assert argv[argv.index("-s") + 1] == "64"
    assert argv[argv.index("-B") + 1] == "4"  # 4 MiB, dumpcap's -B unit
    assert [argv[i + 1] for i, item in enumerate(argv) if item == "-a"] == [
        "duration:1",
        "filesize:1",
        "packets:5",
    ]
    assert [argv[i + 1] for i, item in enumerate(argv) if item == "-b"] == [
        "filesize:2",
        "files:4",
    ]
    # The filter is one argv element, never split or shell-interpreted.
    assert argv[argv.index("-f") + 1] == "tcp port 554"


def test_ring_buffer_with_one_file_is_refused(tmp_path):
    limits = CaptureLimits(ring_max_bytes=1024, ring_files=1)
    with pytest.raises(CaptureBackendError, match="at least two files"):
        DumpcapBackend(executable=EXECUTABLE).build_argv(_request(tmp_path, limits=limits))


def test_start_uses_argv_without_shell_and_an_allowlisted_environment(
    tmp_path, monkeypatch
):
    recorded = {}

    def fake_popen(argv, **kwargs):
        recorded["argv"] = argv
        recorded["kwargs"] = kwargs
        return FakeProcess()

    monkeypatch.setattr(dumpcap_module.subprocess, "Popen", fake_popen)
    monkeypatch.setenv("KAMKATZ_TEST_SECRET_TOKEN", "must-not-leak")
    backend = DumpcapBackend(executable=EXECUTABLE)
    backend.start(_request(tmp_path))

    assert isinstance(recorded["argv"], list)
    assert recorded["kwargs"]["shell"] is False
    assert recorded["kwargs"].get("start_new_session") is True
    env = recorded["kwargs"]["env"]
    assert "KAMKATZ_TEST_SECRET_TOKEN" not in env
    assert "PATH" in env or "HOME" in env
    backend.stop()


# ------------------------------------------------------------------- discovery


def test_parse_interface_and_link_type_listings():
    interfaces = parse_dumpcap_interfaces(
        "1. en0\n2. \\Device\\NPF_{ABC} (Ethernet)\nCapturing on 'en0'\n"
    )
    assert interfaces == (
        DumpcapInterface(index=1, name="en0"),
        DumpcapInterface(index=2, name="\\Device\\NPF_{ABC}", description="Ethernet"),
    )
    link_types = parse_dumpcap_link_types("1. EN10MB (Ethernet)\n2. RAW (Raw IP)\n")
    assert link_types == (
        DumpcapLinkType(dlt=1, name="Ethernet"),
        DumpcapLinkType(dlt=2, name="Raw IP"),
    )


def test_interface_and_link_type_discovery_use_argv(monkeypatch):
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        stdout = "1. en0\n" if argv[-1] == "-D" else "1. EN10MB (Ethernet)\n"
        return SimpleNamespace(returncode=0, stdout=stdout, stderr="")

    monkeypatch.setattr(dumpcap_module.subprocess, "run", fake_run)
    backend = DumpcapBackend(executable=EXECUTABLE)
    assert backend.list_interfaces() == (DumpcapInterface(index=1, name="en0"),)
    assert backend.link_types("en0") == (DumpcapLinkType(dlt=1, name="Ethernet"),)
    assert calls == [[EXECUTABLE, "-D"], [EXECUTABLE, "-i", "en0", "-L"]]


# --------------------------------------------------------------------- counters


def test_statistics_parse_drops_and_leave_missing_values_unavailable():
    text = (
        "File: /tmp/camera.pcapng\n"
        "Packets captured: 100\n"
        "Packets received/dropped on interface 'en0': 120/5 (4.0%)\n"
    )
    assert parse_dumpcap_statistics(text) == (100, 5)
    assert parse_dumpcap_statistics("Packets dropped: 3") == (None, 3)
    assert parse_dumpcap_statistics("no statistics here") == (None, None)


def test_stop_surfaces_parsed_dropped_counters(tmp_path):
    backend = DumpcapBackend(executable=EXECUTABLE)
    backend._request = _request(tmp_path)
    backend._process = FakeProcess()
    handle = tempfile.TemporaryFile()  # noqa: SIM115 - lifetime is owned by the backend
    handle.write(
        b"Packets captured: 50\n"
        b"Packets received/dropped on interface 'eth0': 53/3 (5.7%)\n"
    )
    backend._stderr = handle

    backend.stop()
    status = backend.status()
    assert status.packet_count == 50
    assert status.dropped_packets == 3


def test_status_marks_unavailable_metrics_explicitly(tmp_path):
    backend = DumpcapBackend(executable=EXECUTABLE)
    backend._request = _request(tmp_path)
    status = backend.status()
    assert status.packet_count is None
    assert status.dropped_packets is None
    assert "dropped packet count" in status.metrics_note
    assert "buffer metrics" in status.metrics_note
    assert status.to_dict()["metrics_note"] == status.metrics_note


# ------------------------------------------------------------------ disk/privacy


def test_backend_disk_preflight_failure(tmp_path, monkeypatch):
    monkeypatch.setattr(
        dumpcap_module.shutil, "disk_usage", lambda path: SimpleNamespace(free=1)
    )
    backend = DumpcapBackend(executable=EXECUTABLE)
    with pytest.raises(CaptureBackendError, match="insufficient free disk space"):
        backend.check_disk_space(_request(tmp_path, limits=CaptureLimits(min_free_bytes=100)))


def test_start_refuses_on_low_disk_before_spawning(tmp_path, monkeypatch):
    monkeypatch.setattr(
        dumpcap_module.shutil, "disk_usage", lambda path: SimpleNamespace(free=1)
    )
    monkeypatch.setattr(
        dumpcap_module.subprocess,
        "Popen",
        lambda *args, **kwargs: pytest.fail("dumpcap must not be spawned without disk"),
    )
    backend = DumpcapBackend(executable=EXECUTABLE)
    with pytest.raises(CaptureBackendError):
        backend.start(_request(tmp_path, limits=CaptureLimits(min_free_bytes=100)))


def test_output_directory_is_private_and_rejects_non_directories(tmp_path):
    target = ensure_private_output_directory(tmp_path / "nested" / "captures")
    assert target.is_dir()
    if os.name == "posix":
        assert target.stat().st_mode & 0o777 == 0o700

    a_file = tmp_path / "not-a-directory"
    a_file.write_text("x")
    with pytest.raises(CaptureBackendError):
        ensure_private_output_directory(a_file)
    if hasattr(os, "symlink"):
        link = tmp_path / "link"
        link.symlink_to(target, target_is_directory=True)
        with pytest.raises(CaptureBackendError):
            ensure_private_output_directory(link)


@pytest.mark.skipif(os.name != "posix", reason="POSIX privileges only")
def test_permission_diagnostics_is_honest_about_privileges(tmp_path, monkeypatch):
    executable = tmp_path / "dumpcap"
    executable.write_text("#!/bin/sh\n")
    backend = DumpcapBackend(executable=str(executable))

    monkeypatch.setattr(dumpcap_module.os, "geteuid", lambda: 1000, raising=False)
    note = backend.permission_diagnostics()
    assert "never elevates" in note

    monkeypatch.setattr(dumpcap_module.os, "geteuid", lambda: 0, raising=False)
    assert "root" in backend.permission_diagnostics()


# ------------------------------------------------------------------ cancellation


@pytest.mark.skipif(os.name != "posix", reason="process groups are POSIX")
def test_cancellation_stops_a_real_capture_process():
    process = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"],
        start_new_session=True,
    )
    backend = DumpcapBackend(executable=EXECUTABLE, stop_grace_seconds=5.0)
    backend._process = process
    backend._started_new_session = True
    try:
        result = backend.stop()
        assert result.stopped is True
        assert process.poll() is not None
    finally:
        if process.poll() is None:  # never leak the child on a failed assertion
            process.kill()
            process.wait()


# --------------------------------------------------------------------- manifest


def test_manifest_carries_every_required_field_and_a_verifiable_hash(tmp_path):
    artifact = tmp_path / "capture.pcapng"
    write_pcapng(artifact, [b"alpha", b"bravo"], timestamps=[1.0, 2.0])
    integrity = integrity_for_files([artifact])
    manifest = CaptureManifest(
        capture_id="cap-20260101T000000Z-deadbeef",
        asset_ids=("asset-1", "asset-2"),
        scope_id="lab-01",
        operator="alice",
        source=CaptureManifestSource(
            type=CaptureSourceType.INTERFACE,
            interface_id="mac-aabbccddeeff",
            interface_name_at_capture="en0",
            link_type="ethernet",
            addresses=("192.0.2.5", "fe80::1"),
            visibility_note="host-local",
        ),
        timing=CaptureManifestTiming(
            started_at="2026-01-01T00:00:00Z",
            ended_at="2026-01-01T00:00:05Z",
            timestamp_precision="backend-reported",
            clock_source="system wall clock (UTC)",
        ),
        capture=CaptureManifestCounters(
            format="pcapng",
            filter="tcp port 554",
            snaplen=128,
            packet_count=2,
            byte_count=64,
            dropped_packets=1,
            rotation_segments=("cap_00001.pcapng",),
        ),
        integrity=integrity,
        tool=CaptureManifestTool(
            kamkatz_version="0.1.0", backend="dumpcap", backend_version="4.2.2"
        ),
        status=ManifestStatus.COMPLETE,
    )
    path = tmp_path / "manifest.json"
    write_manifest(path, manifest)
    loaded = load_manifest(path)
    document = loaded.to_dict()

    assert document["capture_id"] == "cap-20260101T000000Z-deadbeef"
    assert document["asset_ids"] == ["asset-1", "asset-2"]
    assert document["source"]["interface_name_at_capture"] == "en0"
    assert document["source"]["link_type"] == "ethernet"
    assert document["source"]["addresses"] == ["192.0.2.5", "fe80::1"]
    assert document["timing"]["started_at"] and document["timing"]["ended_at"]
    assert document["timing"]["clock_source"]
    assert document["capture"]["filter"] == "tcp port 554"
    assert document["capture"]["snaplen"] == 128
    assert document["capture"]["packet_count"] == 2
    assert document["capture"]["dropped_packets"] == 1
    assert document["capture"]["rotation_segments"] == ["cap_00001.pcapng"]
    assert document["integrity"]["sha256"] == hashlib.sha256(
        artifact.read_bytes()
    ).hexdigest()
    assert document["integrity"]["size_bytes"] == artifact.stat().st_size
    assert document["tool"]["backend"] == "dumpcap"
    assert document["tool"]["backend_version"] == "4.2.2"
    assert document["operator"] == "alice"
    assert document["scope_id"] == "lab-01"
    assert document["status"] == "complete"
    assert verify_capture(artifact, loaded) is True


# ---------------------------------------------------------------------- pcapng


def test_pcapng_fixture_parses():
    assert FIXTURE.is_file()
    assert detect_format(FIXTURE) == "pcapng"
    reader = PcapReader(FIXTURE)
    records = list(reader)
    assert reader.truncated is False
    assert len(reader.interfaces) == 1
    assert reader.interfaces[0].link_type == 1
    assert len(records) == 2
    assert records[0].timestamp == pytest.approx(1_700_000_000.0)
    assert records[1].timestamp == pytest.approx(1_700_000_000.5)


@pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark not installed")
def test_pcapng_fixture_is_readable_by_tshark():
    tshark = shutil.which("tshark")
    completed = subprocess.run(
        [tshark, "-r", str(FIXTURE), "-T", "fields", "-e", "frame.number"],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert completed.stdout.split() == ["1", "2"]


# ------------------------------------------------------------- evidence integrity


def test_inspect_import_and_export_never_mutate_the_original(tmp_path):
    original = tmp_path / "original.pcapng"
    write_pcapng(original, [b"alpha", b"bravo"], timestamps=[1.0, 2.0])
    before = hashlib.sha256(original.read_bytes()).hexdigest()
    service = CaptureService(tmp_path / "root")

    service.inspect(original)
    service.import_file(original)
    derived = service.export_derived(original, tmp_path / "derived" / "copy.pcapng")

    assert derived.read_bytes() == original.read_bytes()
    assert hashlib.sha256(original.read_bytes()).hexdigest() == before
    with pytest.raises(CaptureValidationError):
        service.export_derived(original, original)
    with pytest.raises(CaptureValidationError):
        service.export_derived(original, derived)  # existing destination is never clobbered
    assert hashlib.sha256(original.read_bytes()).hexdigest() == before


# -------------------------------------------------------------------- visibility


def test_visibility_says_promiscuous_mode_cannot_bypass_switching():
    host = advise(CaptureSourceType.INTERFACE)
    assert host.requires_mirror_or_tap is True
    assert "Promiscuous mode is not a SPAN port" in host.note
    assert "SPAN" in PROMISCUOUS_MODE_NOTE
    assert advise(CaptureSourceType.SPAN).requires_mirror_or_tap is False
