"""Code-only tests for the dumpcap adapter: argv, no shell, reaping."""

from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from kamkatz.network.capture.backends import dumpcap as dumpcap_module
from kamkatz.network.capture.backends.dumpcap import (
    DumpcapBackend,
    parse_rotation_segments,
)
from kamkatz.network.capture.models import (
    CaptureBackendError,
    CaptureFilter,
    CaptureLimits,
    CaptureRequest,
    CaptureSource,
    CaptureSourceType,
)

EXECUTABLE = "/usr/bin/dumpcap"


def _request(tmp_path, *, limits: CaptureLimits | None = None, expression="tcp port 554"):
    return CaptureRequest(
        source=CaptureSource(
            type=CaptureSourceType.INTERFACE, interface_name="eth0", link_type=1
        ),
        output_path=tmp_path / "captures" / "camera.pcapng",
        filter=CaptureFilter(expression=expression),
        limits=limits or CaptureLimits(),
    )


class FakeProcess:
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


def test_build_argv_uses_arrays_and_expected_flags(tmp_path):
    backend = DumpcapBackend(executable=EXECUTABLE)
    limits = CaptureLimits(
        duration_seconds=5.2,
        max_bytes=2048,
        max_packets=10,
        snaplen=128,
        ring_max_bytes=1024,
        ring_files=3,
    )
    request = _request(tmp_path, limits=limits)
    argv = backend.build_argv(request)

    assert argv[0] == EXECUTABLE
    assert argv[argv.index("-i") + 1] == "eth0"
    assert argv[argv.index("-w") + 1] == str(request.output_path)
    assert argv[argv.index("-s") + 1] == "128"
    filter_index = argv.index("-f")
    assert argv[filter_index + 1] == "tcp port 554"
    assert argv[filter_index + 2] == "-a"  # the filter is exactly one argv element
    assert [argv[index + 1] for index, item in enumerate(argv) if item == "-a"] == [
        "duration:6",
        "filesize:2",
        "packets:10",
    ]
    assert [argv[index + 1] for index, item in enumerate(argv) if item == "-b"] == [
        "filesize:1",
        "files:3",
    ]


def test_build_argv_omits_ring_options_without_ring(tmp_path):
    argv = DumpcapBackend(executable=EXECUTABLE).build_argv(_request(tmp_path))
    assert "-b" not in argv
    assert "-a" not in argv
    assert argv[argv.index("-s") + 1] == "0"


def test_build_argv_requires_interface(tmp_path):
    request = CaptureRequest(
        source=CaptureSource(type=CaptureSourceType.INTERFACE),
        output_path=tmp_path / "x.pcapng",
        filter=CaptureFilter(expression="tcp"),
    )
    with pytest.raises(CaptureBackendError):
        DumpcapBackend(executable=EXECUTABLE).build_argv(request)


def test_probe_reports_dumpcap_version(monkeypatch):
    calls = {}

    def fake_run(argv, **kwargs):
        calls["argv"] = argv
        calls["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout="Dumpcap (Wireshark) 4.2.2\n", stderr="")

    monkeypatch.setattr(dumpcap_module.subprocess, "run", fake_run)
    probe = DumpcapBackend(executable=EXECUTABLE).probe()
    assert probe.available is True
    assert "4.2.2" in probe.version
    assert calls["argv"] == [EXECUTABLE, "--version"]
    assert calls["kwargs"]["timeout"] > 0


def test_probe_reports_unavailable_without_binary(monkeypatch):
    monkeypatch.setattr(dumpcap_module.shutil, "which", lambda name: None)
    probe = DumpcapBackend().probe()
    assert probe.available is False
    assert "not found" in probe.reason


@pytest.mark.parametrize(
    "failure",
    [
        subprocess.TimeoutExpired("dumpcap", 5),
        OSError("cannot execute"),
    ],
)
def test_probe_handles_execution_failures(monkeypatch, failure):
    def fake_run(argv, **kwargs):
        raise failure

    monkeypatch.setattr(dumpcap_module.subprocess, "run", fake_run)
    probe = DumpcapBackend(executable=EXECUTABLE).probe()
    assert probe.available is False
    assert probe.reason


def test_probe_reports_nonzero_exit(monkeypatch):
    monkeypatch.setattr(
        dumpcap_module.subprocess,
        "run",
        lambda argv, **kwargs: SimpleNamespace(returncode=2, stdout="", stderr="boom"),
    )
    probe = DumpcapBackend(executable=EXECUTABLE).probe()
    assert probe.available is False
    assert "exited" in probe.reason


def test_start_uses_argv_without_shell(monkeypatch, tmp_path):
    process = FakeProcess()
    recorded = {}

    def fake_popen(argv, **kwargs):
        recorded["argv"] = argv
        recorded["kwargs"] = kwargs
        return process

    monkeypatch.setattr(dumpcap_module.subprocess, "Popen", fake_popen)
    backend = DumpcapBackend(executable=EXECUTABLE)
    result = backend.start(_request(tmp_path))

    assert result.started is True
    assert result.pid == process.pid
    assert isinstance(recorded["argv"], list)
    assert recorded["kwargs"]["shell"] is False
    assert recorded["kwargs"].get("start_new_session") is True
    assert backend.stop().stopped is True


def test_start_raises_when_process_exits_immediately(monkeypatch, tmp_path):
    process = FakeProcess()
    process.returncode = 1
    monkeypatch.setattr(dumpcap_module.subprocess, "Popen", lambda argv, **kwargs: process)
    backend = DumpcapBackend(executable=EXECUTABLE)
    with pytest.raises(CaptureBackendError):
        backend.start(_request(tmp_path))


def test_stop_escalates_sigterm_to_sigkill(monkeypatch, tmp_path):
    process = FakeProcess(
        wait_effects=[subprocess.TimeoutExpired("dumpcap", 1), 0]
    )
    backend = DumpcapBackend(executable=EXECUTABLE, stop_grace_seconds=0.01)
    backend._process = process
    result = backend.stop()
    assert process.terminated == 1
    assert process.killed == 1
    assert result.stopped is True
    assert result.escalated is True
    assert len(process.wait_calls) == 2


def test_stop_reaps_already_exited_process():
    process = FakeProcess()
    process.returncode = 0
    backend = DumpcapBackend(executable=EXECUTABLE)
    backend._process = process
    result = backend.stop()
    assert process.terminated == 0
    assert process.killed == 0
    assert process.wait_calls == [None]
    assert result.stopped is True


def test_stop_without_process_is_a_noop():
    result = DumpcapBackend(executable=EXECUTABLE).stop()
    assert result.stopped is True
    assert result.escalated is False


def test_rotation_segments_are_ordered_numerically(tmp_path):
    directory = tmp_path / "ring"
    directory.mkdir()
    for name in (
        "cap_00010_20260101.pcapng",
        "cap_00002_20260101.pcapng",
        "cap_00001_20260101.pcapng",
        "unrelated.txt",
        "cap_notes.pcapng",
    ):
        (directory / name).write_bytes(b"x")
    assert parse_rotation_segments(directory / "cap.pcapng") == (
        "cap_00001_20260101.pcapng",
        "cap_00002_20260101.pcapng",
        "cap_00010_20260101.pcapng",
    )
    assert parse_rotation_segments(tmp_path / "missing" / "cap.pcapng") == ()


def test_status_measures_segments_and_never_invents_counters(tmp_path):
    request = _request(tmp_path)
    request.output_path.parent.mkdir(parents=True)
    first = request.output_path.parent / "camera_00001.pcapng"
    second = request.output_path.parent / "camera_00002.pcapng"
    first.write_bytes(b"12345")
    second.write_bytes(b"123")
    backend = DumpcapBackend(executable=EXECUTABLE)
    backend._request = request
    status = backend.status()
    assert status.running is False
    assert status.byte_count == 8
    assert status.packet_count is None
    assert status.dropped_packets is None
    assert status.rotation_segments == ("camera_00001.pcapng", "camera_00002.pcapng")
