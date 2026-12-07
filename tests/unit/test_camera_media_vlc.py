"""Code-only tests for the VLC backend: probe, credential refusal, stop, cleanup."""

from __future__ import annotations

import asyncio

import pytest

from kamkatz.camera.media import (
    BackendKind,
    CredentialHandlingError,
    ProfileConfidence,
    SecretRef,
    SessionNotFoundError,
    StreamDescriptor,
    StreamProfile,
)
from kamkatz.camera.media.backends import vlc as vlc_module
from kamkatz.camera.media.backends.vlc import VLCBackend

VERSION = b"VLC media player 3.0.20 Vetinari (revision 3.0.20-0-g6f0d0ab)\n"
CANARY = "canary-VLC-SECRET-9"
URI = f"rtsp://admin:{CANARY}@192.0.2.10:554/live"


class FakeProcess:
    """Minimal child-process stand-in with sync poll/terminate/kill and async wait."""

    def __init__(self, *, stdout: bytes = b"", exit_on_terminate: bool = True) -> None:
        self.returncode: int | None = None
        self.terminated = False
        self.killed = False
        self.pid = 4242
        self._stdout = stdout
        self._exit_on_terminate = exit_on_terminate

    def poll(self) -> int | None:
        return self.returncode

    def terminate(self) -> None:
        self.terminated = True
        if self._exit_on_terminate:
            self.returncode = 0

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9

    async def wait(self) -> int:
        while self.returncode is None:
            await asyncio.sleep(0.001)
        return self.returncode

    async def communicate(self) -> tuple[bytes, bytes]:
        if self.returncode is None:
            self.returncode = 0
        return self._stdout, b""


class FakeSpawn:
    """Spawn callable that hands out fresh FakeProcess instances and records argv."""

    def __init__(self, *, exit_on_terminate: bool = True) -> None:
        self.calls: list[tuple[tuple[str, ...], dict[str, object]]] = []
        self.created: list[FakeProcess] = []
        self._exit_on_terminate = exit_on_terminate

    async def __call__(self, *argv: str, **kwargs: object) -> FakeProcess:
        self.calls.append((argv, kwargs))
        process = FakeProcess(stdout=VERSION, exit_on_terminate=self._exit_on_terminate)
        self.created.append(process)
        return process


def _descriptor(uri: str = "rtsp://192.0.2.10:554/live") -> StreamDescriptor:
    return StreamDescriptor(
        profile=StreamProfile(
            profile_id="main",
            codec="H264",
            transport="rtsp",
            uri_source="onvif-media1",
            confidence=ProfileConfidence.HIGH,
            is_main_stream=True,
        ),
        uri=uri,
    )


def _backend(spawn: FakeSpawn, *, which: str | None = "/usr/bin/vlc", **kwargs: object) -> VLCBackend:
    return VLCBackend(
        which=lambda _name: which,
        spawn=spawn,
        register_cleanup=False,
        **kwargs,  # type: ignore[arg-type]
    )


@pytest.fixture(autouse=True)
def _clean_vlc_state(monkeypatch: pytest.MonkeyPatch) -> None:
    vlc_module._LIVE_PROCESSES.clear()
    monkeypatch.setattr(vlc_module, "_ATEXIT_REGISTERED", False)
    yield
    vlc_module._LIVE_PROCESSES.clear()


async def test_probe_reports_version_via_argv_array() -> None:
    spawn = FakeSpawn()
    backend = _backend(spawn)
    capabilities = await backend.probe()
    assert capabilities.available
    assert "3.0.20" in capabilities.version
    assert not capabilities.supports_credentials
    argv, kwargs = spawn.calls[0]
    assert argv == ("/usr/bin/vlc", "--version")
    assert "shell" not in kwargs


async def test_probe_without_binary_explains_path() -> None:
    backend = _backend(FakeSpawn(), which=None)
    capabilities = await backend.probe()
    assert not capabilities.available
    assert "PATH" in capabilities.reason
    assert backend.kind is BackendKind.VLC


async def test_probe_with_silent_binary_is_unavailable() -> None:
    class SilentSpawn(FakeSpawn):
        async def __call__(self, *argv: str, **kwargs: object) -> FakeProcess:
            self.calls.append((argv, kwargs))
            return FakeProcess(stdout=b"")

    backend = _backend(SilentSpawn())
    capabilities = await backend.probe()
    assert not capabilities.available
    assert "--version" in capabilities.reason


async def test_open_refuses_credential_reference() -> None:
    backend = _backend(FakeSpawn())
    with pytest.raises(CredentialHandlingError, match="embedded backend"):
        await backend.open(_descriptor(), SecretRef("cam-01", username="admin"))


async def test_open_refuses_uri_with_embedded_credentials() -> None:
    backend = _backend(FakeSpawn())
    with pytest.raises(CredentialHandlingError):
        await backend.open(_descriptor(URI))


async def test_open_argv_contains_no_secret_and_detaches_session() -> None:
    spawn = FakeSpawn()
    backend = _backend(spawn)
    session_id = await backend.open(_descriptor())
    assert session_id.startswith("vlc-")
    argv, kwargs = spawn.calls[-1]
    joined = " ".join(argv)
    assert CANARY not in joined
    assert "rtsp://192.0.2.10:554/live" in argv
    assert argv[:4] == ("/usr/bin/vlc", "--intf", "dummy", "--no-video-title-show")
    assert kwargs["start_new_session"] is True
    assert session_id in vlc_module._LIVE_PROCESSES


async def test_status_tracks_process_lifecycle() -> None:
    spawn = FakeSpawn()
    backend = _backend(spawn)
    session_id = await backend.open(_descriptor())
    running = await backend.status(session_id)
    assert running.state.value == "running"
    spawn.created[-1].returncode = 0
    stopped = await backend.status(session_id)
    assert stopped.state.value == "stopped"
    assert session_id not in vlc_module._LIVE_PROCESSES
    with pytest.raises(SessionNotFoundError):
        await backend.status("vlc-unknown")


async def test_stop_escalates_to_kill_when_terminate_is_ignored() -> None:
    spawn = FakeSpawn(exit_on_terminate=False)
    backend = _backend(spawn, stop_timeout=0.01)
    session_id = await backend.open(_descriptor())
    process = spawn.created[-1]
    await backend.stop(session_id)
    assert process.terminated
    assert process.killed
    assert process.returncode == -9


async def test_stop_is_bounded_when_terminate_works() -> None:
    spawn = FakeSpawn()
    backend = _backend(spawn, stop_timeout=0.5)
    session_id = await backend.open(_descriptor())
    process = spawn.created[-1]
    await backend.stop(session_id)
    assert process.terminated
    assert not process.killed


async def test_atexit_cleanup_terminates_live_children(monkeypatch: pytest.MonkeyPatch) -> None:
    registered: list[object] = []
    monkeypatch.setattr(vlc_module.atexit, "register", registered.append)
    spawn = FakeSpawn()
    backend = VLCBackend(which=lambda _name: "/usr/bin/vlc", spawn=spawn, register_cleanup=True)
    session_id = await backend.open(_descriptor())
    process = spawn.created[-1]
    assert len(registered) == 1
    registered[0]()  # type: ignore[operator]
    assert process.terminated
    assert session_id not in vlc_module._LIVE_PROCESSES
