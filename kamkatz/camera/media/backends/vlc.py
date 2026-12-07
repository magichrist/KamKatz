"""VLC backend: a supervised, headless ``vlc``/``cvlc`` child process.

Credentials are never accepted here.  Process arguments are visible to every
user on the machine (``ps``), so a credentialed stream is refused with a clear
pointer to the embedded backend rather than silently leaking a password into
``argv``.  Only anonymous URIs are played.

Every child is tracked in a process registry and terminated on ``stop``,
``stop_all`` or interpreter exit (``atexit``), so a KAMKATZ crash cannot leave
an orphaned player behind.
"""

from __future__ import annotations

import asyncio
import atexit
import contextlib
import logging
import shutil
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from ..models import (
    BackendCapabilities,
    BackendKind,
    CredentialHandlingError,
    PlaybackState,
    PlaybackStatus,
    SecretRef,
    SessionNotFoundError,
    StreamDescriptor,
    StreamOpenError,
    new_session_id,
    uri_has_userinfo,
    utc_now,
)
from .base import redact_argv

__all__ = ["VLCBackend", "cleanup_all_processes"]

_log = logging.getLogger(__name__)

#: Live child processes, keyed by session id, for the atexit safety net.
_LIVE_PROCESSES: dict[str, Any] = {}
_ATEXIT_REGISTERED = False
_SYNC_CLEANUP_TIMEOUT = 2.0


def _terminate_sync(process: Any, timeout: float = _SYNC_CLEANUP_TIMEOUT) -> None:
    """Terminate a process from synchronous context (atexit), then kill."""
    try:
        if process.poll() is not None:
            return
        process.terminate()
        deadline = time.monotonic() + timeout
        while process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        if process.poll() is None:
            process.kill()
    except (OSError, ProcessLookupError):
        return


def cleanup_all_processes() -> None:
    """Terminate every tracked child.  Called by ``atexit`` and by operators."""
    for session_id, process in list(_LIVE_PROCESSES.items()):
        _terminate_sync(process)
        _LIVE_PROCESSES.pop(session_id, None)


def _register_atexit() -> None:
    global _ATEXIT_REGISTERED
    if _ATEXIT_REGISTERED:
        return
    atexit.register(cleanup_all_processes)
    _ATEXIT_REGISTERED = True


@dataclass(slots=True)
class _VlcSession:
    session_id: str
    process: Any
    descriptor: StreamDescriptor
    started_at: str = field(default_factory=utc_now)


class VLCBackend:
    """Headless VLC playback in a supervised child process."""

    def __init__(
        self,
        *,
        which: Callable[[str], str | None] = shutil.which,
        spawn: Callable[..., Any] | None = None,
        version_timeout: float = 3.0,
        stop_timeout: float = 3.0,
        register_cleanup: bool = True,
    ) -> None:
        self._which = which
        self._spawn = spawn if spawn is not None else asyncio.create_subprocess_exec
        self._version_timeout = version_timeout
        self._stop_timeout = stop_timeout
        self._sessions: dict[str, _VlcSession] = {}
        self._capabilities: BackendCapabilities | None = None
        self._binary: str | None = None
        if register_cleanup:
            _register_atexit()

    @property
    def kind(self) -> BackendKind:
        return BackendKind.VLC

    @property
    def name(self) -> str:
        return "vlc"

    # ---------------------------------------------------------------- probe
    async def probe(self) -> BackendCapabilities:
        """Locate VLC and run a bounded argv-array ``--version`` check."""
        if self._capabilities is not None:
            return self._capabilities
        binary = self._find_binary()
        if binary is None:
            self._capabilities = BackendCapabilities(
                available=False,
                reason="VLC is not installed: neither 'vlc' nor 'cvlc' was found on PATH",
            )
            return self._capabilities
        self._binary = binary
        version, ok = await self._version(binary)
        if ok:
            self._capabilities = BackendCapabilities(
                available=True,
                codecs=("H264", "H265", "MJPEG", "MPEG4"),
                transports=("rtsp", "http", "https", "rtp", "hls"),
                supports_credentials=False,
                version=version,
            )
        else:
            self._capabilities = BackendCapabilities(
                available=False,
                reason=(
                    f"VLC binary {binary!r} did not answer a bounded --version check; "
                    "reinstall VLC or fix its runtime libraries"
                ),
            )
        return self._capabilities

    def _find_binary(self) -> str | None:
        for candidate in ("vlc", "cvlc"):
            path = self._which(candidate)
            if path:
                return path
        return None

    async def _version(self, binary: str) -> tuple[str, bool]:
        process = await self._spawn(
            binary,
            "--version",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        try:
            stdout, _stderr = await asyncio.wait_for(process.communicate(), timeout=self._version_timeout)
        except asyncio.TimeoutError:
            process.kill()
            await process.wait()
            return "", False
        text = (stdout or b"").decode("utf-8", "replace")
        for line in text.splitlines():
            if "VLC media player" in line:
                return line.strip()[:160], True
        return "", False

    # ---------------------------------------------------------------- playback
    async def open(self, stream: StreamDescriptor, credentials: SecretRef | None = None) -> str:
        """Start VLC for an anonymous stream.

        A credential reference - or credentials embedded in the URI - is
        refused: they would have to travel in ``argv``.
        """
        if credentials is not None or uri_has_userinfo(stream.uri):
            raise CredentialHandlingError(
                "VLC cannot receive credentials safely: process arguments are visible "
                "to other users on this system. Use the embedded backend for "
                "credentialed streams, or provide an anonymous stream URI."
            )
        capabilities = await self.probe()
        if not capabilities.available or self._binary is None:
            raise StreamOpenError(capabilities.reason or "VLC is unavailable")

        argv = [
            self._binary,
            "--intf",
            "dummy",
            "--no-video-title-show",
            "--play-and-exit",
            stream.uri,
        ]
        _log.info("starting VLC playback: %s", " ".join(redact_argv(argv)))
        process = await self._spawn(
            *argv,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            start_new_session=True,
        )
        session_id = new_session_id("vlc")
        self._sessions[session_id] = _VlcSession(session_id=session_id, process=process, descriptor=stream)
        _LIVE_PROCESSES[session_id] = process
        return session_id

    async def status(self, session_id: str) -> PlaybackStatus:
        session = self._session(session_id)
        code = session.process.poll()
        if code is None:
            state, detail = PlaybackState.RUNNING, "playing"
        else:
            _LIVE_PROCESSES.pop(session_id, None)
            if code == 0:
                state, detail = PlaybackState.STOPPED, "VLC exited"
            else:
                state, detail = PlaybackState.FAILED, f"VLC exited with status {code}"
        return PlaybackStatus(
            session_id=session_id,
            backend=self.kind,
            state=state,
            detail=detail,
            pid=getattr(session.process, "pid", None),
        )

    async def stop(self, session_id: str) -> None:
        """Terminate, wait a bounded time, then kill."""
        session = self._session(session_id)
        process = session.process
        if process.poll() is None:
            process.terminate()
            try:
                await asyncio.wait_for(process.wait(), timeout=self._stop_timeout)
            except asyncio.TimeoutError:
                process.kill()
                await process.wait()
        _LIVE_PROCESSES.pop(session_id, None)

    async def stop_all(self) -> None:
        """Stop every session owned by this backend."""
        for session_id in list(self._sessions):
            with contextlib.suppress(Exception):
                await self.stop(session_id)

    def _session(self, session_id: str) -> _VlcSession:
        session = self._sessions.get(session_id)
        if session is None:
            raise SessionNotFoundError(f"unknown VLC session: {session_id!r}")
        return session
