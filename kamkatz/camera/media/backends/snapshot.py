"""Snapshot backend: one authenticated JPEG fetch written as private evidence.

Authentication is resolved from a :class:`~..models.SecretRef` into an
in-memory ``httpx`` auth handler (Basic first, Digest on challenge).  The URL is
always stripped of userinfo before the request, so a credential can never end
up in the request line, a proxy log or an error message.

The fetched image is written ``0600`` inside a ``0700`` directory.
"""

from __future__ import annotations

import contextlib
import logging
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from ..models import (
    BackendCapabilities,
    BackendKind,
    CredentialHandlingError,
    PlaybackState,
    PlaybackStatus,
    ResolvedCredential,
    SecretRef,
    SecretResolver,
    SessionNotFoundError,
    SnapshotError,
    StreamDescriptor,
    new_session_id,
    uri_has_userinfo,
    utc_now,
)

__all__ = ["SnapshotBackend"]

_log = logging.getLogger(__name__)

_USER_AGENT = "KAMKATZ/0.1 (authorized-assessment)"
_JPEG_MAGIC = b"\xff\xd8\xff"


@dataclass(slots=True)
class _SnapshotSession:
    session_id: str
    descriptor: StreamDescriptor
    path: Path | None = None
    state: PlaybackState = PlaybackState.STARTING
    detail: str = ""
    started_at: str = field(default_factory=utc_now)


class SnapshotBackend:
    """Fetch still images over HTTP(S) with in-memory authentication."""

    def __init__(
        self,
        resolve: SecretResolver | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout: float = 10.0,
        max_bytes: int = 5_000_000,
    ) -> None:
        if isinstance(max_bytes, bool) or max_bytes < 1:
            raise ValueError("max_bytes must be a positive integer")
        self._resolve = resolve
        self._transport = transport
        self._timeout = timeout
        self._max_bytes = max_bytes
        self._sessions: dict[str, _SnapshotSession] = {}

    @property
    def kind(self) -> BackendKind:
        return BackendKind.SNAPSHOT

    @property
    def name(self) -> str:
        return "snapshot"

    async def probe(self) -> BackendCapabilities:
        """httpx is a runtime dependency, so HTTP snapshots are always possible."""
        return BackendCapabilities(
            available=True,
            codecs=("JPEG",),
            transports=("http", "https"),
            supports_credentials=True,
            version=httpx.__version__,
        )

    # ---------------------------------------------------------------- protocol
    async def open(self, stream: StreamDescriptor, credentials: SecretRef | None = None) -> str:
        """Capture one snapshot into a private temporary directory."""
        session_id = new_session_id("snapshot")
        directory = Path(tempfile.mkdtemp(prefix="kamkatz-snapshot-"))
        if os.name == "posix":
            os.chmod(directory, 0o700)
        session = _SnapshotSession(session_id=session_id, descriptor=stream)
        self._sessions[session_id] = session
        try:
            session.path = await self.capture(
                stream,
                credentials if credentials is not None else stream.secret_ref,
                directory / "snapshot.jpg",
            )
        except Exception as exc:
            session.state = PlaybackState.FAILED
            session.detail = str(exc)
            raise
        session.state = PlaybackState.STOPPED
        session.detail = f"snapshot stored at {session.path}"
        return session_id

    async def status(self, session_id: str) -> PlaybackStatus:
        session = self._session(session_id)
        return PlaybackStatus(
            session_id=session_id,
            backend=self.kind,
            state=session.state,
            detail=session.detail,
        )

    async def stop(self, session_id: str) -> None:
        """Snapshots complete immediately; stopping marks the session closed."""
        session = self._session(session_id)
        session.state = PlaybackState.STOPPED
        session.detail = "snapshot session closed"

    async def stop_all(self) -> None:
        for session_id in list(self._sessions):
            await self.stop(session_id)

    # ---------------------------------------------------------------- capture
    async def capture(
        self,
        stream: StreamDescriptor,
        credentials: SecretRef | None,
        output: str | Path,
    ) -> Path:
        """Fetch one JPEG and write it privately to ``output``."""
        url = _request_url(stream.uri)
        scheme = urlsplit(url).scheme.lower()
        if scheme not in ("http", "https"):
            raise SnapshotError(f"snapshot requires an HTTP(S) URI, got {scheme or 'no scheme'!r}")
        reference = credentials if credentials is not None else stream.secret_ref
        if uri_has_userinfo(stream.uri) and reference is None:
            raise CredentialHandlingError(
                "the stream URI contains credentials; supply a SecretRef so they stay out of the URL"
            )
        resolved = self._credentials(reference)
        data = await self._fetch(url, resolved)
        if not data.startswith(_JPEG_MAGIC):
            raise SnapshotError("the snapshot endpoint did not return a JPEG image")
        return _write_private_file(Path(output), data)

    def _credentials(self, credentials: SecretRef | None) -> ResolvedCredential | None:
        if credentials is None:
            return None
        if self._resolve is None:
            raise CredentialHandlingError(
                "a secret reference was supplied but no secret resolver is configured"
            )
        resolved = self._resolve(credentials)
        if resolved is None:
            raise CredentialHandlingError(
                f"secret reference {credentials.reference_id!r} could not be resolved"
            )
        return resolved

    async def _fetch(self, url: str, resolved: ResolvedCredential | None) -> bytes:
        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=httpx.Timeout(self._timeout),
            follow_redirects=False,
            trust_env=False,
            headers={"User-Agent": _USER_AGENT},
        ) as client:
            auth: httpx.Auth | None = None
            if resolved is not None:
                auth = httpx.BasicAuth(resolved.username, resolved.password)
            status_code, headers, body = await self._get(client, url, auth)
            challenge = headers.get("www-authenticate", "")
            if status_code == 401 and resolved is not None and "digest" in challenge.lower():
                # Retry once with Digest; the password never leaves memory.
                auth = httpx.DigestAuth(resolved.username, resolved.password)
                status_code, headers, body = await self._get(client, url, auth)
            if status_code != 200:
                raise SnapshotError(f"snapshot request failed with HTTP {status_code}")
            return body

    async def _get(
        self, client: httpx.AsyncClient, url: str, auth: httpx.Auth | None
    ) -> tuple[int, dict[str, str], bytes]:
        async with client.stream("GET", url, auth=auth) as response:
            headers = dict(response.headers)
            if response.status_code != 200:
                return response.status_code, headers, b""
            chunks: list[bytes] = []
            total = 0
            async for chunk in response.aiter_bytes():
                total += len(chunk)
                if total > self._max_bytes:
                    raise SnapshotError(f"snapshot exceeds the {self._max_bytes}-byte size cap")
                chunks.append(chunk)
            return response.status_code, headers, b"".join(chunks)

    def _session(self, session_id: str) -> _SnapshotSession:
        session = self._sessions.get(session_id)
        if session is None:
            raise SessionNotFoundError(f"unknown snapshot session: {session_id!r}")
        return session


def _request_url(uri: str) -> str:
    """Return ``uri`` without userinfo, query secrets kept by httpx as-is."""
    try:
        parts = urlsplit(uri)
    except ValueError:
        return uri
    if parts.username is None and parts.password is None:
        return uri
    host = parts.hostname or ""
    netloc = host
    if parts.port is not None:
        netloc = f"{host}:{parts.port}"
    return parts._replace(netloc=netloc).geturl()


def _write_private_file(path: Path, data: bytes) -> Path:
    """Write ``data`` as ``0600`` inside a ``0700`` directory."""
    parent = path.parent
    if not parent.is_dir():
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if os.name == "posix":
            os.chmod(parent, 0o700)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    try:
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            view = view[written:]
    finally:
        os.close(descriptor)
    if os.name == "posix":
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
    _log.info("snapshot written to %s (%d bytes)", path, len(data))
    return path
