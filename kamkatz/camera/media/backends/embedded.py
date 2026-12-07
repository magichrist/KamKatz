"""Embedded backend: an in-process GStreamer pipeline when GStreamer exists.

The module must import and behave honestly on machines without GStreamer, so
``gi``/``Gst`` are loaded lazily inside :func:`_load_gst`.  When they are
missing, ``probe`` reports ``available=False`` with an actionable reason and
``open`` raises - it never pretends to play anything.

When GStreamer *is* present, the pipeline is built element-by-element (no
shell string, no ``gst-launch``): credentials go into in-process element
properties, never into ``argv``.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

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
    StreamDescriptor,
    StreamOpenError,
    new_session_id,
    utc_now,
)
from .base import redact_argv

__all__ = ["EmbeddedBackend"]

_log = logging.getLogger(__name__)

_UNAVAILABLE_REASON = (
    "GStreamer Python bindings are unavailable: install GStreamer 1.0 and "
    "PyGObject (python3-gi) to enable embedded playback"
)


def _load_gst() -> Any | None:
    """Import ``gi.repository.Gst`` if present; never raise."""
    try:
        import gi

        gi.require_version("Gst", "1.0")
        from gi.repository import Gst
    except (ImportError, ValueError):
        return None
    return Gst


@dataclass(slots=True)
class _EmbeddedSession:
    session_id: str
    pipeline: Any
    gst: Any
    descriptor: StreamDescriptor
    state: PlaybackState = PlaybackState.STARTING
    detail: str = ""
    started_at: str = field(default_factory=utc_now)


class EmbeddedBackend:
    """In-process playback through GStreamer, when it is installed."""

    def __init__(self, resolve: SecretResolver | None = None) -> None:
        self._resolve = resolve
        self._sessions: dict[str, _EmbeddedSession] = {}
        self._capabilities: BackendCapabilities | None = None

    @property
    def kind(self) -> BackendKind:
        return BackendKind.EMBEDDED

    @property
    def name(self) -> str:
        return "embedded"

    async def probe(self) -> BackendCapabilities:
        """Report GStreamer availability; never claims playback it cannot do."""
        if self._capabilities is not None:
            return self._capabilities
        gst = _load_gst()
        if gst is None:
            self._capabilities = BackendCapabilities(available=False, reason=_UNAVAILABLE_REASON)
            return self._capabilities
        gst.init(None)
        self._capabilities = BackendCapabilities(
            available=True,
            codecs=("H264", "H265", "MJPEG"),
            transports=("rtsp", "http", "https"),
            supports_credentials=True,
            version=str(gst.version_string()),
        )
        return self._capabilities

    async def open(self, stream: StreamDescriptor, credentials: SecretRef | None = None) -> str:
        gst = _load_gst()
        if gst is None:
            raise StreamOpenError(_UNAVAILABLE_REASON)
        gst.init(None)
        resolved = self._credentials(credentials)

        session_id = new_session_id("embedded")
        pipeline = gst.Pipeline.new(f"kamkatz-{session_id}")
        if pipeline is None:
            raise StreamOpenError("GStreamer could not create a pipeline")

        scheme = urlsplit(stream.uri).scheme.lower()
        source_name = "rtspsrc" if scheme in ("rtsp", "rtsps") else "souphttpsrc"
        source = gst.ElementFactory.make(source_name, "source")
        decode = gst.ElementFactory.make("decodebin", "decode")
        sink = gst.ElementFactory.make("autovideosink", "sink")
        missing = [
            element_name
            for element_name, element in (
                (source_name, source),
                ("decodebin", decode),
                ("autovideosink", sink),
            )
            if element is None
        ]
        if missing:
            raise StreamOpenError("GStreamer is missing required elements: " + ", ".join(missing))

        source.set_property("location", _strip_userinfo(stream.uri))
        if resolved is not None:
            # In-process properties, never argv.
            if source.find_property("user-id") is not None:
                source.set_property("user-id", resolved.username)
            if source.find_property("user-pw") is not None:
                source.set_property("user-pw", resolved.password)

        for element in (source, decode, sink):
            pipeline.add(element)
        source.connect("pad-added", _link_pad, decode)
        decode.connect("pad-added", _link_pad, sink)

        _log.info("starting embedded playback: %s", " ".join(redact_argv([stream.display_uri])))
        result = pipeline.set_state(gst.State.PLAYING)
        if result == gst.StateChangeReturn.FAILURE:
            pipeline.set_state(gst.State.NULL)
            raise StreamOpenError("GStreamer refused to start the playback pipeline")

        self._sessions[session_id] = _EmbeddedSession(
            session_id=session_id, pipeline=pipeline, gst=gst, descriptor=stream
        )
        return session_id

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

    async def status(self, session_id: str) -> PlaybackStatus:
        session = self._session(session_id)
        gst = session.gst
        state, _pending = session.pipeline.get_state(0)
        bus = session.pipeline.get_bus()
        message = bus.pop_filtered(gst.MessageType.ERROR) if bus is not None else None
        if message is not None:
            error, _debug = message.parse_error()
            return PlaybackStatus(
                session_id=session_id,
                backend=self.kind,
                state=PlaybackState.FAILED,
                detail=redact_argv([str(error)])[0],
            )
        if state == gst.State.PLAYING:
            playback, detail = PlaybackState.RUNNING, "playing"
        elif state == gst.State.PAUSED:
            playback, detail = PlaybackState.STARTING, "buffering"
        elif state in (gst.State.NULL, gst.State.READY):
            playback, detail = PlaybackState.STOPPED, "pipeline stopped"
        else:
            playback, detail = PlaybackState.FAILED, f"unexpected GStreamer state: {state}"
        return PlaybackStatus(session_id=session_id, backend=self.kind, state=playback, detail=detail)

    async def stop(self, session_id: str) -> None:
        session = self._session(session_id)
        session.pipeline.set_state(session.gst.State.NULL)
        session.state = PlaybackState.STOPPED
        session.detail = "stopped by operator"

    async def stop_all(self) -> None:
        for session_id in list(self._sessions):
            await self.stop(session_id)

    def _session(self, session_id: str) -> _EmbeddedSession:
        session = self._sessions.get(session_id)
        if session is None:
            raise SessionNotFoundError(f"unknown embedded session: {session_id!r}")
        return session


def _strip_userinfo(uri: str) -> str:
    """Drop inline credentials; they belong in element properties, not the URI."""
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


def _link_pad(_source: Any, pad: Any, target: Any) -> None:
    """Link the first video pad of ``source`` into ``target``'s sink pad."""
    caps = pad.get_current_caps() or pad.query_caps(None)
    if caps is None or not caps.to_string().startswith("video/"):
        return
    sink_pad = target.get_static_pad("sink")
    if sink_pad is not None and not sink_pad.is_linked():
        pad.link(sink_pad)
