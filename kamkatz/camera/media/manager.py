"""Stream negotiation, backend selection and the camera media manager.

``CameraStreamManager`` is the one object the CLI/TUI talks to.  It owns no
playback logic itself: discovery lists descriptors, the negotiator picks the
right main/sub stream, and the controller selects and supervises a backend.

Operator viewing actions - and every failure or rejection - are written to the
optional :class:`~kamkatz.app.audit.AuditLog` with redacted URIs only.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Sequence
from dataclasses import dataclass

from kamkatz.app.audit import AuditDecision, AuditLog
from kamkatz.evidence.models import (
    EvidenceArtifact,
    EvidenceConflictError,
    EvidenceValidationError,
)
from kamkatz.evidence.storage import EvidenceStore
from kamkatz.scope.models import ActionClass

from .backends.base import MediaBackend
from .backends.embedded import EmbeddedBackend
from .backends.snapshot import SnapshotBackend
from .backends.vlc import VLCBackend
from .models import (
    BackendCapabilities,
    BackendKind,
    BackendUnavailableError,
    MediaError,
    MediaSession,
    PlaybackState,
    PlaybackStatus,
    ProfileConfidence,
    SecretRef,
    SessionNotFoundError,
    StreamDescriptor,
    StreamOpenError,
    utc_now,
)
from .streams import ProfileDiscovery

__all__ = [
    "CameraStreamManager",
    "PlaybackController",
    "StreamEvidenceRecorder",
    "StreamNegotiator",
    "default_backends",
]

_log = logging.getLogger(__name__)


def default_backends() -> list[MediaBackend]:
    """The real backends in auto-selection preference order."""
    return [VLCBackend(), EmbeddedBackend(), SnapshotBackend()]


class StreamNegotiator:
    """Pick one descriptor from the discovered profiles."""

    def select(
        self,
        streams: Sequence[StreamDescriptor],
        *,
        profile: str = "main",
        allow_low_confidence: bool = False,
    ) -> StreamDescriptor | None:
        """Return the best matching stream, or ``None`` when nothing matches.

        ``profile`` is ``main``, ``sub`` or ``auto``.  Low-confidence guessed
        paths are only returned when nothing better exists (or when the caller
        explicitly allows them), so they are never the primary workflow.
        """
        if profile not in ("main", "sub", "auto"):
            raise ValueError(f"unknown profile selection: {profile!r}")
        if not streams:
            return None
        ordered = sorted(streams, key=_stream_order)
        if profile == "main":
            pool = [stream for stream in ordered if stream.profile.is_main_stream] or ordered
        elif profile == "sub":
            pool = [stream for stream in ordered if not stream.profile.is_main_stream] or ordered
        else:
            pool = ordered
        if not allow_low_confidence:
            preferred = [s for s in pool if s.profile.confidence is not ProfileConfidence.LOW]
            if not preferred:
                preferred = [s for s in ordered if s.profile.confidence is not ProfileConfidence.LOW]
            pool = preferred or pool
        return pool[0] if pool else None


def _stream_order(stream: StreamDescriptor) -> tuple[int, bool, str]:
    return (
        -stream.profile.confidence.rank,
        not stream.profile.is_main_stream,
        stream.profile.profile_id,
    )


class PlaybackController:
    """Select a backend and route a session to the backend that owns it."""

    def __init__(self, backends: Sequence[MediaBackend]) -> None:
        self._backends: dict[BackendKind, MediaBackend] = {}
        for backend in backends:
            if backend.kind == BackendKind.AUTO:
                raise ValueError("a backend cannot have kind AUTO")
            self._backends[backend.kind] = backend
        self._session_backends: dict[str, BackendKind] = {}

    @property
    def backends(self) -> dict[BackendKind, MediaBackend]:
        return dict(self._backends)

    async def capabilities(self) -> dict[BackendKind, BackendCapabilities]:
        """Probe every configured backend concurrently."""
        kinds = list(self._backends)
        results = await asyncio.gather(*(self._backends[kind].probe() for kind in kinds))
        return dict(zip(kinds, results, strict=True))

    async def select(self, requested: BackendKind = BackendKind.AUTO) -> MediaBackend:
        """Resolve an explicit backend or auto-select in preference order."""
        kind = requested if isinstance(requested, BackendKind) else BackendKind(requested)
        capabilities = await self.capabilities()
        if kind != BackendKind.AUTO:
            backend = self._backends.get(kind)
            if backend is None:
                raise BackendUnavailableError(
                    f"backend {kind.value!r} is not configured; available: "
                    + (", ".join(k.value for k in self._backends) or "none")
                )
            capability = capabilities[kind]
            if not capability.available:
                raise BackendUnavailableError(f"backend {kind.value!r} is unavailable: {capability.reason}")
            return backend
        for candidate in BackendKind.explicit():
            backend = self._backends.get(candidate)
            if backend is not None and capabilities[candidate].available:
                return backend
        reasons = []
        for candidate in BackendKind.explicit():
            capability = capabilities.get(candidate)
            if capability is None:
                reasons.append(f"{candidate.value}: not configured")
            else:
                reasons.append(f"{candidate.value}: {capability.reason or 'unavailable'}")
        raise BackendUnavailableError("no playback backend is available (" + "; ".join(reasons) + ")")

    async def open(
        self,
        stream: StreamDescriptor,
        *,
        backend: BackendKind = BackendKind.AUTO,
        credentials: SecretRef | None = None,
    ) -> PlaybackStatus:
        """Open ``stream`` on the selected backend and return its first status."""
        selected = await self.select(backend)
        session_id = await selected.open(stream, credentials)
        self._session_backends[session_id] = selected.kind
        return await selected.status(session_id)

    async def status(self, session_id: str) -> PlaybackStatus:
        backend = self._backend_for(session_id)
        return await backend.status(session_id)

    async def stop(self, session_id: str) -> None:
        backend = self._backend_for(session_id)
        await backend.stop(session_id)

    async def stop_all(self) -> None:
        """Stop every session this controller knows about."""
        for session_id in list(self._session_backends):
            try:
                await self.stop(session_id)
            except MediaError as exc:
                _log.warning("could not stop session %s: %s", session_id, exc)

    def _backend_for(self, session_id: str) -> MediaBackend:
        kind = self._session_backends.get(session_id)
        if kind is None:
            raise SessionNotFoundError(f"unknown playback session: {session_id!r}")
        backend = self._backends.get(kind)
        if backend is None:
            raise SessionNotFoundError(f"backend for session {session_id!r} is gone")
        return backend


class StreamEvidenceRecorder:
    """Record playback lifecycle events as redacted evidence artifacts."""

    def __init__(self, store: EvidenceStore, *, run_id: str, asset_id: str = "") -> None:
        self._store = store
        self._run_id = run_id
        self._asset_id = asset_id

    def record(self, event: str, session: MediaSession) -> EvidenceArtifact | None:
        """Append one event; duplicate or invalid evidence is skipped, never raised."""
        secret_reference = (
            session.descriptor.secret_ref.reference_id if session.descriptor.secret_ref is not None else ""
        )
        payload = json.dumps(
            {
                "event": event,
                "session_id": session.session_id,
                "asset": session.asset,
                "backend": session.backend.value,
                "state": session.state.value,
                "profile_id": session.descriptor.profile.profile_id,
                "uri": session.descriptor.display_uri,
                "detail": session.detail,
                "timestamp": utc_now(),
            },
            sort_keys=True,
        )
        artifact = EvidenceArtifact(
            evidence_id=f"camera-media-{event}-{session.session_id}",
            run_id=self._run_id,
            asset_id=self._asset_id or session.asset,
            check_id="camera-media",
            check_version="1",
            target_id=session.asset,
            source_protocol=session.descriptor.profile.transport,
            mime_type="application/json",
            secret_reference=secret_reference,
        )
        try:
            return self._store.add(artifact, payload)
        except (EvidenceConflictError, EvidenceValidationError) as exc:
            _log.warning("could not record media evidence for %s: %s", session.session_id, exc)
            return None


@dataclass(slots=True)
class _AuditContext:
    audit: AuditLog
    run_id: str
    operator: str


class CameraStreamManager:
    """Discover, negotiate, open, inspect and stop camera media sessions."""

    def __init__(
        self,
        *,
        discovery: ProfileDiscovery | None = None,
        negotiator: StreamNegotiator | None = None,
        controller: PlaybackController | None = None,
        audit: AuditLog | None = None,
        run_id: str = "",
        operator: str = "",
        recorder: StreamEvidenceRecorder | None = None,
    ) -> None:
        self._discovery = discovery
        self._negotiator = negotiator if negotiator is not None else StreamNegotiator()
        self._controller = controller if controller is not None else PlaybackController(default_backends())
        self._audit = (
            _AuditContext(audit=audit, run_id=run_id or "camera-media", operator=operator)
            if audit is not None
            else None
        )
        self._recorder = recorder
        self._sessions: dict[str, MediaSession] = {}

    # ---------------------------------------------------------------- discovery
    async def discover(self) -> list[StreamDescriptor]:
        """List stream descriptors from the configured discovery context."""
        if self._discovery is None:
            return []
        return await self._discovery.discover()

    def select(
        self,
        streams: Sequence[StreamDescriptor],
        *,
        profile: str = "main",
        allow_low_confidence: bool = False,
    ) -> StreamDescriptor | None:
        """Negotiate one descriptor out of ``streams``."""
        return self._negotiator.select(streams, profile=profile, allow_low_confidence=allow_low_confidence)

    # ---------------------------------------------------------------- playback
    async def open(
        self,
        stream: StreamDescriptor,
        *,
        backend: BackendKind = BackendKind.AUTO,
        credentials: SecretRef | None = None,
        asset: str = "",
    ) -> PlaybackStatus:
        """Open one descriptor on the selected backend and track the session."""
        target = asset or stream.profile.profile_id
        authenticated = credentials is not None or stream.secret_ref is not None
        try:
            status = await self._controller.open(stream, backend=backend, credentials=credentials)
        except MediaError as exc:
            self._record_audit(
                action="view",
                target=target,
                decision=AuditDecision.DENY,
                reason=str(exc),
                stream=stream,
                backend=backend,
                authenticated=authenticated,
            )
            raise
        session = MediaSession(
            session_id=status.session_id,
            asset=asset,
            descriptor=stream,
            backend=status.backend,
            state=status.state,
            detail=status.detail,
        )
        self._sessions[session.session_id] = session
        self._record_audit(
            action="view",
            target=target,
            decision=AuditDecision.ALLOW,
            reason="playback started",
            stream=stream,
            backend=status.backend,
            session_id=session.session_id,
            authenticated=authenticated,
        )
        self._record_evidence("opened", session)
        return status

    async def view(
        self,
        streams: Sequence[StreamDescriptor],
        *,
        profile: str = "main",
        backend: BackendKind = BackendKind.AUTO,
        credentials: SecretRef | None = None,
        asset: str = "",
    ) -> PlaybackStatus:
        """Negotiate and open a stream in one step."""
        stream = self.select(streams, profile=profile)
        if stream is None:
            self._record_audit(
                action="view",
                target=asset,
                decision=AuditDecision.DENY,
                reason=f"no {profile} stream profile matched",
                stream=None,
                backend=backend,
            )
            raise StreamOpenError(f"no {profile} stream profile matched the discovered streams")
        return await self.open(stream, backend=backend, credentials=credentials, asset=asset)

    async def status(self, session_id: str) -> PlaybackStatus:
        """Refresh and return one session's status."""
        status = await self._controller.status(session_id)
        session = self._sessions.get(session_id)
        if session is not None:
            session.apply(status)
        return status

    async def stop(self, session_id: str) -> None:
        """Stop one session and audit it."""
        await self._controller.stop(session_id)
        session = self._sessions.get(session_id)
        if session is not None:
            session.state = PlaybackState.STOPPED
            session.updated_at = utc_now()
            self._record_audit(
                action="stop",
                target=session.asset or session.descriptor.profile.profile_id,
                decision=AuditDecision.ALLOW,
                reason="operator stopped playback",
                stream=session.descriptor,
                backend=session.backend,
                session_id=session_id,
                authenticated=session.descriptor.requires_credentials,
            )
            self._record_evidence("stopped", session)

    async def stop_all(self) -> None:
        """Stop every session; children never survive the process."""
        await self._controller.stop_all()
        for session in self._sessions.values():
            if session.state is not PlaybackState.STOPPED:
                session.state = PlaybackState.STOPPED
                session.updated_at = utc_now()
                self._record_evidence("stopped", session)

    def list_sessions(self) -> list[MediaSession]:
        """Sessions oldest first."""
        return sorted(self._sessions.values(), key=lambda s: (s.created_at, s.session_id))

    # ------------------------------------------------------------------ audit
    def _record_audit(
        self,
        *,
        action: str,
        target: str,
        decision: AuditDecision,
        reason: str,
        stream: StreamDescriptor | None,
        backend: BackendKind,
        session_id: str = "",
        authenticated: bool = False,
    ) -> None:
        if self._audit is None:
            return
        metadata = {
            "action": action,
            "backend": backend.value,
            "session_id": session_id,
            "profile_id": stream.profile.profile_id if stream is not None else "",
            "uri": stream.display_uri if stream is not None else "",
        }
        self._audit.audit.record(
            run_id=self._audit.run_id,
            operator=self._audit.operator,
            action_class=(
                ActionClass.AUTHENTICATED_READ_ONLY if authenticated else ActionClass.SAFE_READ_ONLY
            ),
            target=target,
            decision=decision,
            reason=reason,
            metadata=metadata,
        )

    def _record_evidence(self, event: str, session: MediaSession) -> None:
        if self._recorder is not None:
            self._recorder.record(event, session)
