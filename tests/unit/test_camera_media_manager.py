"""Code-only tests for backend selection, negotiation, sessions and audit."""

from __future__ import annotations

import pytest

from kamkatz.app.audit import AuditDecision, AuditLog
from kamkatz.camera.media import (
    BackendCapabilities,
    BackendKind,
    BackendUnavailableError,
    CameraStreamManager,
    MediaSession,
    PlaybackController,
    PlaybackState,
    PlaybackStatus,
    ProfileConfidence,
    SecretRef,
    StreamDescriptor,
    StreamEvidenceRecorder,
    StreamNegotiator,
    StreamOpenError,
    StreamProfile,
)
from kamkatz.evidence.storage import EvidenceStore

CANARY = "canary-MANAGER-SECRET-5"
URI = f"rtsp://admin:{CANARY}@192.0.2.10:554/live"


class FakeBackend:
    def __init__(
        self,
        kind: BackendKind,
        *,
        available: bool = True,
        reason: str = "",
        fail_open: bool = False,
    ) -> None:
        self._kind = kind
        self._available = available
        self._reason = reason
        self._fail_open = fail_open
        self.opened: list[tuple[StreamDescriptor, SecretRef | None]] = []
        self.stopped: list[str] = []
        self._running: set[str] = set()
        self._counter = 0

    @property
    def kind(self) -> BackendKind:
        return self._kind

    @property
    def name(self) -> str:
        return self._kind.value

    async def probe(self) -> BackendCapabilities:
        return BackendCapabilities(
            available=self._available,
            reason="" if self._available else self._reason,
        )

    async def open(self, stream: StreamDescriptor, credentials: SecretRef | None = None) -> str:
        if self._fail_open:
            raise StreamOpenError(f"{self._kind.value} refused to open the stream")
        self._counter += 1
        session_id = f"{self._kind.value}-{self._counter}"
        self.opened.append((stream, credentials))
        self._running.add(session_id)
        return session_id

    async def status(self, session_id: str) -> PlaybackStatus:
        return PlaybackStatus(
            session_id=session_id,
            backend=self._kind,
            state=PlaybackState.RUNNING if session_id in self._running else PlaybackState.STOPPED,
            detail="playing" if session_id in self._running else "stopped",
        )

    async def stop(self, session_id: str) -> None:
        self.stopped.append(session_id)
        self._running.discard(session_id)


def _descriptor(uri: str = URI, *, main: bool = True) -> StreamDescriptor:
    return StreamDescriptor(
        profile=StreamProfile(
            profile_id="main" if main else "sub",
            codec="H264",
            transport="rtsp",
            uri_source="onvif-media1",
            confidence=ProfileConfidence.HIGH,
            is_main_stream=main,
        ),
        uri=uri,
    )


def _controller(*backends: FakeBackend) -> PlaybackController:
    return PlaybackController(list(backends))  # type: ignore[arg-type]


async def test_auto_selection_prefers_vlc_then_embedded_then_snapshot() -> None:
    vlc = FakeBackend(BackendKind.VLC)
    embedded = FakeBackend(BackendKind.EMBEDDED, available=False, reason="no GStreamer")
    snapshot = FakeBackend(BackendKind.SNAPSHOT)
    controller = _controller(snapshot, embedded, vlc)
    assert (await controller.select(BackendKind.AUTO)).kind is BackendKind.VLC

    vlc._available = False
    vlc._reason = "no VLC"
    assert (await controller.select(BackendKind.AUTO)).kind is BackendKind.SNAPSHOT

    embedded._available = True
    assert (await controller.select(BackendKind.AUTO)).kind is BackendKind.EMBEDDED


async def test_explicit_backend_choice_is_honoured() -> None:
    vlc = FakeBackend(BackendKind.VLC)
    embedded = FakeBackend(BackendKind.EMBEDDED)
    controller = _controller(vlc, embedded)
    assert (await controller.select(BackendKind.EMBEDDED)).kind is BackendKind.EMBEDDED


async def test_explicit_unavailable_backend_explains_reason() -> None:
    controller = _controller(FakeBackend(BackendKind.VLC, available=False, reason="VLC missing"))
    with pytest.raises(BackendUnavailableError, match="VLC missing"):
        await controller.select(BackendKind.VLC)


async def test_no_backend_available_explains_every_reason() -> None:
    controller = _controller(
        FakeBackend(BackendKind.VLC, available=False, reason="VLC not installed"),
        FakeBackend(BackendKind.EMBEDDED, available=False, reason="GStreamer missing"),
        FakeBackend(BackendKind.SNAPSHOT, available=False, reason="httpx missing"),
    )
    with pytest.raises(BackendUnavailableError) as excinfo:
        await controller.select(BackendKind.AUTO)
    message = str(excinfo.value)
    assert "VLC not installed" in message
    assert "GStreamer missing" in message
    assert "httpx missing" in message


async def test_controller_routes_status_and_stop_to_the_owning_backend() -> None:
    vlc = FakeBackend(BackendKind.VLC)
    controller = _controller(vlc)
    status = await controller.open(_descriptor(), backend=BackendKind.VLC)
    assert status.session_id == "vlc-1"
    assert (await controller.status(status.session_id)).state is PlaybackState.RUNNING
    await controller.stop_all()
    assert vlc.stopped == ["vlc-1"]


async def test_manager_open_records_redacted_audit_event() -> None:
    audit = AuditLog()
    manager = CameraStreamManager(
        controller=_controller(FakeBackend(BackendKind.VLC)),
        audit=audit,
        run_id="run-1",
        operator="alice",
    )
    status = await manager.open(_descriptor(), asset="asset-1")
    assert status.state is PlaybackState.RUNNING
    assert len(audit.events) == 1
    event = audit.events[0]
    assert event.decision == AuditDecision.ALLOW.value
    assert event.target == "asset-1"
    assert event.metadata["uri"] == _descriptor().display_uri
    assert CANARY not in str(dict(event.metadata))


async def test_manager_failed_open_is_audited_as_denied() -> None:
    audit = AuditLog()
    manager = CameraStreamManager(
        controller=_controller(FakeBackend(BackendKind.VLC, fail_open=True)),
        audit=audit,
        run_id="run-1",
    )
    with pytest.raises(StreamOpenError):
        await manager.open(_descriptor(), backend=BackendKind.VLC, asset="asset-1")
    assert len(audit.events) == 1
    assert audit.events[0].decision == AuditDecision.DENY.value
    assert "refused" in audit.events[0].reason


async def test_manager_view_without_matching_stream_is_rejected_and_audited() -> None:
    audit = AuditLog()
    manager = CameraStreamManager(controller=_controller(FakeBackend(BackendKind.VLC)), audit=audit)
    with pytest.raises(StreamOpenError, match="no main stream profile"):
        await manager.view([], asset="asset-1")
    assert audit.events[0].decision == AuditDecision.DENY.value


async def test_manager_tracks_sessions_and_stop_all() -> None:
    manager = CameraStreamManager(controller=_controller(FakeBackend(BackendKind.VLC)))
    await manager.open(_descriptor(), asset="asset-1")
    await manager.open(_descriptor(main=False), asset="asset-1")
    sessions = manager.list_sessions()
    assert len(sessions) == 2
    assert all(isinstance(session, MediaSession) for session in sessions)
    await manager.stop_all()
    assert all(session.state is PlaybackState.STOPPED for session in manager.list_sessions())


async def test_manager_records_redacted_stream_evidence(tmp_path) -> None:
    store = EvidenceStore(tmp_path / "evidence")
    recorder = StreamEvidenceRecorder(store, run_id="run-1")
    manager = CameraStreamManager(controller=_controller(FakeBackend(BackendKind.VLC)), recorder=recorder)
    await manager.open(_descriptor(), asset="asset-1")
    artifacts = store.artifacts()
    assert len(artifacts) == 1
    stored = store.read(artifacts[0].evidence_id)
    assert stored is not None
    assert CANARY.encode() not in stored
    assert b'"event": "opened"' in stored


async def test_manager_discover_without_context_is_empty() -> None:
    manager = CameraStreamManager(controller=_controller(FakeBackend(BackendKind.VLC)))
    assert await manager.discover() == []


def test_negotiator_prefers_high_confidence_over_low_guessed_path() -> None:
    negotiator = StreamNegotiator()
    low_main = StreamDescriptor(
        profile=StreamProfile(
            profile_id="guess",
            confidence=ProfileConfidence.LOW,
            is_main_stream=True,
        ),
        uri="rtsp://192.0.2.10/guess",
    )
    high_sub = StreamDescriptor(
        profile=StreamProfile(
            profile_id="onvif-sub",
            confidence=ProfileConfidence.HIGH,
            is_main_stream=False,
        ),
        uri="rtsp://192.0.2.10/onvif",
    )
    selected = negotiator.select([low_main, high_sub], profile="main")
    assert selected is not None
    assert selected.profile.profile_id == "onvif-sub"


def test_negotiator_sub_and_auto_selection() -> None:
    negotiator = StreamNegotiator()
    main = _descriptor()
    sub = _descriptor(main=False)
    assert negotiator.select([main, sub], profile="sub").profile.profile_id == "sub"  # type: ignore[union-attr]
    assert negotiator.select([sub, main], profile="auto").profile.profile_id == "main"  # type: ignore[union-attr]
    assert negotiator.select([], profile="main") is None
    with pytest.raises(ValueError):
        negotiator.select([main], profile="sideways")
