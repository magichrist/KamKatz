"""Phase 16 tests: capability states, safe media, PTZ and hardware operations.

These exercise the behaviour the Phase 16 acceptance criteria name: the
capability-state vocabulary, the IR-illuminator/IR-cut separation, fail-closed
unsupported operations, credential-free argv/logs, explained backend selection,
snapshot fallback, bounded PTZ with stop/emergency stop, preset confirmation,
scope approval plus confirmation for state changes, readback recording, audited
view/snapshot actions and a denied scope that never touches the device.
"""

from __future__ import annotations

from dataclasses import replace

import pytest

from kamkatz.app.audit import AuditDecision, AuditLog
from kamkatz.camera.hardware.capabilities import (
    CAPABILITY_IR_CUT,
    CAPABILITY_IR_ILLUMINATOR,
    Capability,
    CapabilityCategory,
    CapabilityRegistry,
    DiscoveryStatus,
    ValueRange,
)
from kamkatz.camera.hardware.manager import CameraHardwareManager
from kamkatz.camera.hardware.models import (
    ControlState,
    OperationOutcome,
    OperationRequest,
    OperationResult,
    ValidationResult,
    utc_now,
)
from kamkatz.camera.hardware.providers.base import ProviderMetadata
from kamkatz.camera.media import (
    BackendCapabilities,
    BackendKind,
    CameraStreamManager,
    PlaybackController,
    PlaybackState,
    PlaybackStatus,
    ProfileConfidence,
    StreamDescriptor,
    StreamOpenError,
    StreamProfile,
)
from kamkatz.camera.media.backends.base import redact_argv
from kamkatz.camera.media.models import ScopeDeniedError
from kamkatz.camera.ptz.controller import PtzController, PtzStopUnavailableError
from kamkatz.camera.ptz.models import PtzBounds, PtzDirection, PtzMove
from kamkatz.scope.models import ActionClass
from kamkatz.scope.policy import ScopePolicy
from tests.fixtures.scope import permissive_policy, read_only_policy

ASSET = "192.0.2.10"
CANARY = "canary-PHASE16-SECRET-7"
SECRET_URI = f"rtsp://admin:{CANARY}@192.0.2.10:554/live"


# --------------------------------------------------------------------------- helpers


def _capability(
    capability_id: str,
    *,
    category: CapabilityCategory = CapabilityCategory.IMAGING,
    status: DiscoveryStatus = DiscoveryStatus.OBSERVED,
    readable: bool = True,
    writable: bool = True,
    value: object = None,
    value_range: ValueRange | None = None,
    evidence: tuple[str, ...] = (),
) -> Capability:
    return Capability(
        capability_id=capability_id,
        name=capability_id,
        category=category,
        provider="fake",
        discovery_status=status,
        readable=readable,
        writable=writable,
        current_value=value,
        current_value_at=utc_now() if readable else "",
        value_range=value_range,
        evidence_refs=evidence,
    )


class FakeControlProvider:
    """Normalized provider that records every device interaction."""

    def __init__(self, capabilities: list[Capability], *, fail_read: bool = False) -> None:
        self._metadata = ProviderMetadata(
            provider_id="fake", vendor="Fake", protocol="test", writable=True
        )
        self._capabilities = {cap.capability_id: cap for cap in capabilities}
        self.reads: list[str] = []
        self.writes: list[tuple[str, object]] = []
        self.stops: list[str | None] = []
        self.fail_read = fail_read

    @property
    def metadata(self) -> ProviderMetadata:
        return self._metadata

    @property
    def provider_id(self) -> str:
        return self._metadata.provider_id

    async def discover_controls(self) -> list[Capability]:
        return list(self._capabilities.values())

    async def read_state(self, capability_id: str) -> ControlState:
        self.reads.append(capability_id)
        if self.fail_read:
            return ControlState.unknown(capability_id, source=self.provider_id)
        capability = self._capabilities.get(capability_id)
        value = capability.current_value if capability is not None else None
        return ControlState(
            capability_id,
            value=value,
            readable=value is not None,
            observed_at=utc_now(),
            source=self.provider_id,
        )

    async def get_supported_ranges(self, capability_id: str) -> ValueRange | None:
        capability = self._capabilities.get(capability_id)
        return capability.value_range if capability is not None else None

    async def validate_operation(self, request: OperationRequest) -> ValidationResult:
        capability = self._capabilities.get(request.capability_id)
        if capability is None or not capability.writable or request.value is None:
            return ValidationResult.reject(f"unsupported control: {request.capability_id!r}")
        if (
            capability.value_range is not None
            and not isinstance(request.value, dict)
            and not capability.value_range.contains(request.value)
        ):
            return ValidationResult.reject("value out of range")
        return ValidationResult(allowed=True, reason="ok", normalized_value=request.value)

    async def execute_operation(self, request: OperationRequest) -> OperationResult:
        self.writes.append((request.capability_id, request.value))
        after = ControlState(
            request.capability_id,
            value=request.value,
            readable=True,
            observed_at=utc_now(),
            source=self.provider_id,
        )
        return OperationResult(
            outcome=OperationOutcome.ACCEPTED,
            capability_id=request.capability_id,
            provider=self.provider_id,
            requested_value=request.value,
            after=after,
        )

    async def stop_operation(self, capability_id: str | None = None) -> None:
        self.stops.append(capability_id)


async def _hardware(provider: FakeControlProvider, policy: ScopePolicy) -> CameraHardwareManager:
    manager = CameraHardwareManager(asset_id=ASSET, policy=policy)
    manager.register_provider(provider)
    await manager.discover()
    return manager


def _descriptor(uri: str = SECRET_URI, *, main: bool = True) -> StreamDescriptor:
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


class FakeMediaBackend:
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
        self.opened: list[StreamDescriptor] = []
        self._counter = 0

    @property
    def kind(self) -> BackendKind:
        return self._kind

    @property
    def name(self) -> str:
        return self._kind.value

    async def probe(self) -> BackendCapabilities:
        return BackendCapabilities(
            available=self._available, reason="" if self._available else self._reason
        )

    async def open(self, stream: StreamDescriptor, credentials: object = None) -> str:
        if self._fail_open:
            raise StreamOpenError(f"{self._kind.value} refused to open the stream")
        self._counter += 1
        self.opened.append(stream)
        return f"{self._kind.value}-{self._counter}"

    async def status(self, session_id: str) -> PlaybackStatus:
        return PlaybackStatus(
            session_id=session_id,
            backend=self._kind,
            state=PlaybackState.RUNNING,
            detail="playing",
        )

    async def stop(self, session_id: str) -> None:
        return None


def _media_controller(*backends: FakeMediaBackend) -> PlaybackController:
    return PlaybackController(list(backends))  # type: ignore[arg-type]


# --------------------------------------------------------------------------- capability states


def test_capability_states_cover_unsupported_and_failed() -> None:
    registry = CapabilityRegistry()
    registry.register(
        _capability("unknown-control", status=DiscoveryStatus.UNKNOWN, readable=False, writable=False)
    )
    registry.register(
        _capability(
            "unsupported-control", status=DiscoveryStatus.UNSUPPORTED, readable=False, writable=False
        )
    )
    registry.register(
        _capability("failed-control", status=DiscoveryStatus.UNKNOWN, readable=False, writable=False)
    )
    failed = registry.register(
        _capability(
            "failed-control",
            status=DiscoveryStatus.FAILED,
            readable=True,
            writable=True,
            evidence=("probe-error",),
        )
    )

    assert registry.get("unknown-control").state == "unknown"  # type: ignore[union-attr]
    assert registry.get("unsupported-control").state == "unsupported"  # type: ignore[union-attr]
    assert registry.get("unsupported-control").supported is False  # type: ignore[union-attr]
    assert failed.state == "failed"
    assert failed.supported is False
    # A failed probe must not leave a control readable/writable.
    assert failed.readable is False and failed.writable is False


def test_discovered_and_verified_states_are_reported() -> None:
    registry = CapabilityRegistry()
    discovered = registry.register(
        _capability("a", status=DiscoveryStatus.DISCOVERED, readable=False, writable=False)
    )
    readable = registry.register(
        _capability("b", status=DiscoveryStatus.OBSERVED, readable=True, writable=False)
    )
    writable = registry.register(
        _capability("c", status=DiscoveryStatus.OBSERVED, readable=True, writable=True)
    )
    verified = registry.register(
        _capability("d", status=DiscoveryStatus.VERIFIED, readable=True, writable=True)
    )

    assert discovered.state == "discovered"
    assert readable.state == "readable"
    assert writable.state == "writable"
    assert verified.state == "verified"


def test_ir_illuminator_is_never_inferred_from_ir_cut() -> None:
    registry = CapabilityRegistry()
    registry.register(
        _capability(
            CAPABILITY_IR_CUT,
            category=CapabilityCategory.IR_CUT,
            status=DiscoveryStatus.OBSERVED,
            readable=True,
            writable=True,
            value="on",
        )
    )
    # The IR-cut filter being on says nothing about the IR LEDs.
    assert registry.get(CAPABILITY_IR_ILLUMINATOR) is None

    registry.register(
        _capability(
            CAPABILITY_IR_ILLUMINATOR,
            category=CapabilityCategory.IR_ILLUMINATOR,
            status=DiscoveryStatus.UNSUPPORTED,
            readable=False,
            writable=False,
        )
    )
    illuminator = registry.get(CAPABILITY_IR_ILLUMINATOR)
    assert illuminator is not None
    assert illuminator.current_value is None
    assert illuminator.state == "unsupported"
    # The IR-cut reading is still untouched.
    assert registry.get(CAPABILITY_IR_CUT).current_value == "on"  # type: ignore[union-attr]


# --------------------------------------------------------------------------- hardware operations


async def test_unsupported_operation_fails_closed() -> None:
    provider = FakeControlProvider(
        [
            _capability(
                CAPABILITY_IR_ILLUMINATOR,
                category=CapabilityCategory.IR_ILLUMINATOR,
                status=DiscoveryStatus.UNSUPPORTED,
                readable=False,
                writable=False,
            )
        ]
    )
    manager = await _hardware(provider, permissive_policy(ASSET))

    result = await manager.set(CAPABILITY_IR_ILLUMINATOR, "on", confirm=True)

    assert result.outcome is OperationOutcome.REJECTED
    assert provider.writes == []


async def test_state_change_requires_scope_approval_and_confirmation() -> None:
    brightness = _capability(
        "brightness", value=50, value_range=ValueRange(minimum=0, maximum=100)
    )
    provider = FakeControlProvider([brightness])
    no_approval = ScopePolicy(replace(permissive_policy(ASSET).scope, approvals=()))
    manager = await _hardware(provider, no_approval)

    unapproved = await manager.set("brightness", 10, confirm=True)
    assert unapproved.outcome is OperationOutcome.REJECTED
    assert "approval" in unapproved.reason
    assert provider.writes == []

    approved = await _hardware(provider, permissive_policy(ASSET))
    unconfirmed = await approved.set("brightness", 10)
    assert unconfirmed.outcome is OperationOutcome.REJECTED
    assert "confirmation" in unconfirmed.reason
    assert provider.writes == []

    done = await approved.set("brightness", 10, confirm=True)
    assert done.outcome is OperationOutcome.VERIFIED
    # Read-back is recorded, not just claimed.
    assert done.readback == 10
    assert done.after is not None and done.after.value == 10
    assert done.audit_id


async def test_denied_scope_never_touches_the_device() -> None:
    provider = FakeControlProvider([_capability("brightness", value=50)])
    manager = await _hardware(provider, read_only_policy(ASSET))

    result = await manager.set("brightness", 10, confirm=True)

    assert result.outcome is OperationOutcome.REJECTED
    assert "scope denied" in result.reason
    assert provider.reads == []
    assert provider.writes == []


# --------------------------------------------------------------------------- credentials


def test_credentials_never_reach_argv_or_renderings() -> None:
    descriptor = _descriptor(SECRET_URI)
    assert CANARY not in repr(descriptor)
    assert CANARY not in str(descriptor.to_dict())
    assert CANARY not in descriptor.display_uri
    assert "admin" not in descriptor.display_uri

    argv = ["vlc", SECRET_URI, "--no-video-title-show"]
    redacted = redact_argv(argv)
    assert all(CANARY not in part for part in redacted)
    assert all("admin" not in part for part in redacted)


async def test_view_and_snapshot_are_audited_with_redacted_uri() -> None:
    audit = AuditLog()
    manager = CameraStreamManager(
        controller=_media_controller(
            FakeMediaBackend(BackendKind.VLC), FakeMediaBackend(BackendKind.SNAPSHOT)
        ),
        audit=audit,
        operator="tester",
    )

    await manager.open(_descriptor(SECRET_URI), backend=BackendKind.VLC, asset=ASSET)
    await manager.snapshot([_descriptor(SECRET_URI)], asset=ASSET)

    actions = [event.metadata.get("action") for event in audit.events]
    assert actions == ["view", "snapshot"]
    for event in audit.events:
        assert event.decision == AuditDecision.ALLOW.value
        assert CANARY not in str(event.metadata)
        assert event.metadata.get("uri")


# --------------------------------------------------------------------------- media selection


async def test_backend_auto_selection_explains_choice() -> None:
    controller = _media_controller(
        FakeMediaBackend(BackendKind.VLC, available=False, reason="VLC missing"),
        FakeMediaBackend(BackendKind.EMBEDDED),
        FakeMediaBackend(BackendKind.SNAPSHOT),
    )

    backend, reason = await controller.select_explained(BackendKind.AUTO)

    assert backend.kind is BackendKind.EMBEDDED
    assert "auto-selected" in reason
    assert "embedded" in reason
    assert "vlc: VLC missing" in reason


async def test_auto_falls_back_to_snapshot_when_live_backends_fail() -> None:
    vlc = FakeMediaBackend(BackendKind.VLC, fail_open=True)
    embedded = FakeMediaBackend(BackendKind.EMBEDDED, available=False, reason="no pipeline")
    snapshot = FakeMediaBackend(BackendKind.SNAPSHOT)
    controller = _media_controller(vlc, embedded, snapshot)

    status = await controller.open(_descriptor(), fallback=True)

    assert status.backend is BackendKind.SNAPSHOT
    assert len(snapshot.opened) == 1
    assert "fallback" in controller.explanation(status.session_id)


async def test_stream_limit_and_scope_are_enforced_before_opening() -> None:
    backend = FakeMediaBackend(BackendKind.VLC)
    manager = CameraStreamManager(
        controller=_media_controller(backend),
        policy=permissive_policy(ASSET),
        max_streams=1,
    )

    await manager.open(_descriptor(), backend=BackendKind.VLC, asset=ASSET)
    with pytest.raises(StreamOpenError):
        await manager.open(_descriptor(), backend=BackendKind.VLC, asset=ASSET)
    assert len(backend.opened) == 1

    out_of_scope = CameraStreamManager(
        controller=_media_controller(FakeMediaBackend(BackendKind.VLC)),
        policy=permissive_policy("198.51.100.99"),
    )
    with pytest.raises(ScopeDeniedError):
        await out_of_scope.open(_descriptor(), backend=BackendKind.VLC, asset=ASSET)


# --------------------------------------------------------------------------- PTZ


def _ptz_capabilities(*, stop: bool = True, presets: bool = True) -> list[Capability]:
    capabilities = [
        _capability("ptz", category=CapabilityCategory.PTZ, value={"pan": 0.0, "tilt": 0.0, "zoom": 0.0})
    ]
    if stop:
        capabilities.append(
            _capability("ptz-stop", category=CapabilityCategory.PTZ, readable=False, writable=True)
        )
    if presets:
        capabilities.append(
            _capability("ptz-presets", category=CapabilityCategory.PRESET, value=("1", "2"))
        )
    return capabilities


async def test_ptz_move_is_bounded_and_stop_is_available() -> None:
    provider = FakeControlProvider(_ptz_capabilities())
    manager = await _hardware(provider, permissive_policy(ASSET))
    controller = PtzController(manager, bounds=PtzBounds(max_speed=0.5))

    result = await controller.move(
        PtzMove(PtzDirection.RIGHT, speed=1.0, duration_seconds=2.0), confirm=True
    )

    assert result.ok
    capability_id, value = provider.writes[-1]
    assert capability_id == "ptz"
    assert value["pan"] == pytest.approx(0.5)  # clamped to the device/controller bound
    assert value["duration"] == pytest.approx(2.0)

    stopped = await controller.stop()
    assert stopped.ok
    assert provider.writes[-1][0] == "ptz-stop"


async def test_ptz_movement_refused_without_a_stop_path() -> None:
    provider = FakeControlProvider(_ptz_capabilities(stop=False))
    controller = PtzController(await _hardware(provider, permissive_policy(ASSET)))

    assert controller.can_move is False
    with pytest.raises(PtzStopUnavailableError):
        await controller.move(PtzMove(PtzDirection.LEFT), confirm=True)
    assert provider.writes == []


async def test_ptz_emergency_stop_latches_and_tells_the_provider_to_stop() -> None:
    provider = FakeControlProvider(_ptz_capabilities())
    manager = await _hardware(provider, permissive_policy(ASSET))
    controller = PtzController(manager)

    result = await controller.emergency_stop("operator pressed stop")

    assert result.outcome is OperationOutcome.STOPPED
    assert manager.emergency.stopped is True
    assert "ptz" in provider.stops


async def test_preset_movement_requires_confirmation() -> None:
    provider = FakeControlProvider(_ptz_capabilities())
    controller = PtzController(await _hardware(provider, permissive_policy(ASSET)))

    rejected = await controller.goto_preset("2")
    assert rejected.outcome is OperationOutcome.REJECTED
    assert "confirmation" in rejected.reason
    assert provider.writes == []

    accepted = await controller.goto_preset("2", confirm=True)
    assert accepted.ok
    assert provider.writes[-1] == ("ptz-presets", "2")


# Keep the import used even if the scope fixture changes shape.
def test_scope_fixture_grants_intrusive_actions() -> None:
    decision = permissive_policy(ASSET).authorize(ASSET, ActionClass.INTRUSIVE_STATE_CHANGE)
    assert decision.allowed is True
