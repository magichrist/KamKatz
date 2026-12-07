"""Code-only tests for the audited operation lifecycle."""

from __future__ import annotations

import asyncio

from kamkatz.app.audit import AuditLog
from kamkatz.camera.hardware.capabilities import (
    CAPABILITY_DAY_NIGHT,
    Capability,
    CapabilityCategory,
    CapabilityRegistry,
    DiscoveryStatus,
    ValueRange,
)
from kamkatz.camera.hardware.models import (
    ControlState,
    OperationOutcome,
    OperationRequest,
    OperationResult,
    ProviderError,
    ValidationResult,
    utc_now,
)
from kamkatz.camera.hardware.operations import (
    EmergencyStopManager,
    OperationAudit,
    OperationExecutor,
)
from kamkatz.camera.hardware.providers.base import ProviderMetadata
from kamkatz.scope.models import (
    ActionClass,
    Approval,
    Scope,
)
from kamkatz.scope.policy import ScopePolicy

ASSET = "192.0.2.10"


class FakeProvider:
    """Minimal normalized provider with controllable state and failures."""

    def __init__(
        self,
        *,
        writable: bool = True,
        fail: bool = False,
        readback: str | None = None,
        slow: bool = False,
    ) -> None:
        self._metadata = ProviderMetadata(
            provider_id="fake-provider", vendor="Fake", protocol="test", writable=writable
        )
        self.state = "day"
        self.writable = writable
        self.fail = fail
        self.readback = readback
        self.slow = slow
        self.writes: list[object] = []
        self.stops: list[str | None] = []

    @property
    def metadata(self) -> ProviderMetadata:
        return self._metadata

    @property
    def provider_id(self) -> str:
        return self._metadata.provider_id

    async def discover_controls(self) -> list[Capability]:
        return [_capability(writable=self.writable)]

    async def read_state(self, capability_id: str) -> ControlState:
        if self.fail:
            raise ProviderError("read failed")
        return ControlState(
            capability_id=capability_id,
            value=self.state,
            readable=True,
            observed_at=utc_now(),
            source=self.provider_id,
        )

    async def get_supported_ranges(self, capability_id: str) -> ValueRange | None:
        return ValueRange(enum_values=("auto", "day", "night"))

    async def validate_operation(self, request: OperationRequest) -> ValidationResult:
        if not self.writable:
            return ValidationResult.reject("control is read-only")
        if request.value not in ("auto", "day", "night"):
            return ValidationResult.reject(f"unsupported value {request.value!r}")
        return ValidationResult(allowed=True, reason="ok", normalized_value=request.value)

    async def execute_operation(self, request: OperationRequest) -> OperationResult:
        self.writes.append(request.value)
        if self.slow:
            await asyncio.sleep(5)
        if self.fail:
            raise ProviderError("device write failed")
        if request.value is not None:
            self.state = self.readback if self.readback is not None else str(request.value)
        after = ControlState(
            capability_id=request.capability_id,
            value=self.state,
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


def _capability(writable: bool = True) -> Capability:
    return Capability(
        capability_id=CAPABILITY_DAY_NIGHT,
        name="Day/night mode",
        category=CapabilityCategory.DAY_NIGHT,
        provider="fake-provider",
        discovery_status=DiscoveryStatus.OBSERVED,
        readable=True,
        writable=writable,
        current_value="day",
        current_value_at=utc_now(),
        value_range=ValueRange(enum_values=("auto", "day", "night")),
    )


def _scope(
    *,
    authorized: tuple[str, ...] = (ASSET,),
    approvals: tuple[Approval, ...] = (Approval(approver="tester"),),
    action_classes: frozenset[ActionClass] = frozenset(
        {ActionClass.SAFE_READ_ONLY, ActionClass.INTRUSIVE_STATE_CHANGE}
    ),
) -> Scope:
    return Scope(
        schema_version=1,
        scope_id="scope-1",
        operator="tester",
        engagement="unit-test",
        authorized=authorized,
        exclusions=(),
        allowed_interfaces=("test0",),
        discovery_methods=("manual",),
        allowed_action_classes=action_classes,
        allowed_ports=frozenset({80, 443}),
        allowed_protocols=frozenset({"http", "https"}),
        credentials=(),
        external_services=(),
        time_window=None,
        max_hosts=10,
        max_requests=100,
        rate_limit=10.0,
        concurrency=1,
        max_response_bytes=1024,
        max_duration_seconds=60.0,
        approvals=approvals,
    )


def _executor(
    provider: FakeProvider,
    *,
    policy: ScopePolicy | None = None,
    audit: AuditLog | None = None,
    emergency: EmergencyStopManager | None = None,
) -> tuple[OperationExecutor, AuditLog]:
    registry = CapabilityRegistry()
    registry.register(_capability(writable=provider.writable))
    log = audit if audit is not None else AuditLog()
    executor = OperationExecutor(
        registry,
        # Writes fail closed without a scope policy, so the lifecycle tests
        # exercise the rest of the pipeline under an explicit permissive scope.
        policy=policy if policy is not None else ScopePolicy(_scope()),
        audit=OperationAudit(log, run_id="test-run"),
        emergency=emergency,
    )
    return executor, log


# ------------------------------------------------------------------ scope


async def test_out_of_scope_asset_is_rejected_and_audited() -> None:
    provider = FakeProvider()
    executor, audit = _executor(
        provider, policy=ScopePolicy(_scope(authorized=("198.51.100.7",)))
    )
    result = await executor.execute(
        provider,
        OperationRequest(CAPABILITY_DAY_NIGHT, "night", confirm=True),
        asset_id=ASSET,
    )
    assert result.outcome is OperationOutcome.REJECTED
    assert "scope denied" in result.reason
    assert provider.writes == []
    assert audit.events[-1].decision == "deny"
    assert result.audit_id == "test-run:1"


async def test_intrusive_write_requires_scope_approval() -> None:
    provider = FakeProvider()
    executor, _audit = _executor(provider, policy=ScopePolicy(_scope(approvals=())))
    result = await executor.execute(
        provider,
        OperationRequest(CAPABILITY_DAY_NIGHT, "night", confirm=True),
        asset_id=ASSET,
    )
    assert result.outcome is OperationOutcome.REJECTED
    assert "explicit approval" in result.reason
    assert provider.writes == []


async def test_no_scope_policy_rejects_writes_but_allows_reads() -> None:
    provider = FakeProvider()
    log = AuditLog()
    registry = CapabilityRegistry()
    registry.register(_capability())
    executor = OperationExecutor(registry, audit=OperationAudit(log, run_id="no-scope"))

    write = await executor.execute(
        provider,
        OperationRequest(CAPABILITY_DAY_NIGHT, "night", confirm=True),
        asset_id=ASSET,
    )
    assert write.outcome is OperationOutcome.REJECTED
    assert "no scope policy" in write.reason
    assert provider.writes == []
    assert log.events[-1].decision == "deny"

    read = await executor.execute(
        provider, OperationRequest(CAPABILITY_DAY_NIGHT), asset_id=ASSET
    )
    assert read.outcome is OperationOutcome.ACCEPTED


async def test_scope_without_intrusive_class_rejects_write_but_allows_read() -> None:
    provider = FakeProvider()
    executor, _audit = _executor(
        provider,
        policy=ScopePolicy(
            _scope(action_classes=frozenset({ActionClass.SAFE_READ_ONLY}))
        ),
    )
    write = await executor.execute(
        provider,
        OperationRequest(CAPABILITY_DAY_NIGHT, "night", confirm=True),
        asset_id=ASSET,
    )
    assert write.outcome is OperationOutcome.REJECTED
    read = await executor.execute(
        provider, OperationRequest(CAPABILITY_DAY_NIGHT), asset_id=ASSET
    )
    assert read.outcome is OperationOutcome.ACCEPTED
    assert read.reason == "state read"


# ------------------------------------------------------------------ confirmation


async def test_write_without_confirm_is_rejected_before_any_device_call() -> None:
    provider = FakeProvider()
    executor, audit = _executor(provider)
    result = await executor.execute(
        provider,
        OperationRequest(CAPABILITY_DAY_NIGHT, "night"),
        asset_id=ASSET,
    )
    assert result.outcome is OperationOutcome.REJECTED
    assert "confirmation" in result.reason
    assert provider.writes == []
    assert audit.events[-1].decision == "deny"
    assert result.preview


# ------------------------------------------------------------------ range validation


async def test_out_of_range_value_is_rejected_explicitly() -> None:
    provider = FakeProvider()
    executor, _audit = _executor(provider)
    result = await executor.execute(
        provider,
        OperationRequest(CAPABILITY_DAY_NIGHT, "purple", confirm=True),
        asset_id=ASSET,
    )
    assert result.outcome is OperationOutcome.REJECTED
    assert "unsupported value" in result.reason
    assert provider.writes == []


async def test_read_only_capability_rejects_write() -> None:
    provider = FakeProvider(writable=False)
    executor, _audit = _executor(provider)
    result = await executor.execute(
        provider,
        OperationRequest(CAPABILITY_DAY_NIGHT, "night", confirm=True),
        asset_id=ASSET,
    )
    assert result.outcome is OperationOutcome.REJECTED
    assert "not writable" in result.reason


# ------------------------------------------------------------------ readback


async def test_matching_readback_is_verified() -> None:
    provider = FakeProvider()
    executor, audit = _executor(provider)
    result = await executor.execute(
        provider,
        OperationRequest(CAPABILITY_DAY_NIGHT, "night", confirm=True),
        asset_id=ASSET,
    )
    assert result.outcome is OperationOutcome.VERIFIED
    assert result.readback == "night"
    assert result.before is not None and result.before.value == "day"
    assert result.after is not None and result.after.value == "night"
    assert result.restore_offer is not None
    assert result.restore_offer.values == {CAPABILITY_DAY_NIGHT: "day"}
    assert result.operation_id.startswith("op-")
    assert audit.events[-1].decision == "allow"


async def test_mismatched_readback_is_unverified() -> None:
    provider = FakeProvider(readback="auto")
    executor, _audit = _executor(provider)
    result = await executor.execute(
        provider,
        OperationRequest(CAPABILITY_DAY_NIGHT, "night", confirm=True),
        asset_id=ASSET,
    )
    assert result.outcome is OperationOutcome.UNVERIFIED
    assert result.readback == "auto"
    assert "does not match" in result.reason


async def test_failed_state_read_is_reported_not_faked() -> None:
    provider = FakeProvider(fail=True)
    executor, audit = _executor(provider)
    result = await executor.execute(
        provider, OperationRequest(CAPABILITY_DAY_NIGHT), asset_id=ASSET
    )
    assert result.outcome is OperationOutcome.FAILED
    assert result.reason == "state read failed"
    assert audit.events[-1].decision == "deny"


# ------------------------------------------------------------------ emergency stop


async def test_latched_emergency_stop_refuses_write_and_stops_provider() -> None:
    provider = FakeProvider()
    emergency = EmergencyStopManager()
    emergency.latch("operator hit stop")
    executor, audit = _executor(provider, emergency=emergency)
    result = await executor.execute(
        provider,
        OperationRequest(CAPABILITY_DAY_NIGHT, "night", confirm=True),
        asset_id=ASSET,
    )
    assert result.outcome is OperationOutcome.STOPPED
    assert "emergency stop" in result.reason
    assert provider.writes == []
    assert provider.stops == [CAPABILITY_DAY_NIGHT]
    assert audit.events[-1].decision == "deny"

    emergency.reset()
    assert not emergency.stopped


async def test_emergency_stop_interrupts_an_in_flight_operation() -> None:
    provider = FakeProvider(slow=True)
    emergency = EmergencyStopManager()
    executor, _audit = _executor(provider, emergency=emergency)

    async def trip() -> None:
        await asyncio.sleep(0.01)
        emergency.latch("during operation")

    tripper = asyncio.create_task(trip())
    result = await executor.execute(
        provider,
        OperationRequest(CAPABILITY_DAY_NIGHT, "night", confirm=True, timeout=5.0),
        asset_id=ASSET,
    )
    await tripper
    assert result.outcome is OperationOutcome.STOPPED
    assert provider.stops


# ------------------------------------------------------------------ failure / timeout


async def test_timeout_is_bounded_and_stops_the_provider() -> None:
    provider = FakeProvider(slow=True)
    executor, _audit = _executor(provider)
    result = await executor.execute(
        provider,
        OperationRequest(CAPABILITY_DAY_NIGHT, "night", confirm=True, timeout=0.01),
        asset_id=ASSET,
    )
    assert result.outcome is OperationOutcome.FAILED
    assert "timed out" in result.reason
    assert provider.stops


# ------------------------------------------------------------------ audit


async def test_audit_records_success_rejection_and_failure() -> None:
    audit = AuditLog()
    provider = FakeProvider()
    executor, _log = _executor(provider, audit=audit)

    await executor.execute(
        provider,
        OperationRequest(CAPABILITY_DAY_NIGHT, "night", confirm=True),
        asset_id=ASSET,
    )
    await executor.execute(
        provider,
        OperationRequest(CAPABILITY_DAY_NIGHT, "auto"),
        asset_id=ASSET,
    )
    failing = FakeProvider(fail=True)
    failing_executor, _ = _executor(failing, audit=audit)
    await failing_executor.execute(
        failing,
        OperationRequest(CAPABILITY_DAY_NIGHT, "night", confirm=True),
        asset_id=ASSET,
    )

    events = audit.events
    assert len(events) == 3
    assert [event.decision for event in events] == ["allow", "deny", "deny"]
    assert [event.metadata["outcome"] for event in events] == [
        "verified",
        "rejected",
        "failed",
    ]
    assert events[0].action_class == ActionClass.INTRUSIVE_STATE_CHANGE.value
    assert audit.verify()
