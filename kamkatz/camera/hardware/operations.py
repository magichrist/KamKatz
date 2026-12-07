"""The audited hardware operation lifecycle.

Every control write walks the same twelve steps from the blueprint:

1. scope authorization (``SAFE_READ_ONLY`` for reads, ``INTRUSIVE_STATE_CHANGE``
   for writes, which the :class:`~kamkatz.scope.ScopePolicy` only allows with
   an explicit approval);
2. provider and capability support;
3. current-state read;
4. before-state snapshot;
5. range/enum validation;
6. operator-facing preview;
7. explicit confirmation (``confirm=True`` is mandatory for writes);
8. bounded execution (``asyncio.wait_for`` plus an operation id);
9. emergency stop;
10. readback classification (accepted / verified / unverified);
11. after-state, evidence and audit record - rejected and failed operations
    are audited too;
12. restore offer built from the before-state snapshot.

The executor never decides scope or capability semantics itself: the
:class:`OperationValidator` asks :class:`~kamkatz.scope.ScopePolicy` and the
provider, and the executor only sequences, bounds and records.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any

from kamkatz.app.audit import AuditDecision, AuditLog
from kamkatz.scope.models import ActionClass
from kamkatz.scope.policy import ScopePolicy

from .capabilities import Capability, CapabilityRegistry
from .models import (
    ControlState,
    EmergencyStopActive,
    OperationOutcome,
    OperationRequest,
    OperationResult,
    ProviderError,
    StateSnapshot,
    UnsupportedOperationError,
)
from .providers.base import CameraControlProvider

__all__ = [
    "EmergencyStopManager",
    "OperationAudit",
    "OperationExecutor",
    "OperationValidator",
    "ValidationOutcome",
]

_log = logging.getLogger(__name__)

#: How long the safety stop itself may take before it is abandoned.
STOP_TIMEOUT = 5.0


# ------------------------------------------------------------------ audit


class OperationAudit:
    """Writes every operation outcome - including rejections - to an AuditLog."""

    def __init__(
        self,
        audit: AuditLog | None = None,
        *,
        run_id: str = "camera-hardware",
        operator: str = "",
        scope_id: str = "",
    ) -> None:
        self._audit = audit if audit is not None else AuditLog()
        self._run_id = run_id
        self._operator = operator
        self._scope_id = scope_id

    @property
    def audit_log(self) -> AuditLog:
        return self._audit

    def record(
        self,
        request: OperationRequest,
        result: OperationResult,
        *,
        asset_id: str,
        action_class: ActionClass,
        provider_id: str = "",
    ) -> str:
        """Append one audit event and return its stable id."""
        if result.outcome in (
            OperationOutcome.REJECTED,
            OperationOutcome.FAILED,
            OperationOutcome.STOPPED,
        ):
            decision = AuditDecision.DENY
        else:
            decision = AuditDecision.ALLOW
        event = self._audit.record(
            run_id=self._run_id,
            operator=request.operator or self._operator,
            scope_id=self._scope_id,
            profile="camera-hardware",
            action_class=action_class,
            target=asset_id or "camera",
            decision=decision,
            reason=result.reason or result.outcome.value,
            metadata={
                "capability_id": request.capability_id,
                "provider": provider_id or result.provider,
                "outcome": result.outcome.value,
                "requested_value": request.value,
                "before": None if result.before is None else result.before.to_dict(),
                "after": None if result.after is None else result.after.to_dict(),
                "readback": result.readback,
                "preview": result.preview,
                "duration_seconds": round(result.duration_seconds, 3),
            },
        )
        return f"{self._run_id}:{event.sequence}"


# ------------------------------------------------------------------ emergency stop


class EmergencyStopManager:
    """Latching emergency stop shared by every operation on one manager.

    Once latched, new writes are refused and an in-flight operation is raced
    against the stop event.  Only an explicit :meth:`reset` clears it.
    """

    def __init__(self) -> None:
        self._reason: str | None = None
        self._event = asyncio.Event()

    @property
    def stopped(self) -> bool:
        return self._reason is not None

    @property
    def reason(self) -> str:
        return self._reason or ""

    def latch(self, reason: str = "operator emergency stop") -> None:
        """Latch the stop; the first reason wins."""
        if self._reason is None:
            self._reason = reason.strip() or "operator emergency stop"
            self._event.set()

    def reset(self) -> None:
        """Clear the latch explicitly (never automatic)."""
        self._reason = None
        self._event.clear()

    def check(self) -> None:
        """Raise when the stop is latched."""
        if self.stopped:
            raise EmergencyStopActive(f"emergency stop is latched: {self._reason}")

    async def wait(self) -> None:
        """Resolve when the stop is (or becomes) latched."""
        await self._event.wait()


# ------------------------------------------------------------------ validation


@dataclass(frozen=True, slots=True)
class ValidationOutcome:
    """Everything the executor needs after the pre-flight checks."""

    allowed: bool
    reason: str = ""
    capability: Capability | None = None
    action_class: ActionClass = ActionClass.SAFE_READ_ONLY
    normalized_value: Any = None
    requires_confirmation: bool = False
    preview: str = ""

    @property
    def is_write(self) -> bool:
        return self.requires_confirmation or self.action_class is ActionClass.INTRUSIVE_STATE_CHANGE


class OperationValidator:
    """Pre-flight gate: scope, capability support, range and confirmation."""

    def __init__(
        self,
        registry: CapabilityRegistry,
        *,
        policy: ScopePolicy | None = None,
    ) -> None:
        self._registry = registry
        self._policy = policy

    @property
    def policy(self) -> ScopePolicy | None:
        return self._policy

    def action_class(self, request: OperationRequest) -> ActionClass:
        """Writes are intrusive; reads are safe read-only."""
        return (
            ActionClass.INTRUSIVE_STATE_CHANGE
            if request.value is not None
            else ActionClass.SAFE_READ_ONLY
        )

    def authorize(self, asset_id: str, action_class: ActionClass) -> tuple[bool, str]:
        """Ask the scope policy.

        Without an attached policy only read-only work may proceed: a
        state-changing operation must never run unauthorized just because the
        operator omitted ``--scope``.
        """
        if self._policy is None:
            if action_class in (
                ActionClass.INTRUSIVE_STATE_CHANGE,
                ActionClass.EXTERNAL_NETWORK,
            ):
                return False, f"no scope policy attached; {action_class.value} requires --scope"
            return True, "no scope policy attached (read-only)"
        decision = self._policy.authorize(asset_id, action_class)
        return decision.allowed, decision.reason

    async def validate(
        self,
        provider: CameraControlProvider,
        request: OperationRequest,
        *,
        asset_id: str,
    ) -> ValidationOutcome:
        action_class = self.action_class(request)
        allowed, reason = self.authorize(asset_id, action_class)
        if not allowed:
            return ValidationOutcome(
                allowed=False,
                reason=f"scope denied: {reason}",
                action_class=action_class,
            )

        capability = self._registry.get(request.capability_id)
        if capability is None:
            return ValidationOutcome(
                allowed=False,
                reason=f"unknown capability: {request.capability_id!r}",
                action_class=action_class,
            )
        if capability.provider and capability.provider != provider.provider_id:
            return ValidationOutcome(
                allowed=False,
                reason=(
                    f"capability {request.capability_id!r} belongs to provider "
                    f"{capability.provider!r}, not {provider.provider_id!r}"
                ),
                capability=capability,
                action_class=action_class,
            )

        if request.value is None:
            if not capability.readable:
                return ValidationOutcome(
                    allowed=False,
                    reason=f"capability {request.capability_id!r} is not readable",
                    capability=capability,
                    action_class=action_class,
                )
            return ValidationOutcome(
                allowed=True,
                reason="read authorized",
                capability=capability,
                action_class=action_class,
                preview=self._preview(capability, request, None),
            )

        if not capability.writable:
            return ValidationOutcome(
                allowed=False,
                reason=f"capability {request.capability_id!r} is not writable",
                capability=capability,
                action_class=action_class,
            )
        provider_validation = await provider.validate_operation(request)
        if not provider_validation.allowed:
            return ValidationOutcome(
                allowed=False,
                reason=provider_validation.reason,
                capability=capability,
                action_class=action_class,
                requires_confirmation=True,
            )
        if not request.confirm:
            return ValidationOutcome(
                allowed=False,
                reason=(
                    f"writing {request.capability_id!r} requires explicit confirmation "
                    "(confirm=True / --confirm)"
                ),
                capability=capability,
                action_class=action_class,
                normalized_value=provider_validation.normalized_value,
                requires_confirmation=True,
                preview=self._preview(
                    capability, request, provider_validation.normalized_value
                ),
            )
        return ValidationOutcome(
            allowed=True,
            reason="write authorized",
            capability=capability,
            action_class=action_class,
            normalized_value=provider_validation.normalized_value,
            requires_confirmation=True,
            preview=self._preview(capability, request, provider_validation.normalized_value),
        )

    @staticmethod
    def _preview(capability: Capability, request: OperationRequest, normalized: Any) -> str:
        current = capability.current_value
        current_text = "unknown" if current is None else repr(current)
        target = "read" if request.value is None else repr(
            request.value if normalized is None else normalized
        )
        return (
            f"{capability.name} [{capability.capability_id}] via {capability.provider}: "
            f"{current_text} -> {target}; risk={capability.risk.value}; "
            f"confirmation={capability.confirmation_class.value}; timeout={request.timeout:g}s"
        )


# ------------------------------------------------------------------ executor


class OperationExecutor:
    """Sequences, bounds, classifies and audits one hardware operation."""

    def __init__(
        self,
        registry: CapabilityRegistry,
        *,
        policy: ScopePolicy | None = None,
        audit: OperationAudit | None = None,
        emergency: EmergencyStopManager | None = None,
        snapshot_sink: list[StateSnapshot] | None = None,
    ) -> None:
        self._registry = registry
        self._validator = OperationValidator(registry, policy=policy)
        self._audit = audit if audit is not None else OperationAudit()
        self._emergency = emergency if emergency is not None else EmergencyStopManager()
        self._snapshot_sink = snapshot_sink
        self._counter = 0

    @property
    def emergency(self) -> EmergencyStopManager:
        return self._emergency

    @property
    def audit(self) -> OperationAudit:
        return self._audit

    @property
    def validator(self) -> OperationValidator:
        return self._validator

    async def execute(
        self,
        provider: CameraControlProvider,
        request: OperationRequest,
        *,
        asset_id: str = "",
    ) -> OperationResult:
        """Run one operation through the full lifecycle and return its result."""
        started = time.monotonic()
        operation_id = self._next_operation_id()
        validation = await self._validator.validate(provider, request, asset_id=asset_id)
        if not validation.allowed:
            return self._finish(
                OperationResult(
                    outcome=OperationOutcome.REJECTED,
                    capability_id=request.capability_id,
                    provider=provider.provider_id,
                    requested_value=request.value,
                    reason=validation.reason,
                    preview=validation.preview,
                    operation_id=operation_id,
                ),
                request,
                validation,
                asset_id,
                started,
            )

        if request.value is not None and self._emergency.stopped:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(
                    provider.stop_operation(request.capability_id), timeout=STOP_TIMEOUT
                )
            return self._finish(
                OperationResult(
                    outcome=OperationOutcome.STOPPED,
                    capability_id=request.capability_id,
                    provider=provider.provider_id,
                    requested_value=request.value,
                    reason=f"emergency stop latched: {self._emergency.reason}",
                    preview=validation.preview,
                    operation_id=operation_id,
                ),
                request,
                validation,
                asset_id,
                started,
            )

        before = await self._read_before(provider, request.capability_id)
        before_snapshot = self._snapshot(asset_id, validation.capability, before, provider)
        if before_snapshot is not None and self._snapshot_sink is not None:
            self._snapshot_sink.append(before_snapshot)

        try:
            if request.value is None:
                if before is None:
                    result = OperationResult(
                        outcome=OperationOutcome.FAILED,
                        capability_id=request.capability_id,
                        provider=provider.provider_id,
                        reason="state read failed",
                        preview=validation.preview,
                    )
                else:
                    result = OperationResult(
                        outcome=OperationOutcome.ACCEPTED,
                        capability_id=request.capability_id,
                        provider=provider.provider_id,
                        before=before,
                        after=before,
                        readback=before.value if before.readable else None,
                        reason="state read",
                        preview=validation.preview,
                    )
            else:
                result = await self._execute_bounded(provider, request)
        except Exception as exc:
            result = OperationResult(
                outcome=OperationOutcome.FAILED,
                capability_id=request.capability_id,
                provider=provider.provider_id,
                requested_value=request.value,
                before=before,
                reason=f"operation failed: {exc}",
                preview=validation.preview,
            )

        result = self._classify(result, validation)
        if result.before is None and before is not None:
            result = replace(result, before=before)
        result = replace(
            result, restore_offer=before_snapshot, operation_id=operation_id
        )
        return self._finish(result, request, validation, asset_id, started)

    def _next_operation_id(self) -> str:
        self._counter += 1
        return f"op-{self._counter:04d}"

    async def _execute_bounded(
        self, provider: CameraControlProvider, request: OperationRequest
    ) -> OperationResult:
        task = asyncio.create_task(provider.execute_operation(request))
        stop_task = asyncio.create_task(self._emergency.wait())
        try:
            done, _pending = await asyncio.wait(
                {task, stop_task},
                timeout=request.timeout,
                return_when=asyncio.FIRST_COMPLETED,
            )
            if task in done:
                return task.result()
            if stop_task in done:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
                await self._safety_stop(provider, request.capability_id)
                return OperationResult(
                    outcome=OperationOutcome.STOPPED,
                    capability_id=request.capability_id,
                    provider=provider.provider_id,
                    requested_value=request.value,
                    reason=f"emergency stop: {self._emergency.reason}",
                )
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            await self._safety_stop(provider, request.capability_id)
            return OperationResult(
                outcome=OperationOutcome.FAILED,
                capability_id=request.capability_id,
                provider=provider.provider_id,
                requested_value=request.value,
                reason=f"operation timed out after {request.timeout:g}s",
            )
        finally:
            stop_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await stop_task
            if not task.done():
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task

    async def _safety_stop(self, provider: CameraControlProvider, capability_id: str) -> None:
        try:
            await asyncio.wait_for(
                provider.stop_operation(capability_id), timeout=STOP_TIMEOUT
            )
        except Exception as exc:
            _log.warning("safety stop failed for %s: %s", capability_id, exc)

    async def _read_before(
        self, provider: CameraControlProvider, capability_id: str
    ) -> ControlState | None:
        try:
            return await asyncio.wait_for(
                provider.read_state(capability_id), timeout=STOP_TIMEOUT
            )
        except (ProviderError, UnsupportedOperationError, asyncio.TimeoutError):
            return None
        except Exception as exc:
            _log.warning("could not read state for %s: %s", capability_id, exc)
            return None

    @staticmethod
    def _snapshot(
        asset_id: str,
        capability: Capability | None,
        before: ControlState | None,
        provider: CameraControlProvider,
    ) -> StateSnapshot | None:
        if capability is None or before is None or not before.readable:
            return None
        return StateSnapshot(
            asset_id=asset_id or "camera",
            provider=provider.provider_id,
            values={capability.capability_id: before.value},
            evidence_refs=capability.evidence_refs,
        )

    @staticmethod
    def _classify(result: OperationResult, validation: ValidationOutcome) -> OperationResult:
        """Classify readback as accepted, verified or unverified."""
        if result.outcome in (
            OperationOutcome.REJECTED,
            OperationOutcome.FAILED,
            OperationOutcome.STOPPED,
        ):
            return result
        if validation.action_class is not ActionClass.INTRUSIVE_STATE_CHANGE:
            return result
        after = result.after
        if after is None or not after.readable:
            return replace(
                result,
                outcome=OperationOutcome.ACCEPTED,
                reason=result.reason or "accepted; no readback available",
            )
        match = _readback_matches(validation.normalized_value, after.value)
        if match is None:
            return replace(result, outcome=OperationOutcome.ACCEPTED, readback=after.value)
        if match:
            return replace(result, outcome=OperationOutcome.VERIFIED, readback=after.value)
        return replace(
            result,
            outcome=OperationOutcome.UNVERIFIED,
            readback=after.value,
            reason=(
                f"readback {after.value!r} does not match requested "
                f"{validation.normalized_value!r}"
            ),
        )

    def _finish(
        self,
        result: OperationResult,
        request: OperationRequest,
        validation: ValidationOutcome,
        asset_id: str,
        started: float,
    ) -> OperationResult:
        completed = replace(result, duration_seconds=time.monotonic() - started)
        audit_id = self._audit.record(
            request,
            completed,
            asset_id=asset_id,
            action_class=validation.action_class,
            provider_id=completed.provider,
        )
        return replace(completed, audit_id=audit_id)


def _readback_matches(requested: Any, observed: Any) -> bool | None:
    """Compare a request with a readback; ``None`` means "not comparable"."""
    if isinstance(requested, Mapping) and isinstance(observed, Mapping):
        common = [key for key in requested if key in observed]
        if not common:
            return None
        return all(_scalar_equal(requested[key], observed[key]) for key in common)
    if isinstance(requested, Mapping) or isinstance(observed, Mapping):
        return None
    return _scalar_equal(requested, observed)


def _scalar_equal(left: Any, right: Any) -> bool:
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        if isinstance(left, bool) or isinstance(right, bool):
            return bool(left) == bool(right)
        return abs(float(left) - float(right)) < 1e-6
    if isinstance(left, bool) or isinstance(right, bool):
        return bool(left) == bool(right)
    return str(left).casefold() == str(right).casefold()
