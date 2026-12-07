"""Code-only tests for snapshot persistence and confirmed restore."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from kamkatz.app.audit import AuditLog
from kamkatz.camera.hardware.capabilities import (
    CAPABILITY_DAY_NIGHT,
    CAPABILITY_IR_CUT,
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
    SnapshotError,
    StateSnapshot,
    ValidationResult,
    utc_now,
)
from kamkatz.camera.hardware.operations import OperationAudit, OperationExecutor
from kamkatz.camera.hardware.providers.base import ProviderMetadata
from kamkatz.camera.hardware.snapshots import SnapshotRestorer, load_snapshot, save_snapshot
from tests.fixtures.scope import permissive_policy

ASSET = "192.0.2.10"


class FakeProvider:
    def __init__(self, *, readback: str | None = None) -> None:
        self._metadata = ProviderMetadata(
            provider_id="fake-provider", vendor="Fake", protocol="test", writable=True
        )
        self.state = "day"
        self.readback = readback
        self.writes: list[object] = []

    @property
    def metadata(self) -> ProviderMetadata:
        return self._metadata

    @property
    def provider_id(self) -> str:
        return self._metadata.provider_id

    async def discover_controls(self) -> list[Capability]:
        return []

    async def read_state(self, capability_id: str) -> ControlState:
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
        if request.value not in ("auto", "day", "night"):
            return ValidationResult.reject(f"unsupported value {request.value!r}")
        return ValidationResult(allowed=True, reason="ok", normalized_value=request.value)

    async def execute_operation(self, request: OperationRequest) -> OperationResult:
        self.writes.append(request.value)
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
        return None


def _registry() -> CapabilityRegistry:
    registry = CapabilityRegistry()
    registry.register(
        Capability(
            capability_id=CAPABILITY_DAY_NIGHT,
            name="Day/night mode",
            category=CapabilityCategory.DAY_NIGHT,
            provider="fake-provider",
            discovery_status=DiscoveryStatus.OBSERVED,
            readable=True,
            writable=True,
            value_range=ValueRange(enum_values=("auto", "day", "night")),
            current_value="day",
            current_value_at=utc_now(),
        )
    )
    registry.register(
        Capability(
            capability_id=CAPABILITY_IR_CUT,
            name="IR-cut filter",
            category=CapabilityCategory.IR_CUT,
            provider="fake-provider",
            discovery_status=DiscoveryStatus.OBSERVED,
            readable=True,
            writable=False,
            value_range=ValueRange(enum_values=("ON", "OFF", "AUTO")),
            current_value="ON",
            current_value_at=utc_now(),
        )
    )
    return registry


def _snapshot(values: dict[str, object] | None = None, asset_id: str = ASSET) -> StateSnapshot:
    return StateSnapshot(
        asset_id=asset_id,
        values=values
        if values is not None
        else {CAPABILITY_DAY_NIGHT: "night", CAPABILITY_IR_CUT: "OFF", "unknown-control": 1},
        provider="fake-provider",
        evidence_refs=("fake:evidence",),
    )


def _restorer(
    registry: CapabilityRegistry,
    provider: FakeProvider,
    *,
    asset_id: str = ASSET,
) -> SnapshotRestorer:
    executor = OperationExecutor(
        registry,
        policy=permissive_policy(asset_id),
        audit=OperationAudit(AuditLog(), run_id="snapshot-test"),
    )
    return SnapshotRestorer(
        registry,
        executor,
        lambda capability_id: provider,
        asset_id=asset_id,
    )


# ------------------------------------------------------------------ persistence


def test_snapshot_round_trip_is_versioned_json(tmp_path: Path) -> None:
    snapshot = _snapshot()
    path = save_snapshot(snapshot, tmp_path / "evidence" / "camera-state.json")
    assert path.is_file()
    document = json.loads(path.read_text(encoding="utf-8"))
    assert document["schema_version"] == 1
    assert document["asset_id"] == ASSET
    loaded = load_snapshot(path)
    assert loaded == snapshot
    assert loaded.values[CAPABILITY_DAY_NIGHT] == "night"


def test_unknown_snapshot_version_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "future.json"
    path.write_text(json.dumps({"schema_version": 99, "asset_id": ASSET, "values": {}}))
    with pytest.raises(SnapshotError, match="schema_version"):
        load_snapshot(path)


def test_invalid_snapshot_json_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "broken.json"
    path.write_text("{not json")
    with pytest.raises(SnapshotError):
        load_snapshot(path)
    with pytest.raises(SnapshotError):
        load_snapshot(tmp_path / "missing.json")


# ------------------------------------------------------------------ restore


async def test_restore_requires_confirmation_and_does_nothing_without_it() -> None:
    provider = FakeProvider()
    restorer = _restorer(_registry(), provider)
    with pytest.raises(SnapshotError, match="confirmation"):
        await restorer.restore(_snapshot())
    assert provider.writes == []


async def test_restore_refuses_a_snapshot_from_another_asset() -> None:
    provider = FakeProvider()
    restorer = _restorer(_registry(), provider)
    with pytest.raises(SnapshotError, match="belongs to asset"):
        await restorer.restore(_snapshot(asset_id="198.51.100.7"), confirm=True)
    assert provider.writes == []


async def test_restore_only_applies_writable_known_controls() -> None:
    provider = FakeProvider()
    restorer = _restorer(_registry(), provider)
    results = await restorer.restore(_snapshot(), confirm=True)
    by_control = {result.capability_id: result for result in results}

    assert by_control[CAPABILITY_DAY_NIGHT].outcome is OperationOutcome.VERIFIED
    assert provider.writes == ["night"]

    assert by_control[CAPABILITY_IR_CUT].outcome is OperationOutcome.REJECTED
    assert "not writable" in by_control[CAPABILITY_IR_CUT].reason

    assert by_control["unknown-control"].outcome is OperationOutcome.REJECTED
    assert "unknown capability" in by_control["unknown-control"].reason


async def test_restore_reports_unverified_when_readback_disagrees() -> None:
    provider = FakeProvider(readback="auto")
    restorer = _restorer(_registry(), provider)
    results = await restorer.restore(
        _snapshot({CAPABILITY_DAY_NIGHT: "night"}), confirm=True
    )
    assert results[0].outcome is OperationOutcome.UNVERIFIED
    assert results[0].readback == "auto"
