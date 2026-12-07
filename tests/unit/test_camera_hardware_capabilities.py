"""Code-only tests for the capability model and evidence-aware merge rules."""

from __future__ import annotations

from dataclasses import replace

import pytest

from kamkatz.camera.hardware.capabilities import (
    CANONICAL_CAPABILITY_IDS,
    CAPABILITY_DAY_NIGHT,
    CAPABILITY_IR_CUT,
    CAPABILITY_IR_ILLUMINATOR,
    Capability,
    CapabilityCategory,
    CapabilityRegistry,
    DiscoveryStatus,
    ValueRange,
)
from kamkatz.camera.hardware.models import (
    CapabilityError,
    CapabilityNotFoundError,
    ConfirmationClass,
    OperationRisk,
)


def _cap(
    capability_id: str = "imaging-brightness",
    category: CapabilityCategory = CapabilityCategory.IMAGING,
    status: DiscoveryStatus = DiscoveryStatus.ADVERTISED,
    provider: str = "fake-provider",
    evidence: tuple[str, ...] = ("evidence-1",),
    *,
    readable: bool = False,
    writable: bool = False,
    value: object = None,
    at: str = "",
) -> Capability:
    return Capability(
        capability_id=capability_id,
        name=capability_id.replace("-", " ").title(),
        category=category,
        provider=provider,
        discovery_status=status,
        readable=readable,
        writable=writable,
        current_value=value,
        current_value_at=at,
        evidence_refs=evidence,
        confidence=0.5,
        risk=OperationRisk.LOW,
        confirmation_class=ConfirmationClass.NONE,
    )


# ------------------------------------------------------------------ merge rules


def test_merge_never_promotes_advertised_to_verified_without_new_evidence() -> None:
    registry = CapabilityRegistry()
    registry.register(_cap(status=DiscoveryStatus.ADVERTISED, evidence=("a",)))

    merged = registry.register(
        _cap(status=DiscoveryStatus.VERIFIED, evidence=("a",), readable=True)
    )
    assert merged.discovery_status is DiscoveryStatus.ADVERTISED

    promoted = registry.register(
        _cap(status=DiscoveryStatus.VERIFIED, evidence=("a", "b"), readable=True)
    )
    assert promoted.discovery_status is DiscoveryStatus.VERIFIED
    assert "b" in promoted.evidence_refs


def test_repeated_advertisement_is_not_proof() -> None:
    registry = CapabilityRegistry()
    registry.register(_cap(status=DiscoveryStatus.ADVERTISED))
    merged = registry.register(_cap(status=DiscoveryStatus.OBSERVED, evidence=("evidence-1",)))
    assert merged.discovery_status is DiscoveryStatus.ADVERTISED


def test_conflicting_unsupported_evidence_is_recorded_not_averaged() -> None:
    registry = CapabilityRegistry()
    registry.register(_cap(status=DiscoveryStatus.OBSERVED, readable=True, evidence=("a",)))
    merged = registry.register(_cap(status=DiscoveryStatus.UNSUPPORTED, evidence=("b",)))
    assert merged.discovery_status is DiscoveryStatus.OBSERVED
    conflicts = registry.conflicts
    assert any(
        conflict.field == "discovery_status" and conflict.incoming == "unsupported"
        for conflict in conflicts
    )


def test_writable_flag_is_cleared_by_unsupported_evidence() -> None:
    registry = CapabilityRegistry()
    registry.register(_cap(status=DiscoveryStatus.UNKNOWN, writable=False))
    merged = registry.register(
        _cap(status=DiscoveryStatus.UNSUPPORTED, writable=True, evidence=("x",))
    )
    assert merged.discovery_status is DiscoveryStatus.UNSUPPORTED
    assert merged.writable is False


def test_range_conflict_keeps_first_and_records_conflict() -> None:
    registry = CapabilityRegistry()
    registry.register(
        replace(_cap(status=DiscoveryStatus.OBSERVED), value_range=ValueRange(minimum=0.0, maximum=10.0))
    )
    merged = registry.register(
        replace(
            _cap(status=DiscoveryStatus.OBSERVED, provider="other"),
            value_range=ValueRange(minimum=0.0, maximum=20.0),
        )
    )
    assert merged.value_range is not None
    assert merged.value_range.maximum == 10.0
    assert any(conflict.field == "value_range.maximum" for conflict in registry.conflicts)


def test_missing_range_fields_are_filled_by_a_later_provider() -> None:
    registry = CapabilityRegistry()
    registry.register(
        replace(_cap(status=DiscoveryStatus.OBSERVED), value_range=ValueRange(minimum=-1.0))
    )
    merged = registry.register(
        replace(
            _cap(status=DiscoveryStatus.OBSERVED, provider="other"),
            value_range=ValueRange(maximum=1.0, units="normalized"),
        )
    )
    assert merged.value_range is not None
    assert (merged.value_range.minimum, merged.value_range.maximum) == (-1.0, 1.0)
    assert merged.value_range.units == "normalized"


# ------------------------------------------------- IR / IR-cut / day-night


def test_ir_illuminator_ir_cut_and_day_night_are_distinct_ids() -> None:
    assert len({CAPABILITY_IR_ILLUMINATOR, CAPABILITY_IR_CUT, CAPABILITY_DAY_NIGHT}) == 3
    assert set(CANONICAL_CAPABILITY_IDS) == {
        CAPABILITY_IR_ILLUMINATOR,
        CAPABILITY_IR_CUT,
        CAPABILITY_DAY_NIGHT,
    }
    registry = CapabilityRegistry()
    registry.register_all(
        (
            _cap(CAPABILITY_IR_ILLUMINATOR, CapabilityCategory.IR_ILLUMINATOR),
            _cap(CAPABILITY_IR_CUT, CapabilityCategory.IR_CUT),
            _cap(CAPABILITY_DAY_NIGHT, CapabilityCategory.DAY_NIGHT),
        )
    )
    assert {cap.category for cap in registry.by_category(CapabilityCategory.IR_CUT)} == {
        CapabilityCategory.IR_CUT
    }
    assert {cap.category for cap in registry.by_category(CapabilityCategory.DAY_NIGHT)} == {
        CapabilityCategory.DAY_NIGHT
    }
    assert {cap.category for cap in registry.by_category(CapabilityCategory.IR_ILLUMINATOR)} == {
        CapabilityCategory.IR_ILLUMINATOR
    }


def test_cross_wired_ir_capability_ids_are_rejected() -> None:
    with pytest.raises(CapabilityError):
        _cap(CAPABILITY_DAY_NIGHT, CapabilityCategory.IR_ILLUMINATOR)
    with pytest.raises(CapabilityError):
        _cap(CAPABILITY_IR_CUT, CapabilityCategory.DAY_NIGHT)
    with pytest.raises(CapabilityError):
        _cap("ir-led", CapabilityCategory.IR_ILLUMINATOR)


def test_merging_one_ir_capability_leaves_the_others_untouched() -> None:
    registry = CapabilityRegistry()
    registry.register(_cap(CAPABILITY_IR_ILLUMINATOR, CapabilityCategory.IR_ILLUMINATOR))
    registry.register(_cap(CAPABILITY_IR_CUT, CapabilityCategory.IR_CUT))
    registry.register(
        _cap(
            CAPABILITY_IR_ILLUMINATOR,
            CapabilityCategory.IR_ILLUMINATOR,
            status=DiscoveryStatus.OBSERVED,
            readable=True,
            value="off",
            at="2026-01-01T00:00:00Z",
        )
    )
    assert registry.require(CAPABILITY_IR_ILLUMINATOR).current_value == "off"
    assert registry.require(CAPABILITY_IR_CUT).current_value is None


# ------------------------------------------------------------------ value ranges


def test_value_range_enum_and_numeric() -> None:
    enum_range = ValueRange(enum_values=("auto", "day", "night"))
    assert enum_range.contains("auto")
    assert not enum_range.contains("purple")
    assert "one of" in enum_range.describe()

    numeric = ValueRange(minimum=0.0, maximum=1.0, step=0.5, units="x")
    assert numeric.contains(0.5)
    assert not numeric.contains(0.75)
    assert not numeric.contains(2.0)
    assert not numeric.contains("0.5")
    assert "x" in numeric.describe()

    unbounded = ValueRange()
    assert not unbounded.contains(0.5), "a range with no bounds must fail closed"


def test_value_range_validates_its_own_construction() -> None:
    with pytest.raises(ValueError):
        ValueRange(minimum=2.0, maximum=1.0)
    with pytest.raises(ValueError):
        ValueRange(step=0.0)


# ------------------------------------------------------------------ registry lookups


def test_registry_lookup_and_require() -> None:
    registry = CapabilityRegistry()
    registry.register(_cap("imaging-contrast", CapabilityCategory.IMAGING))
    registry.register(_cap("ptz", CapabilityCategory.PTZ))
    assert registry.get("ptz") is not None
    assert [cap.capability_id for cap in registry.by_category(CapabilityCategory.PTZ)] == ["ptz"]
    assert len(registry) == 2
    assert "ptz" in registry
    with pytest.raises(CapabilityNotFoundError):
        registry.require("ir-cut-filter")


def test_capability_rejects_bad_confidence_and_writable_verified_mismatch() -> None:
    with pytest.raises(CapabilityError):
        Capability(
            capability_id="ptz",
            name="PTZ",
            category=CapabilityCategory.PTZ,
            confidence=1.5,
        )
    with pytest.raises(CapabilityError):
        _cap(status=DiscoveryStatus.VERIFIED, readable=False, writable=True)
