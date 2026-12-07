"""Camera hardware capabilities, providers and the audited control lifecycle.

Public API:

* :class:`~.capabilities.CapabilityRegistry` - evidence-aware capability inventory
* :class:`~.manager.CameraHardwareManager` - discover, read, snapshot, set, restore, stop
* :class:`~.operations.OperationExecutor` - the twelve-step control lifecycle
* :class:`~.snapshots.SnapshotRestorer` - confirmed, verified restore
* :mod:`~.providers` - ONVIF and vendor providers behind one normalized contract

Importing this package has no side effects and performs no I/O.
"""

from __future__ import annotations

from .capabilities import (
    CANONICAL_CAPABILITY_IDS,
    CAPABILITY_DAY_NIGHT,
    CAPABILITY_IR_CUT,
    CAPABILITY_IR_ILLUMINATOR,
    Capability,
    CapabilityCategory,
    CapabilityConflict,
    CapabilityRegistry,
    DiscoveryStatus,
    ValueRange,
)
from .manager import CameraHardwareManager
from .models import (
    DEFAULT_OPERATION_TIMEOUT,
    MAX_OPERATION_TIMEOUT,
    SNAPSHOT_SCHEMA_VERSION,
    CapabilityError,
    CapabilityNotFoundError,
    ConfirmationClass,
    ControlState,
    EmergencyStopActive,
    HardwareError,
    OperationOutcome,
    OperationRequest,
    OperationResult,
    OperationRisk,
    ProviderError,
    SnapshotError,
    StateSnapshot,
    UnsupportedOperationError,
    ValidationResult,
    utc_now,
)
from .operations import (
    EmergencyStopManager,
    OperationAudit,
    OperationExecutor,
    OperationValidator,
    ValidationOutcome,
)
from .snapshots import SnapshotRestorer, load_snapshot, save_snapshot

__all__ = [
    "CANONICAL_CAPABILITY_IDS",
    "CAPABILITY_DAY_NIGHT",
    "CAPABILITY_IR_CUT",
    "CAPABILITY_IR_ILLUMINATOR",
    "DEFAULT_OPERATION_TIMEOUT",
    "MAX_OPERATION_TIMEOUT",
    "SNAPSHOT_SCHEMA_VERSION",
    "CameraHardwareManager",
    "Capability",
    "CapabilityCategory",
    "CapabilityConflict",
    "CapabilityError",
    "CapabilityNotFoundError",
    "CapabilityRegistry",
    "ConfirmationClass",
    "ControlState",
    "DiscoveryStatus",
    "EmergencyStopActive",
    "EmergencyStopManager",
    "HardwareError",
    "OperationAudit",
    "OperationExecutor",
    "OperationOutcome",
    "OperationRequest",
    "OperationResult",
    "OperationRisk",
    "OperationValidator",
    "ProviderError",
    "SnapshotError",
    "SnapshotRestorer",
    "StateSnapshot",
    "UnsupportedOperationError",
    "ValidationOutcome",
    "ValidationResult",
    "ValueRange",
    "load_snapshot",
    "save_snapshot",
    "utc_now",
]
