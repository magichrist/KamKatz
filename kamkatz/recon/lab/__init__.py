"""Lab automation: protocol conformance harness and the device matrix.

Everything here is offline and deterministic.  The conformance harness runs the
real adapters/parsers against in-process simulators supplied by the caller, and
the device matrix is a typed registry of what has actually been validated -
either against a physical lab device or against a documented simulator.
"""

from __future__ import annotations

from .conformance import (
    ConformanceCase,
    ConformanceReport,
    ConformanceResult,
    ConformanceStatus,
    run_conformance,
)
from .device_matrix import (
    ADAPTER_PROTOCOL_FAMILIES,
    DEVICE_MATRIX,
    SUPPORTED_PROTOCOL_FAMILIES,
    DeviceMatrixEntry,
    DeviceMatrixError,
    DeviceRole,
    ProtocolFamily,
    ValidationSource,
    validate_device_matrix,
)

__all__ = [
    "ADAPTER_PROTOCOL_FAMILIES",
    "DEVICE_MATRIX",
    "SUPPORTED_PROTOCOL_FAMILIES",
    "ConformanceCase",
    "ConformanceReport",
    "ConformanceResult",
    "ConformanceStatus",
    "DeviceMatrixEntry",
    "DeviceMatrixError",
    "DeviceRole",
    "ProtocolFamily",
    "ValidationSource",
    "run_conformance",
    "validate_device_matrix",
]
