"""Replay laboratory: four strictly separate replay capabilities.

* OFFLINE - re-run the analysis pipeline on a capture; never transmits.
* MEDIA - reconstruction/playback handled by the media pipeline, not here.
* SEMANTIC - typed transactions over a fresh connection to an approved
  simulator/test target.
* RAW_NETWORK - isolated-lab packet transmission, disabled by default and
  gated by a named LabProfile plus a fail-closed preflight.

The heavy modules are imported lazily so importing the offline replay never
pulls in the raw transmit service.
"""

from __future__ import annotations

import importlib

from .models import (
    LAB_PROFILE_SCHEMA_VERSION,
    MEDIA_REPLAY_MODULE,
    REPLAY_SCHEMA_VERSION,
    REPLAY_TRANSITIONS,
    InterfaceExpectation,
    LabProfile,
    ReplayBackendError,
    ReplayBudgets,
    ReplayConfirmationError,
    ReplayDirection,
    ReplayError,
    ReplayEvidenceError,
    ReplayJob,
    ReplayJobError,
    ReplayMetrics,
    ReplayMode,
    ReplayProfileError,
    ReplayState,
    ReplayTransition,
    ReplayValidationError,
    TopologyExpectation,
    can_transition,
    utc_now,
)

__all__ = [
    "LAB_PROFILE_SCHEMA_VERSION",
    "MEDIA_REPLAY_MODULE",
    "REPLAY_SCHEMA_VERSION",
    "REPLAY_TRANSITIONS",
    "BackendAvailability",
    "CaptureInventory",
    "ExtraPacket",
    "FieldDisposition",
    "InterfaceExpectation",
    "LabEnvironment",
    "LabEnvironmentProvider",
    "LabProfile",
    "LabProfileStore",
    "OfflineComparison",
    "OfflineReplay",
    "OfflineReplayResult",
    "OfflineResultStore",
    "OfflineSelection",
    "PreflightCheck",
    "PreflightReport",
    "RawNetworkReplayService",
    "ReceiverComparison",
    "ReceiverMismatchReason",
    "ReplayBackendError",
    "ReplayBudgets",
    "ReplayConfirmationError",
    "ReplayDirection",
    "ReplayError",
    "ReplayEvidenceError",
    "ReplayJob",
    "ReplayJobError",
    "ReplayJobStore",
    "ReplayMetrics",
    "ReplayMode",
    "ReplayPlan",
    "ReplayPreflight",
    "ReplayProfileError",
    "ReplayState",
    "ReplayTransition",
    "ReplayValidationError",
    "RouteEntry",
    "ScheduledPacket",
    "SemanticConnector",
    "SemanticField",
    "SemanticOutcome",
    "SemanticReplayError",
    "SemanticReplayService",
    "SemanticRequest",
    "SemanticSession",
    "SemanticTransaction",
    "SimulatorConnector",
    "SimulatorSession",
    "SocketTransmitBackend",
    "SystemEnvironmentProvider",
    "TopologyExpectation",
    "TransmitBackend",
    "UnmatchedPacket",
    "add_parser",
    "can_transition",
    "capture_inventory",
    "cmd_replay",
    "compare_receiver",
    "destination_address",
    "new_replay_job_id",
    "parse_speed",
    "record_replay_audit",
    "utc_now",
]

_LAZY = {
    "BackendAvailability": (".network", "BackendAvailability"),
    "CaptureInventory": (".preflight", "CaptureInventory"),
    "ExtraPacket": (".network", "ExtraPacket"),
    "FieldDisposition": (".semantic", "FieldDisposition"),
    "LabEnvironment": (".environment", "LabEnvironment"),
    "LabEnvironmentProvider": (".environment", "LabEnvironmentProvider"),
    "LabProfileStore": (".lab", "LabProfileStore"),
    "OfflineComparison": (".offline", "OfflineComparison"),
    "OfflineReplay": (".offline", "OfflineReplay"),
    "OfflineReplayResult": (".offline", "OfflineReplayResult"),
    "OfflineResultStore": (".offline", "OfflineResultStore"),
    "OfflineSelection": (".offline", "OfflineSelection"),
    "PreflightCheck": (".preflight", "PreflightCheck"),
    "PreflightReport": (".preflight", "PreflightReport"),
    "RawNetworkReplayService": (".network", "RawNetworkReplayService"),
    "ReceiverComparison": (".network", "ReceiverComparison"),
    "ReceiverMismatchReason": (".network", "ReceiverMismatchReason"),
    "ReplayJobStore": (".jobs", "ReplayJobStore"),
    "ReplayPlan": (".network", "ReplayPlan"),
    "ReplayPreflight": (".preflight", "ReplayPreflight"),
    "RouteEntry": (".environment", "RouteEntry"),
    "ScheduledPacket": (".offline", "ScheduledPacket"),
    "SemanticConnector": (".semantic", "SemanticConnector"),
    "SemanticField": (".semantic", "SemanticField"),
    "SemanticOutcome": (".semantic", "SemanticOutcome"),
    "SemanticReplayError": (".semantic", "SemanticReplayError"),
    "SemanticReplayService": (".semantic", "SemanticReplayService"),
    "SemanticRequest": (".semantic", "SemanticRequest"),
    "SemanticSession": (".semantic", "SemanticSession"),
    "SemanticTransaction": (".semantic", "SemanticTransaction"),
    "SimulatorConnector": (".semantic", "SimulatorConnector"),
    "SimulatorSession": (".semantic", "SimulatorSession"),
    "SocketTransmitBackend": (".network", "SocketTransmitBackend"),
    "SystemEnvironmentProvider": (".environment", "SystemEnvironmentProvider"),
    "TransmitBackend": (".network", "TransmitBackend"),
    "UnmatchedPacket": (".network", "UnmatchedPacket"),
    "add_parser": (".cli", "add_parser"),
    "capture_inventory": (".preflight", "capture_inventory"),
    "cmd_replay": (".cli", "cmd_replay"),
    "compare_receiver": (".network", "compare_receiver"),
    "destination_address": (".preflight", "destination_address"),
    "new_replay_job_id": (".jobs", "new_replay_job_id"),
    "parse_speed": (".offline", "parse_speed"),
    "record_replay_audit": (".jobs", "record_replay_audit"),
}


def __getattr__(name: str):
    target = _LAZY.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module = importlib.import_module(target[0], __name__)
    value = getattr(module, target[1])
    globals()[name] = value
    return value
