"""Capture-to-asset correlation and per-asset traffic history.

This package turns captures into durable per-asset memory:

* :mod:`~kamkatz.network.correlation.identity` resolves observed IP/MAC/serial
  evidence to asset identities without ever inventing one from a port or banner;
* :class:`~kamkatz.network.correlation.models.TrafficRecord` is the JSON-safe
  summary of one correlated capture, and
  :class:`~kamkatz.network.correlation.models.TrafficDiff` its semantic
  comparison with another capture of the same asset;
* :class:`~kamkatz.network.correlation.history.TrafficHistoryStore` is the
  append-only, hash-verified JSONL journal behind the history;
* :class:`~kamkatz.network.correlation.service.CorrelationService` ties
  manifest/report correlation, history queries and diffs together.

The argparse integration is imported lazily so the core stays cheap to import.
"""

from __future__ import annotations

import importlib

from .diff import diff_records
from .history import (
    DEFAULT_TRAFFIC_HISTORY_ROOT,
    JOURNAL_NAME,
    TRAFFIC_HISTORY_SCHEMA_VERSION,
    HistoryIssue,
    HistoryVerification,
    TrafficHistoryStore,
)
from .identity import AssetMatch, IdentityEvidence, IdentityResolver, ResolverSource
from .models import (
    UNATTRIBUTED_PREFIX,
    ChangeKind,
    CorrelationDiffError,
    CorrelationError,
    CorrelationIdentityError,
    CorrelationIntegrityError,
    CorrelationLinkError,
    CorrelationLookupError,
    CorrelationValidationError,
    MatchConfidence,
    MediaStreamSummary,
    TrafficChange,
    TrafficDiff,
    TrafficEndpoint,
    TrafficRecord,
    canonical_json,
    traffic_record_id,
)
from .service import CorrelationService

__all__ = [
    "DEFAULT_TRAFFIC_HISTORY_ROOT",
    "JOURNAL_NAME",
    "TRAFFIC_HISTORY_SCHEMA_VERSION",
    "UNATTRIBUTED_PREFIX",
    "AssetMatch",
    "ChangeKind",
    "CorrelationDiffError",
    "CorrelationError",
    "CorrelationIdentityError",
    "CorrelationIntegrityError",
    "CorrelationLinkError",
    "CorrelationLookupError",
    "CorrelationService",
    "CorrelationValidationError",
    "HistoryIssue",
    "HistoryVerification",
    "IdentityEvidence",
    "IdentityResolver",
    "MatchConfidence",
    "MediaStreamSummary",
    "ResolverSource",
    "TrafficChange",
    "TrafficDiff",
    "TrafficEndpoint",
    "TrafficHistoryStore",
    "TrafficRecord",
    "add_traffic_history_commands",
    "canonical_json",
    "cmd_traffic_history",
    "diff_records",
    "traffic_record_id",
]

_LAZY = {
    "add_traffic_history_commands": (".cli", "add_traffic_history_commands"),
    "cmd_traffic_history": (".cli", "cmd_traffic_history"),
}


def __getattr__(name: str):
    target = _LAZY.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module = importlib.import_module(target[0], __name__)
    value = getattr(module, target[1])
    globals()[name] = value
    return value
