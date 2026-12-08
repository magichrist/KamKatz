"""Camera-aware traffic analysis: flows, protocol observations and findings.

Heavy modules (the analyzer pipeline and the argparse integration) are imported
lazily so the semantic models stay cheap to import from protocol parsers.
"""

from __future__ import annotations

import importlib

from .findings import FindingContext, derive_findings
from .models import (
    Confidence,
    FindingCategory,
    MediaStreamRecord,
    MediaTransport,
    ProtocolObservation,
    ReconstructionState,
    TrafficFinding,
    TrafficReport,
    stable_id,
)
from .report import (
    render_conversations,
    render_findings,
    render_protocols,
    render_rtp,
    render_streams,
    render_view,
    report_to_json,
    view_payload,
)
from .summaries import (
    CaptureCompleteness,
    ConversationSummary,
    CredentialExposure,
    DnsDependency,
    EndpointPairSummary,
    MediaStreamSummary,
    NtpDependency,
    OutboundDestination,
    PeriodicityHint,
    ProtocolCount,
    RecorderRelationship,
    TcpHealthSummary,
    TimeBucket,
    TimelineEvent,
    TimeSeriesSummary,
    TrafficSummaries,
    summarize,
)
from .tshark import (
    TsharkAdapter,
    TsharkCapability,
    TsharkEvent,
    TsharkExtraction,
    TsharkProfile,
)

__all__ = [
    "AnalyzerOptions",
    "CaptureCompleteness",
    "Confidence",
    "ConversationSummary",
    "CredentialExposure",
    "DnsDependency",
    "EndpointPairSummary",
    "FindingCategory",
    "FindingContext",
    "MediaStreamRecord",
    "MediaStreamSummary",
    "MediaTransport",
    "NtpDependency",
    "OutboundDestination",
    "PeriodicityHint",
    "ProtocolCount",
    "ProtocolObservation",
    "ReconstructionState",
    "RecorderRelationship",
    "TcpHealthSummary",
    "TimeBucket",
    "TimeSeriesSummary",
    "TimelineEvent",
    "TrafficAnalyzer",
    "TrafficFinding",
    "TrafficReport",
    "TrafficSelection",
    "TrafficSummaries",
    "TsharkAdapter",
    "TsharkCapability",
    "TsharkEvent",
    "TsharkExtraction",
    "TsharkProfile",
    "add_parser",
    "cmd_traffic",
    "derive_findings",
    "render_conversations",
    "render_findings",
    "render_protocols",
    "render_rtp",
    "render_streams",
    "render_view",
    "report_to_json",
    "stable_id",
    "summarize",
    "view_payload",
]

_LAZY = {
    "AnalyzerOptions": (".analyzer", "AnalyzerOptions"),
    "TrafficAnalyzer": (".analyzer", "TrafficAnalyzer"),
    "TrafficSelection": (".analyzer", "TrafficSelection"),
    "add_parser": (".cli", "add_parser"),
    "cmd_traffic": (".cli", "cmd_traffic"),
}


def __getattr__(name: str):
    target = _LAZY.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module = importlib.import_module(target[0], __name__)
    value = getattr(module, target[1])
    globals()[name] = value
    return value
