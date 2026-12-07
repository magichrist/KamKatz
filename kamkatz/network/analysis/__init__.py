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

__all__ = [
    "AnalyzerOptions",
    "Confidence",
    "FindingCategory",
    "FindingContext",
    "MediaStreamRecord",
    "MediaTransport",
    "ProtocolObservation",
    "ReconstructionState",
    "TrafficAnalyzer",
    "TrafficFinding",
    "TrafficReport",
    "TrafficSelection",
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
