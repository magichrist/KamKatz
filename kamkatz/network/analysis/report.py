"""Deterministic traffic report serialization and compact rich summaries.

``report_to_json`` is stable for identical input (sorted keys, no timestamps of
the analysis itself), and every renderer is a compact table suitable for a
terminal.  Renderers never mutate the report.
"""

from __future__ import annotations

import json
from typing import Any

from rich.console import Console
from rich.table import Table

from .models import TrafficReport

__all__ = [
    "render_conversations",
    "render_findings",
    "render_protocols",
    "render_rtp",
    "render_streams",
    "render_view",
    "report_to_json",
    "view_payload",
]

VIEWS = ("conversations", "protocols", "streams", "rtp", "findings")


def report_to_json(report: TrafficReport) -> str:
    """Stable JSON for one report (sorted keys, fixed separators)."""
    return json.dumps(report.to_dict(), indent=2, sort_keys=True, ensure_ascii=False)


def view_payload(report: TrafficReport, view: str, *, limit: int = 100) -> Any:
    """The JSON-serializable slice of a report for one CLI view."""
    if view == "conversations":
        return [flow.to_dict() for flow in report.flows[:limit]]
    if view == "protocols":
        return [item.to_dict() for item in report.observations[:limit]]
    if view == "streams":
        return [item.to_dict() for item in report.streams[:limit]]
    if view == "rtp":
        return [item.to_dict() for item in report.observations if item.protocol in ("rtp", "rtcp")][:limit]
    if view == "findings":
        return [item.to_dict() for item in report.findings[:limit]]
    raise ValueError(f"unknown view: {view!r}")


def _short(value: object, limit: int = 48) -> str:
    text = str(value)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def render_conversations(console: Console, report: TrafficReport, *, limit: int = 50) -> None:
    table = Table(title=f"{len(report.flows)} conversations", title_justify="left")
    table.add_column("endpoints", overflow="fold")
    table.add_column("proto")
    table.add_column("pkts", justify="right")
    table.add_column("bytes", justify="right")
    table.add_column("duration", justify="right")
    for flow in report.flows[:limit]:
        table.add_row(
            f"{flow.key.endpoint_a} <-> {flow.key.endpoint_b}",
            flow.key.protocol_name,
            str(flow.packet_count),
            str(flow.byte_count),
            f"{flow.duration:.3f}s",
        )
    console.print(table)
    if len(report.flows) > limit:
        console.print(f"[dim]{len(report.flows) - limit} more not shown (--limit)[/dim]")


def render_protocols(console: Console, report: TrafficReport, *, limit: int = 50) -> None:
    table = Table(title=f"{len(report.observations)} protocol observations", title_justify="left")
    table.add_column("parser")
    table.add_column("protocol")
    table.add_column("confidence")
    table.add_column("summary", overflow="fold")
    table.add_column("frames", justify="right")
    for item in report.observations[:limit]:
        table.add_row(
            item.parser_id,
            item.protocol,
            item.confidence.value,
            _short(item.summary, 80),
            str(len(item.packet_refs)),
        )
    console.print(table)
    if len(report.observations) > limit:
        console.print(f"[dim]{len(report.observations) - limit} more not shown (--limit)[/dim]")


def render_streams(console: Console, report: TrafficReport, *, limit: int = 50) -> None:
    table = Table(title=f"{len(report.streams)} media streams", title_justify="left")
    table.add_column("stream")
    table.add_column("endpoints", overflow="fold")
    table.add_column("codec")
    table.add_column("pt")
    table.add_column("pkts", justify="right")
    table.add_column("gaps", justify="right")
    table.add_column("reconstruction", overflow="fold")
    for stream in report.streams[:limit]:
        table.add_row(
            stream.stream_id,
            f"{stream.source} -> {stream.destination}",
            stream.codec or "-",
            "-" if stream.payload_type is None else str(stream.payload_type),
            str(stream.packets),
            str(stream.sequence_gaps),
            f"{stream.reconstruction.value}: {_short(stream.reconstruction_reason, 48)}",
        )
    console.print(table)


def render_rtp(console: Console, report: TrafficReport, *, limit: int = 50) -> None:
    table = Table(title="RTP/RTCP streams", title_justify="left")
    table.add_column("stream")
    table.add_column("ssrc")
    table.add_column("pt")
    table.add_column("seq range")
    table.add_column("gaps/reorder/dup")
    table.add_column("rtcp (sr/rr)")
    for stream in report.streams[:limit]:
        table.add_row(
            stream.stream_id,
            "-" if stream.ssrc is None else f"0x{stream.ssrc:08x}",
            "-" if stream.payload_type is None else str(stream.payload_type),
            f"{stream.first_sequence}-{stream.last_sequence}",
            f"{stream.sequence_gaps}/{stream.reordered}/{stream.duplicates}",
            f"{stream.rtcp_packets} ({stream.rtcp_sender_reports}/{stream.rtcp_receiver_reports})",
        )
    console.print(table)


def render_findings(console: Console, report: TrafficReport, *, limit: int = 50) -> None:
    table = Table(title=f"{len(report.findings)} camera findings", title_justify="left")
    table.add_column("category")
    table.add_column("confidence")
    table.add_column("title", overflow="fold")
    table.add_column("asset")
    table.add_column("frames", justify="right")
    for finding in report.findings[:limit]:
        table.add_row(
            finding.category.value,
            finding.confidence.value,
            _short(finding.title, 72),
            finding.asset,
            str(len(finding.evidence)),
        )
    console.print(table)
    if not report.findings:
        console.print("[dim]no camera-specific findings in this capture[/dim]")


def render_view(console: Console, report: TrafficReport, view: str, *, limit: int = 50) -> None:
    renderer = {
        "conversations": render_conversations,
        "protocols": render_protocols,
        "streams": render_streams,
        "rtp": render_rtp,
        "findings": render_findings,
    }.get(view)
    if renderer is None:
        raise ValueError(f"unknown view: {view!r}")
    renderer(console, report, limit=limit)
