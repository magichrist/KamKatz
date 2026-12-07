"""``kamkatz capture media`` argparse integration.

The main CLI wires this in later through :func:`add_media_command`; this module
never imports or edits ``kamkatz.cli`` or
``kamkatz.network.capture.cli``.  Handlers return an integer exit code and
print through a ``rich`` Console supplied by the caller, so they stay testable
without a terminal.
"""

from __future__ import annotations

import argparse
import json

from rich.console import Console
from rich.table import Table

from .models import ReconstructionReport, ReconstructionState
from .pipeline import PipelineOptions, ReconstructionPipeline

__all__ = ["add_media_command", "cmd_capture_media"]


def _capture_subparsers(capture_parser: argparse.ArgumentParser) -> argparse._SubParsersAction:
    """Return the sub-parser action of an existing ``capture`` parser."""
    for action in capture_parser._actions:  # argparse exposes no public accessor
        if isinstance(action, argparse._SubParsersAction):
            return action
    raise ValueError("capture parser has no sub-commands to extend")


def add_media_command(capture_parser: argparse.ArgumentParser) -> None:
    """Add the ``media`` sub-command to an existing ``capture`` parser."""
    subparsers = _capture_subparsers(capture_parser)
    if "media" in subparsers.choices:
        return
    media = subparsers.add_parser(
        "media",
        help="reconstruct RTP media from a PCAP/PCAPNG capture",
        description=(
            "Depacketize H.264/H.265 RTP streams into Annex B and MPEG-TS derivatives "
            "linked to the immutable source capture. Reconstructed media is sensitive."
        ),
    )
    media.add_argument("capture", help="PCAP/PCAPNG capture file")
    media.add_argument(
        "--stream", default=None, metavar="ID", help="only reconstruct this media stream id"
    )
    media.add_argument(
        "--output", default=None, metavar="FILE", help="artifact output path (single stream)"
    )
    media.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")
    media.set_defaults(capture_handler="media")


def _render_report(console: Console, report: ReconstructionReport) -> None:
    table = Table(title=f"Media reconstruction {report.stream_id}", title_justify="left")
    table.add_column("field")
    table.add_column("value", overflow="fold")
    expected = report.packets_expected if report.packets_expected is not None else 0
    rows = (
        ("codec", report.codec.value),
        ("state", report.state.value),
        ("payload type", "-" if report.payload_type is None else str(report.payload_type)),
        ("packets", f"{report.packets_used}/{expected} observed ({report.coverage:.0%} coverage)"),
        ("missing", str(report.missing_packets)),
        ("duplicates", str(report.duplicates)),
        ("reordered", str(report.reordered)),
        ("timestamp discontinuities", str(len(report.timestamp_discontinuities))),
        ("access units", f"{report.complete_access_units}/{report.access_units} complete"),
        ("artifacts", ", ".join(item.path for item in report.artifacts) or "-"),
    )
    for label, value in rows:
        table.add_row(label, value)
    console.print(table)
    for reason in report.reasons:
        console.print(f"  reason: {reason}", markup=False)
    for limitation in report.limitations:
        console.print(f"  limitation: {limitation}", style="yellow", markup=False)


def cmd_capture_media(console: Console, args: argparse.Namespace) -> int:
    """Run ``capture media``; returns a process exit code."""
    pipeline = ReconstructionPipeline(PipelineOptions())
    try:
        reports = pipeline.reconstruct(
            args.capture,
            stream_id=getattr(args, "stream", None),
            output=getattr(args, "output", None),
        )
    except (OSError, ValueError) as exc:
        console.print(str(exc), style="red")
        return 1
    if not reports:
        console.print("no media streams found in the capture", style="red")
        return 1
    if getattr(args, "as_json", False):
        console.print(
            json.dumps([item.to_dict() for item in reports], indent=2, sort_keys=True),
            markup=False,
            highlight=False,
        )
    else:
        for report in reports:
            _render_report(console, report)
    return 1 if all(item.state is ReconstructionState.FAILED for item in reports) else 0
