"""``kamkatz traffic`` argparse integration.

The main CLI wires this in later through :func:`add_parser`; this module never
imports or edits ``kamkatz.cli``.  Handlers return an integer exit code and
print through a ``rich`` Console supplied by the caller, so they stay testable
without a terminal.
"""

from __future__ import annotations

import argparse
import ipaddress
import json

from rich.console import Console

from ..flows.models import Endpoint
from .analyzer import TrafficAnalyzer, TrafficSelection
from .report import render_view, view_payload

__all__ = ["add_parser", "cmd_traffic"]

_VIEWS = (
    ("conversations", "list reconstructed conversations"),
    ("protocols", "list protocol observations"),
    ("streams", "list media stream records"),
    ("rtp", "show RTP/RTCP stream detail"),
    ("findings", "show camera-specific findings"),
)


def _parse_endpoint(text: str) -> Endpoint:
    token = text.strip()
    if not token:
        raise ValueError("empty conversation selector")
    if token.startswith("["):
        address, _, rest = token[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else 0
        return Endpoint(str(ipaddress.ip_address(address)), port)
    try:
        return Endpoint(str(ipaddress.ip_address(token)), 0)
    except ValueError:
        pass
    if ":" in token:
        address, _, port_text = token.rpartition(":")
        if port_text.isdigit() and address:
            return Endpoint(str(ipaddress.ip_address(address)), int(port_text))
    raise ValueError(f"invalid conversation selector: {text!r} (use ADDRESS or ADDRESS[:PORT])")


def _parse_conversation(text: str) -> tuple[Endpoint, ...]:
    return tuple(_parse_endpoint(item) for item in text.split(",") if item.strip())


def _add_view_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("capture", help="PCAP/PCAPNG capture file")
    parser.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")
    parser.add_argument(
        "--protocol",
        action="append",
        default=[],
        metavar="ID",
        help="only run this parser id (repeatable; e.g. rtsp, sdp, rtp, dns)",
    )
    parser.add_argument(
        "--conversation",
        default=None,
        metavar="ADDR[:PORT][,ADDR[:PORT]]",
        help="only analyze flows involving these endpoints",
    )
    parser.add_argument(
        "--from",
        dest="from_timestamp",
        type=float,
        default=None,
        metavar="TS",
        help="only analyze packets at or after this capture timestamp",
    )
    parser.add_argument(
        "--to",
        dest="to_timestamp",
        type=float,
        default=None,
        metavar="TS",
        help="only analyze packets at or before this capture timestamp",
    )
    parser.add_argument("--limit", type=int, default=50, help="maximum rows to print (default 50)")


def add_parser(subparsers: argparse._SubParsersAction) -> argparse.ArgumentParser:
    """Register the ``traffic`` command tree and return its parser."""
    parser = subparsers.add_parser(
        "traffic",
        help="analyze camera traffic from a PCAP/PCAPNG capture",
        description=(
            "Layered offline analysis: frames -> flows -> protocol parsers -> camera "
            "stream model -> findings. Nothing is captured or replayed."
        ),
    )
    commands = parser.add_subparsers(dest="traffic_command", metavar="COMMAND")
    for name, help_text in _VIEWS:
        sub = commands.add_parser(name, help=help_text)
        _add_view_options(sub)
        sub.set_defaults(traffic_handler=name)
    parser.set_defaults(traffic_handler=None)
    return parser


def cmd_traffic(console: Console, args: argparse.Namespace) -> int:
    """Dispatch one ``traffic`` invocation; returns a process exit code."""
    handler = getattr(args, "traffic_handler", None)
    if not handler:
        console.print("no traffic command given; try: kamkatz traffic conversations <capture>", style="red")
        return 2
    try:
        conversation = _parse_conversation(args.conversation) if getattr(args, "conversation", None) else ()
        selection = TrafficSelection(
            from_timestamp=getattr(args, "from_timestamp", None),
            to_timestamp=getattr(args, "to_timestamp", None),
            protocols=frozenset(getattr(args, "protocol", []) or []),
            conversation=conversation,
        )
        analyzer = TrafficAnalyzer()
        report = analyzer.analyze(args.capture, selection=selection)
    except (OSError, ValueError) as exc:
        console.print(str(exc), style="red")
        return 1
    limit = max(1, int(getattr(args, "limit", 50)))
    if getattr(args, "as_json", False):
        payload = view_payload(report, handler, limit=limit)
        console.print(json.dumps(payload, indent=2, sort_keys=True), markup=False, highlight=False)
        return 0
    render_view(console, report, handler, limit=limit)
    console.print(
        f"[dim]capture {report.capture_sha256[:16]}… · {report.packets} packets · "
        f"{len(report.flows)} flows · {len(report.observations)} observations · "
        f"{len(report.streams)} streams · {len(report.findings)} findings[/dim]"
    )
    return 0
