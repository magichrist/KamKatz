"""argparse integration for per-asset traffic history under ``assets``.

The CLI integrator owns ``kamkatz/cli.py`` and composes this module: it
builds the ``assets`` subparser, calls :func:`add_traffic_history_commands`,
and dispatches to :func:`cmd_traffic_history` for the ``traffic-history`` and
``traffic-diff`` subcommands.  Handlers print through a caller-supplied rich
Console and return an integer exit code, so they are testable without a
terminal.
"""

from __future__ import annotations

import argparse
import json
from typing import Any

from rich.console import Console
from rich.table import Table
from rich.text import Text

from .history import DEFAULT_TRAFFIC_HISTORY_ROOT, TrafficHistoryStore
from .models import CorrelationError
from .service import CorrelationService

__all__ = ["add_traffic_history_commands", "cmd_traffic_history"]


def add_traffic_history_commands(assets_parser: argparse._SubParsersAction) -> None:
    """Register ``traffic-history`` and ``traffic-diff`` under ``assets``."""
    history = assets_parser.add_parser(
        "traffic-history", help="show the traffic history linked to an asset"
    )
    history.add_argument("asset", help="asset id")
    history.add_argument(
        "--root",
        default=str(DEFAULT_TRAFFIC_HISTORY_ROOT),
        help=f"traffic history directory (default: {DEFAULT_TRAFFIC_HISTORY_ROOT})",
    )
    history.add_argument(
        "--limit", type=int, default=50, help="maximum records to show, newest kept (default 50)"
    )
    history.add_argument(
        "--json", action="store_true", dest="as_json", help="machine-readable output"
    )
    history.set_defaults(traffic_command="history")

    diff = assets_parser.add_parser(
        "traffic-diff", help="compare two captures recorded for an asset"
    )
    diff.add_argument("asset", help="asset id")
    diff.add_argument("from_capture", help="earlier capture id")
    diff.add_argument("to_capture", help="later capture id")
    diff.add_argument(
        "--root",
        default=str(DEFAULT_TRAFFIC_HISTORY_ROOT),
        help=f"traffic history directory (default: {DEFAULT_TRAFFIC_HISTORY_ROOT})",
    )
    diff.add_argument("--json", action="store_true", dest="as_json", help="machine-readable output")
    diff.set_defaults(traffic_command="diff")


def cmd_traffic_history(console: Console, args: argparse.Namespace) -> int:
    """Dispatch one ``assets traffic-*`` invocation; returns an exit code."""
    command = getattr(args, "traffic_command", None)
    try:
        if command == "history":
            return _cmd_history(console, args)
        if command == "diff":
            return _cmd_diff(console, args)
    except (CorrelationError, OSError, ValueError) as exc:
        console.print("traffic history error:", style="red", markup=False)
        console.print(str(exc), style="red", markup=False)
        return 1
    console.print("[red]assets subcommand required: traffic-history | traffic-diff[/red]")
    return 2


def _service_from_args(args: argparse.Namespace) -> CorrelationService:
    store = getattr(args, "traffic_store", None)
    if not isinstance(store, TrafficHistoryStore):
        store = TrafficHistoryStore(getattr(args, "root", DEFAULT_TRAFFIC_HISTORY_ROOT))
    return CorrelationService(store)


def _cmd_history(console: Console, args: argparse.Namespace) -> int:
    service = _service_from_args(args)
    limit = max(1, int(getattr(args, "limit", 50)))
    records = service.history(args.asset, limit=limit)
    if getattr(args, "as_json", False):
        payload = [record.to_dict() for record in records]
        console.print(json.dumps(payload, indent=2, sort_keys=True), markup=False, highlight=False)
        return 0
    if not records:
        console.print(f"no traffic history for {args.asset}", style="yellow", markup=False)
        return 0
    table = Table(title=Text(f"Traffic history: {args.asset}"), title_justify="left")
    for column in ("capture", "observed", "protocols", "streams", "findings", "assets"):
        table.add_column(column, overflow="fold")
    for record in records:
        findings = ", ".join(f"{name}={count}" for name, count in record.finding_counts.items())
        table.add_row(
            Text(record.capture_id or "-"),
            Text(record.observed_at or "-"),
            Text(", ".join(record.protocols) or "-"),
            Text(str(len(record.media_streams))),
            Text(findings or "-"),
            Text(", ".join(record.asset_ids) or "-"),
        )
    console.print(table)
    console.print(f"[dim]{len(records)} record(s)[/dim]")
    return 0


def _cmd_diff(console: Console, args: argparse.Namespace) -> int:
    service = _service_from_args(args)
    diff = service.diff(args.asset, args.from_capture, args.to_capture)
    if getattr(args, "as_json", False):
        console.print(
            json.dumps(diff.to_dict(), indent=2, sort_keys=True), markup=False, highlight=False
        )
        return 0
    if not diff.changes:
        console.print(
            f"no semantic changes for {args.asset} between {args.from_capture} "
            f"and {args.to_capture}",
            style="dim",
            markup=False,
        )
        return 0
    table = Table(
        title=Text(f"Traffic diff: {args.asset}  {args.from_capture} -> {args.to_capture}"),
        title_justify="left",
    )
    for column in ("kind", "field", "before", "after"):
        table.add_column(column, overflow="fold")
    for change in diff.changes:
        table.add_row(
            Text(change.kind.value),
            Text(change.field),
            Text(_format_value(change.before)),
            Text(_format_value(change.after)),
        )
    console.print(table)
    console.print("[dim]" + " ".join(f"{name}={count}" for name, count in diff.summary.items()) + "[/dim]")
    return 0


def _format_value(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, sort_keys=True, default=str)
    except (TypeError, ValueError):
        return str(value)
