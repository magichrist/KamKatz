"""``kamkatz capture`` argparse integration.

The main CLI wires this in later through :func:`add_parser`; this module never
imports or edits ``kamkatz.cli``.  Handlers return an integer exit code and
print through a ``rich`` Console supplied by the caller, so they stay testable
without a terminal.
"""

from __future__ import annotations

import argparse
import ipaddress
import re
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from kamkatz.scope import ScopePolicy, load_scope

from .filters import compile_filter, validate_filter
from .interfaces import InterfaceInfo, inventory
from .jobs import CaptureJob
from .models import (
    CaptureError,
    CaptureFilter,
    CaptureLimits,
    CaptureSourceType,
)
from .service import CaptureInspection, CaptureService, PreflightReport

__all__ = [
    "DEFAULT_CAPTURE_ROOT",
    "DEFAULT_RING_FILES",
    "DEFAULT_RING_MAX_BYTES",
    "add_parser",
    "cmd_capture",
]

#: Where capture jobs, manifests and artifacts live by default.
DEFAULT_CAPTURE_ROOT = Path(".kamkatz-capture")
#: Ring defaults used when ``--ring-buffer`` is given without explicit sizes.
DEFAULT_RING_MAX_BYTES = 100 * 1024 * 1024
DEFAULT_RING_FILES = 10

_DURATION_RE = re.compile(r"^(\d+(?:\.\d+)?)\s*([smhd]?)$")
_SIZE_RE = re.compile(r"^(\d+(?:\.\d+)?)\s*([kmgt]?i?b?)$")
_SIZE_UNITS = {
    "": 1,
    "b": 1,
    "k": 1024,
    "kb": 1024,
    "kib": 1024,
    "m": 1024**2,
    "mb": 1024**2,
    "mib": 1024**2,
    "g": 1024**3,
    "gb": 1024**3,
    "gib": 1024**3,
    "t": 1024**4,
    "tb": 1024**4,
    "tib": 1024**4,
}
_DURATION_UNITS = {"": 1.0, "s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}


def _duration_seconds(text: str) -> float:
    """Parse ``30``, ``30s``, ``5m``, ``1h`` or ``2d`` into seconds."""
    match = _DURATION_RE.match(str(text).strip().lower())
    if not match:
        raise ValueError(f"invalid duration: {text!r} (use e.g. 30s, 5m, 1h)")
    return float(match.group(1)) * _DURATION_UNITS[match.group(2)]


def _byte_size(text: str) -> int:
    """Parse ``500MB``/``500M``/``1024`` into bytes (binary multiples)."""
    match = _SIZE_RE.match(str(text).strip().lower())
    if not match:
        raise ValueError(f"invalid size: {text!r} (use e.g. 500MB, 10MiB)")
    value = float(match.group(1)) * _SIZE_UNITS[match.group(2)]
    if value < 1:
        raise ValueError("size must be at least one byte")
    return int(value)


def _yes_no(value: bool | None) -> str:
    if value is None:
        return "unknown"
    return "yes" if value else "no"


def _add_common_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--root",
        default=str(DEFAULT_CAPTURE_ROOT),
        metavar="DIR",
        help="capture store root (jobs, manifests, artifacts)",
    )


def _add_live_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "target",
        nargs="?",
        default=None,
        help="asset address, subnet or asset id (authorization still applies)",
    )
    parser.add_argument("--interface", "-i", default=None, help="interface name or stable id")
    parser.add_argument("--duration", type=_duration_seconds, default=None, help="e.g. 30s, 5m")
    parser.add_argument("--output", "-o", default=None, help="output file, or directory with --ring-buffer")
    parser.add_argument("--ring-buffer", action="store_true", help="rotate segments")
    parser.add_argument("--max-size", type=_byte_size, default=None, help="total size limit")
    parser.add_argument("--max-packets", type=int, default=None, help="packet count limit")
    parser.add_argument("--snaplen", type=int, default=0, help="snap length (0 = full packet)")
    parser.add_argument("--buffer-size", type=_byte_size, default=None, help="kernel buffer")
    parser.add_argument("--ring-files", type=int, default=None, help="ring segment count")
    parser.add_argument(
        "--filter", dest="filter_expression", default=None, help="explicit BPF capture filter"
    )
    parser.add_argument("--asset", action="append", default=[], metavar="ADDRESS")
    parser.add_argument("--asset-id", action="append", default=[], metavar="ID")
    parser.add_argument("--mac", action="append", default=[], metavar="MAC")
    parser.add_argument("--subnet", action="append", default=[], metavar="CIDR")
    parser.add_argument("--protocol", action="append", default=[], metavar="NAME")
    parser.add_argument("--port", action="append", type=int, default=[], metavar="PORT")
    parser.add_argument(
        "--source-type",
        choices=[item.value for item in CaptureSourceType if item is not CaptureSourceType.IMPORT],
        default=CaptureSourceType.INTERFACE.value,
        help="capture vantage point",
    )
    parser.add_argument("--backend", default=None, help="capture backend name (default: auto)")
    parser.add_argument("--scope", default=None, metavar="FILE", help="scope YAML file")
    _add_common_options(parser)


def add_parser(subparsers: argparse._SubParsersAction) -> argparse.ArgumentParser:
    """Register the ``capture`` command tree and return its parser."""
    parser = subparsers.add_parser(
        "capture",
        help="observe authorized camera traffic with bounded PCAPNG captures",
        description=(
            "Bounded, scope-checked camera traffic capture. Host-local capture "
            "is not a SPAN port; use a mirror or TAP to see traffic between "
            "other devices."
        ),
    )
    commands = parser.add_subparsers(dest="capture_command", metavar="COMMAND")

    interfaces = commands.add_parser("interfaces", help="list capture interfaces")
    interfaces.set_defaults(capture_handler="interfaces")

    preflight = commands.add_parser("preflight", help="check preconditions without capturing")
    _add_live_options(preflight)
    preflight.set_defaults(capture_handler="preflight")

    start = commands.add_parser("start", help="start a bounded capture")
    _add_live_options(start)
    start.set_defaults(capture_handler="start")

    status = commands.add_parser("status", help="show one capture job")
    status.add_argument("capture_id")
    _add_common_options(status)
    status.set_defaults(capture_handler="status")

    stop = commands.add_parser("stop", help="stop one capture job")
    stop.add_argument("capture_id")
    _add_common_options(stop)
    stop.set_defaults(capture_handler="stop")

    listing = commands.add_parser("list", help="list capture jobs")
    _add_common_options(listing)
    listing.set_defaults(capture_handler="list")

    importer = commands.add_parser("import", help="import an existing PCAP/PCAPNG")
    importer.add_argument("path")
    importer.add_argument("--asset-id", action="append", default=[], metavar="ID")
    _add_common_options(importer)
    importer.set_defaults(capture_handler="import")

    inspect = commands.add_parser("inspect", help="summarize a PCAP/PCAPNG offline")
    inspect.add_argument("path")
    inspect.set_defaults(capture_handler="inspect")

    parser.set_defaults(capture_handler=None)
    return parser


def cmd_capture(console: Console, args: argparse.Namespace) -> int:
    """Dispatch one ``capture`` invocation; returns a process exit code."""
    handler_name = getattr(args, "capture_handler", None)
    if not handler_name:
        console.print("no capture command given; try: kamkatz capture interfaces", style="red")
        return 2
    handler = _HANDLERS.get(handler_name)
    if handler is None:
        console.print(f"unknown capture command: {handler_name}", style="red")
        return 2
    try:
        return handler(console, args)
    except (CaptureError, OSError, ValueError) as exc:
        console.print(str(exc), style="red")
        return 1


# ---------------------------------------------------------------------- handlers


def _service_from_args(args: argparse.Namespace) -> CaptureService:
    scope_path = getattr(args, "scope", None)
    scope_policy = ScopePolicy(load_scope(scope_path)) if scope_path else None
    root = Path(getattr(args, "root", DEFAULT_CAPTURE_ROOT))
    return CaptureService(root, scope_policy=scope_policy)


def _limits_from_args(args: argparse.Namespace) -> CaptureLimits:
    ring = bool(getattr(args, "ring_buffer", False))
    max_bytes = getattr(args, "max_size", None)
    ring_max = None
    ring_files = None
    if ring:
        ring_max = max_bytes if max_bytes is not None else DEFAULT_RING_MAX_BYTES
        ring_files = getattr(args, "ring_files", None) or DEFAULT_RING_FILES
    return CaptureLimits(
        duration_seconds=getattr(args, "duration", None),
        max_bytes=max_bytes,
        max_packets=getattr(args, "max_packets", None),
        snaplen=getattr(args, "snaplen", 0),
        buffer_bytes=getattr(args, "buffer_size", None),
        ring_max_bytes=ring_max,
        ring_files=ring_files,
    )


def _selectors(args: argparse.Namespace) -> tuple[dict[str, Any], list[str]]:
    addresses = list(getattr(args, "asset", []) or [])
    subnets = list(getattr(args, "subnet", []) or [])
    asset_ids = [str(item) for item in getattr(args, "asset_id", []) or []]
    target = getattr(args, "target", None)
    if target:
        try:
            network = ipaddress.ip_network(str(target), strict=False)
        except ValueError:
            asset_ids.append(str(target))
        else:
            if network.num_addresses == 1:
                addresses.append(str(network.network_address))
            else:
                subnets.append(str(network))
    selectors = {
        "asset_ips": addresses,
        "macs": list(getattr(args, "mac", []) or []),
        "subnets": subnets,
        "protocols": list(getattr(args, "protocol", []) or []),
        "ports": list(getattr(args, "port", []) or []),
    }
    return selectors, asset_ids


def _filter_from_args(args: argparse.Namespace) -> CaptureFilter | None:
    explicit = getattr(args, "filter_expression", None)
    if explicit:
        return CaptureFilter(expression=validate_filter(explicit))
    selectors, _ = _selectors(args)
    if any(selectors.values()):
        return compile_filter(**selectors)
    return None


def _cmd_interfaces(console: Console, args: argparse.Namespace) -> int:
    infos: tuple[InterfaceInfo, ...] = inventory()
    table = Table(title="Capture interfaces")
    for column in (
        "name",
        "stable id",
        "index",
        "mac",
        "addresses",
        "up",
        "wireless",
        "link type",
    ):
        table.add_column(column)
    for info in infos:
        table.add_row(
            info.name,
            info.stable_id,
            str(info.index),
            info.mac or "-",
            ", ".join(info.addresses) or "-",
            _yes_no(info.is_up),
            _yes_no(info.is_wireless),
            str(info.link_type_hint),
        )
    console.print(table)
    return 0


def _render_preflight(console: Console, report: PreflightReport) -> None:
    table = Table(title="Capture preflight")
    table.add_column("check")
    table.add_column("value")
    table.add_row("ok", _yes_no(report.ok))
    table.add_row("source", report.source_type.value)
    if report.interface is not None:
        table.add_row("interface", f"{report.interface.name} ({report.interface.stable_id})")
        table.add_row("addresses", ", ".join(report.addresses) or "-")
    table.add_row("link type", str(report.link_type))
    table.add_row("filter", report.filter.normalized)
    table.add_row("snaplen", str(report.limits.snaplen))
    table.add_row("output", report.output_path)
    table.add_row("free disk", f"{report.free_bytes} bytes")
    table.add_row("privileges", report.privilege_note)
    table.add_row("backend", f"{report.backend}: {report.backend_reason}")
    table.add_row("scope", report.scope_decision)
    table.add_row("visibility", report.visibility.note)
    console.print(table)
    for error in report.errors:
        console.print(f"error: {error}", style="red")
    for warning in report.warnings:
        console.print(f"warning: {warning}", style="yellow")
    console.print(report.sensitive_warning, style="yellow")


def _cmd_preflight(console: Console, args: argparse.Namespace) -> int:
    service = _service_from_args(args)
    selectors, asset_ids = _selectors(args)
    report = service.preflight(
        source_type=getattr(args, "source_type", CaptureSourceType.INTERFACE.value),
        interface=getattr(args, "interface", None),
        output=getattr(args, "output", None),
        limits=_limits_from_args(args),
        filter=_filter_from_args(args),
        asset_ids=asset_ids,
        asset_addresses=selectors["asset_ips"],
        backend_name=getattr(args, "backend", None),
    )
    _render_preflight(console, report)
    return 0 if report.ok else 1


def _render_job(console: Console, job: CaptureJob) -> None:
    table = Table(title=f"Capture {job.capture_id}")
    table.add_column("field")
    table.add_column("value")
    for label, value in (
        ("status", job.status.value),
        ("backend", job.backend or "-"),
        ("output", job.output_path or "-"),
        ("manifest", job.manifest_path or "-"),
        ("started", job.started_at or "-"),
        ("ended", job.ended_at or "-"),
        ("packets", "unavailable" if job.packet_count is None else str(job.packet_count)),
        ("bytes", "unavailable" if job.byte_count is None else str(job.byte_count)),
        ("dropped", "unavailable" if job.dropped_packets is None else str(job.dropped_packets)),
        ("segments", ", ".join(job.rotation_segments) or "-"),
        ("error", job.error or "-"),
    ):
        table.add_row(label, value)
    console.print(table)


def _cmd_start(console: Console, args: argparse.Namespace) -> int:
    service = _service_from_args(args)
    selectors, asset_ids = _selectors(args)
    job = service.start(
        source_type=getattr(args, "source_type", CaptureSourceType.INTERFACE.value),
        interface=getattr(args, "interface", None),
        output=getattr(args, "output", None),
        limits=_limits_from_args(args),
        filter=_filter_from_args(args),
        asset_ids=asset_ids,
        asset_addresses=selectors["asset_ips"],
        backend_name=getattr(args, "backend", None),
    )
    _render_job(console, job)
    return 0


def _cmd_status(console: Console, args: argparse.Namespace) -> int:
    service = CaptureService(Path(getattr(args, "root", DEFAULT_CAPTURE_ROOT)))
    _render_job(console, service.status(args.capture_id))
    return 0


def _cmd_stop(console: Console, args: argparse.Namespace) -> int:
    service = CaptureService(Path(getattr(args, "root", DEFAULT_CAPTURE_ROOT)))
    _render_job(console, service.stop(args.capture_id))
    return 0


def _cmd_list(console: Console, args: argparse.Namespace) -> int:
    service = CaptureService(Path(getattr(args, "root", DEFAULT_CAPTURE_ROOT)))
    jobs = service.list()
    table = Table(title="Capture jobs")
    for column in ("capture id", "status", "backend", "output", "packets", "created"):
        table.add_column(column)
    for job in jobs:
        packets = "unavailable" if job.packet_count is None else str(job.packet_count)
        table.add_row(
            job.capture_id,
            job.status.value,
            job.backend or "-",
            job.output_path or "-",
            packets,
            job.created_at,
        )
    console.print(table)
    return 0


def _cmd_import(console: Console, args: argparse.Namespace) -> int:
    service = CaptureService(Path(getattr(args, "root", DEFAULT_CAPTURE_ROOT)))
    job = service.import_file(args.path, asset_ids=tuple(getattr(args, "asset_id", ()) or ()))
    _render_job(console, job)
    return 0


def _render_inspection(console: Console, inspection: CaptureInspection) -> None:
    table = Table(title=f"Capture file {inspection.path}")
    table.add_column("field")
    table.add_column("value")
    for label, value in (
        ("format", inspection.format),
        ("records", str(inspection.record_count)),
        ("captured bytes", str(inspection.byte_count)),
        ("file size", str(inspection.file_size)),
        ("link types", ", ".join(str(item) for item in inspection.link_types) or "-"),
        (
            "first timestamp",
            "-" if inspection.first_timestamp is None else f"{inspection.first_timestamp:.6f}",
        ),
        (
            "last timestamp",
            "-" if inspection.last_timestamp is None else f"{inspection.last_timestamp:.6f}",
        ),
        ("truncated", _yes_no(inspection.truncated)),
        ("sha256", inspection.sha256),
    ):
        table.add_row(label, value)
    console.print(table)


def _cmd_inspect(console: Console, args: argparse.Namespace) -> int:
    service = CaptureService(Path(getattr(args, "root", DEFAULT_CAPTURE_ROOT)))
    _render_inspection(console, service.inspect(args.path))
    return 0


_HANDLERS = {
    "interfaces": _cmd_interfaces,
    "preflight": _cmd_preflight,
    "start": _cmd_start,
    "status": _cmd_status,
    "stop": _cmd_stop,
    "list": _cmd_list,
    "import": _cmd_import,
    "inspect": _cmd_inspect,
}
