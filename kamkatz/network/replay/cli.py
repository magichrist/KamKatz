"""``kamkatz replay`` argparse integration.

The main CLI wires this in through :func:`add_parser`; this module never
imports or edits ``kamkatz.cli``.  Handlers return an integer exit code and
print through a ``rich`` Console supplied by the caller, so they stay testable
without a terminal.

Command tree::

    replay inspect  <capture>
    replay offline  <capture> [--speed] [--from] [--to] [--conversation] [--protocol]
    replay compare  <capture> --against <prior-analysis-id|file>
    replay semantic ... --target ... [--scope] [--simulator]
    replay network  profiles|validate|plan|run|status|stop|report ...
"""

from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table

from kamkatz.network.capture.manifest import hash_capture_file, load_manifest
from kamkatz.network.flows.models import Endpoint
from kamkatz.scope import ScopePolicy, load_scope
from kamkatz.storage.io import read_json_document, write_private_json

from .lab import LabProfileStore
from .models import ReplayError, ReplayState, ReplayValidationError
from .network import RawNetworkReplayService
from .offline import OfflineReplay, OfflineResultStore, OfflineSelection, parse_speed
from .preflight import capture_inventory
from .semantic import (
    FieldDisposition,
    SemanticField,
    SemanticReplayService,
    SemanticTransaction,
    SimulatorConnector,
)

__all__ = ["DEFAULT_REPLAY_ROOT", "add_parser", "cmd_replay"]

#: Where replay jobs, profiles, offline results and reports live by default.
DEFAULT_REPLAY_ROOT = Path(".kamkatz-replay")


# ---------------------------------------------------------------------- helpers


def _parse_endpoint(text: str) -> Endpoint:
    token = text.strip()
    if not token:
        raise ReplayValidationError("empty conversation selector")
    try:
        return Endpoint(str(ipaddress.ip_address(token)), 0)
    except ValueError:
        pass
    address, _, port_text = token.rpartition(":")
    if address and port_text.isdigit():
        return Endpoint(str(ipaddress.ip_address(address)), int(port_text))
    raise ReplayValidationError(
        f"invalid conversation selector: {text!r} (use ADDRESS or ADDRESS:PORT)"
    )


def _parse_conversation(text: str | None) -> tuple[Endpoint, ...]:
    if not text:
        return ()
    return tuple(_parse_endpoint(item) for item in text.split(",") if item.strip())


def _manifest_from_args(args: argparse.Namespace) -> Any:
    path = getattr(args, "manifest", None)
    return load_manifest(path) if path else None


def _add_root(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--root",
        default=str(DEFAULT_REPLAY_ROOT),
        metavar="DIR",
        help="replay store root (profiles, jobs, reports, offline results)",
    )


def _add_capture_integrity(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--manifest", default=None, metavar="FILE", help="capture manifest JSON")
    parser.add_argument(
        "--expected-hash",
        default=None,
        metavar="SHA256",
        help="expected capture hash when no manifest is available",
    )


# ---------------------------------------------------------------------- parser


def add_parser(subparsers: argparse._SubParsersAction) -> argparse.ArgumentParser:
    """Register the ``replay`` command tree and return its parser."""
    parser = subparsers.add_parser(
        "replay",
        help="replay captured camera traffic offline, semantically or in an isolated lab",
        description=(
            "Four strictly separate replay modes: offline analysis (never transmits), "
            "media reconstruction, semantic transactions against an approved simulator, "
            "and raw network replay in an isolated lab (disabled by default)."
        ),
    )
    commands = parser.add_subparsers(dest="replay_command", metavar="COMMAND")

    inspect = commands.add_parser("inspect", help="summarize a capture for replay")
    inspect.add_argument("capture")
    inspect.set_defaults(replay_handler="inspect")

    offline = commands.add_parser("offline", help="re-run analysis without transmitting")
    offline.add_argument("capture")
    offline.add_argument("--speed", default="1.0x", help="analysis pacing, e.g. 0.5x or 4x")
    offline.add_argument("--from", dest="from_timestamp", type=float, default=None, metavar="TS")
    offline.add_argument("--to", dest="to_timestamp", type=float, default=None, metavar="TS")
    offline.add_argument("--conversation", default=None, metavar="ADDR[:PORT][,ADDR[:PORT]]")
    offline.add_argument("--protocol", action="append", default=[], metavar="ID")
    offline.add_argument("--json-out", default=None, metavar="FILE", help="write the result JSON")
    _add_root(offline)
    offline.set_defaults(replay_handler="offline")

    compare = commands.add_parser("compare", help="diff a capture against a prior analysis")
    compare.add_argument("capture")
    compare.add_argument(
        "--against", required=True, metavar="ID_OR_FILE", help="prior replay id or result JSON"
    )
    compare.add_argument("--speed", default="1.0x")
    _add_root(compare)
    compare.set_defaults(replay_handler="compare")

    semantic = commands.add_parser(
        "semantic", help="send a typed transaction to an approved simulator/test target"
    )
    semantic.add_argument("--target", required=True, metavar="ADDRESS")
    semantic.add_argument("--protocol", required=True)
    semantic.add_argument("--operation", required=True)
    semantic.add_argument("--request-type", default=None)
    semantic.add_argument("--response-type", default=None)
    semantic.add_argument("--version", action="append", default=[], metavar="VERSION")
    semantic.add_argument(
        "--approved-field", action="append", default=[], metavar="NAME", help="field allowlist"
    )
    semantic.add_argument(
        "--field",
        action="append",
        default=[],
        metavar="NAME=DISPOSITION[:VALUE]",
        help="e.g. Manufacturer=retained:Acme or SessionID=regenerated",
    )
    semantic.add_argument("--port", type=int, default=0)
    semantic.add_argument("--credential-ref", default=None, metavar="REF")
    semantic.add_argument("--scope", default=None, metavar="FILE", help="scope YAML file")
    semantic.add_argument(
        "--simulator",
        action="store_true",
        help="use the deterministic in-process simulator (no live connector exists in this build)",
    )
    semantic.set_defaults(replay_handler="semantic")

    network = commands.add_parser(
        "network", help="isolated-lab raw network replay (disabled by default)"
    )
    network_commands = network.add_subparsers(dest="network_command", metavar="COMMAND")

    profiles = network_commands.add_parser("profiles", help="list stored lab profiles")
    _add_root(profiles)
    profiles.set_defaults(network_handler="profiles")

    validate = network_commands.add_parser("validate", help="run the isolation preflight only")
    validate.add_argument("capture")
    validate.add_argument("--profile", required=True, metavar="LAB_ID")
    _add_capture_integrity(validate)
    _add_root(validate)
    validate.set_defaults(network_handler="validate")

    plan = network_commands.add_parser("plan", help="preflight plus a dry-run replay plan")
    plan.add_argument("capture")
    plan.add_argument("--profile", required=True, metavar="LAB_ID")
    _add_capture_integrity(plan)
    _add_root(plan)
    plan.set_defaults(network_handler="plan")

    run = network_commands.add_parser("run", help="transmit into the isolated lab after confirmation")
    run.add_argument("capture")
    run.add_argument("--profile", required=True, metavar="LAB_ID")
    run.add_argument("--confirm-isolated-lab", action="store_true", required=True)
    run.add_argument("--confirm", action="store_true", required=True)
    run.add_argument("--operator", default="")
    _add_capture_integrity(run)
    _add_root(run)
    run.set_defaults(network_handler="run")

    status = network_commands.add_parser("status", help="show one replay job")
    status.add_argument("job_id")
    _add_root(status)
    status.set_defaults(network_handler="status")

    stop = network_commands.add_parser("stop", help="stop one replay job")
    stop.add_argument("job_id")
    _add_root(stop)
    stop.set_defaults(network_handler="stop")

    report = network_commands.add_parser("report", help="render one replay job report")
    report.add_argument("job_id")
    _add_root(report)
    report.set_defaults(network_handler="report")

    network.set_defaults(network_handler=None, replay_handler="network")
    parser.set_defaults(replay_handler=None)
    return parser


# ---------------------------------------------------------------------- dispatch


def cmd_replay(console: Console, args: argparse.Namespace) -> int:
    """Dispatch one ``replay`` invocation; returns a process exit code."""
    handler_name = getattr(args, "replay_handler", None)
    if not handler_name:
        console.print("no replay command given; try: kamkatz replay inspect <capture>", style="red")
        return 2
    try:
        if handler_name == "network":
            return _cmd_network(console, args)
        handler = _HANDLERS.get(handler_name)
        if handler is None:
            console.print(f"unknown replay command: {handler_name}", style="red")
            return 2
        return handler(console, args)
    except (ReplayError, OSError, ValueError) as exc:
        console.print(str(exc), style="red")
        return 1


# ---------------------------------------------------------------------- flat commands


def _cmd_inspect(console: Console, args: argparse.Namespace) -> int:
    inventory = capture_inventory(args.capture)
    sha256, size = hash_capture_file(args.capture)
    console.print(f"Capture: {args.capture}")
    console.print(f"SHA-256: {sha256}")
    console.print(f"Size: {size} bytes")
    console.print(f"Packets: {inventory.packets}")
    console.print(
        "Link types: "
        + (", ".join(str(item) for item in inventory.link_types) or "-")
    )
    console.print("Destinations: " + (", ".join(inventory.destinations) or "-"))
    console.print(f"Truncated: {'yes' if inventory.truncated else 'no'}")
    return 0


def _cmd_offline(console: Console, args: argparse.Namespace) -> int:
    selection = OfflineSelection(
        from_timestamp=getattr(args, "from_timestamp", None),
        to_timestamp=getattr(args, "to_timestamp", None),
        protocols=frozenset(getattr(args, "protocol", []) or []),
        conversation=_parse_conversation(getattr(args, "conversation", None)),
    )
    result = OfflineReplay().run(
        args.capture, selection=selection, speed=parse_speed(args.speed)
    )
    OfflineResultStore(Path(args.root)).save(result)
    if args.json_out:
        write_private_json(args.json_out, result.to_dict())
    console.print(f"Offline replay: {result.replay_id}")
    console.print(f"Capture sha256: {result.capture_sha256}")
    console.print(
        f"Packets: {result.packet_count} total, {result.selected_packets} selected "
        f"at {result.speed:g}x (schedule {result.schedule_seconds:.3f}s)"
    )
    console.print(
        f"Results: {len(result.observation_ids)} observations, "
        f"{len(result.stream_ids)} streams, {len(result.finding_ids)} findings"
    )
    console.print("No interface was opened and nothing was transmitted.")
    return 0


def _cmd_compare(console: Console, args: argparse.Namespace) -> int:
    prior_path = Path(args.against)
    if prior_path.is_file():
        prior = read_json_document(prior_path)
    else:
        prior = OfflineResultStore(Path(args.root)).load(args.against)
    comparison = OfflineReplay().compare(
        args.capture, prior, speed=parse_speed(args.speed)
    )
    console.print(json.dumps(comparison.to_dict(), indent=2, sort_keys=True))
    return 0 if comparison.explainable else 1


def _semantic_fields(specs: list[str]) -> tuple[SemanticField, ...]:
    fields: list[SemanticField] = []
    for spec in specs:
        name, separator, rest = spec.partition("=")
        if not separator or not name.strip():
            raise ReplayValidationError(f"invalid field: {spec!r} (use NAME=DISPOSITION[:VALUE])")
        disposition_text, _, value = rest.partition(":")
        fields.append(
            SemanticField(
                name=name,
                disposition=FieldDisposition(disposition_text.strip()),
                value=value,
            )
        )
    return tuple(fields)


def _cmd_semantic(console: Console, args: argparse.Namespace) -> int:
    transaction = SemanticTransaction(
        protocol=args.protocol,
        operation=args.operation,
        request_type=args.request_type or f"{args.operation}Request",
        response_type=args.response_type or f"{args.operation}Response",
        supported_versions=tuple(args.version or ["1.0"]),
        approved_fields=tuple(args.approved_field),
        fields=_semantic_fields(args.field),
    )
    scope = ScopePolicy(load_scope(args.scope)) if args.scope else None
    connector = SimulatorConnector() if args.simulator else None
    service = SemanticReplayService(scope=scope, connector=connector)
    outcome = service.run(
        transaction,
        target=args.target,
        port=args.port or 0,
        credential_reference=args.credential_ref or "",
    )
    console.print(json.dumps(outcome.to_dict(), indent=2, sort_keys=True))
    return 0 if outcome.accepted else 1


# ---------------------------------------------------------------------- network commands


def _service(root: str | Path) -> RawNetworkReplayService:
    return RawNetworkReplayService(root)


def _cmd_network(console: Console, args: argparse.Namespace) -> int:
    handler_name = getattr(args, "network_handler", None)
    if not handler_name:
        console.print(
            "no network replay command given; try: kamkatz replay network profiles",
            style="red",
        )
        return 2
    handler = _NETWORK_HANDLERS.get(handler_name)
    if handler is None:
        console.print(f"unknown network replay command: {handler_name}", style="red")
        return 2
    return handler(console, args)


def _cmd_network_profiles(console: Console, args: argparse.Namespace) -> int:
    profiles = LabProfileStore(Path(args.root)).list()
    if not profiles:
        console.print("No lab profiles stored.")
        return 0
    table = Table(title="Lab profiles")
    for column in ("lab id", "owner", "interface", "bridge", "approved", "hash"):
        table.add_column(column)
    for profile in profiles:
        table.add_row(
            profile.lab_id,
            profile.owner,
            profile.interface_stable_id,
            profile.bridge_identity,
            profile.approved_at or "-",
            profile.profile_hash[:16],
        )
    console.print(table)
    return 0


def _cmd_network_validate(console: Console, args: argparse.Namespace) -> int:
    report = _service(args.root).preflight(
        args.capture,
        args.profile,
        manifest=_manifest_from_args(args),
        expected_capture_hash=getattr(args, "expected_hash", None),
    )
    console.print(report.render())
    return 0 if report.passed else 1


def _cmd_network_plan(console: Console, args: argparse.Namespace) -> int:
    plan = _service(args.root).plan(
        args.capture,
        args.profile,
        manifest=_manifest_from_args(args),
        expected_capture_hash=getattr(args, "expected_hash", None),
    )
    console.print(plan.render())
    return 0 if plan.ready else 1


def _cmd_network_run(console: Console, args: argparse.Namespace) -> int:
    service = _service(args.root)
    job = service.run(
        args.capture,
        args.profile,
        confirm_isolated_lab=args.confirm_isolated_lab,
        confirm=args.confirm,
        operator=args.operator,
        manifest=_manifest_from_args(args),
        expected_capture_hash=getattr(args, "expected_hash", None),
    )
    console.print(service.render_report(job.job_id))
    return 0 if job.state not in (ReplayState.PREFLIGHT_REJECTED, ReplayState.FAILED) else 1


def _cmd_network_status(console: Console, args: argparse.Namespace) -> int:
    console.print(_service(args.root).render_report(args.job_id))
    return 0


def _cmd_network_stop(console: Console, args: argparse.Namespace) -> int:
    job = _service(args.root).stop(args.job_id)
    console.print(f"Replay job {job.job_id}: {job.state.value}")
    return 0


def _cmd_network_report(console: Console, args: argparse.Namespace) -> int:
    console.print(_service(args.root).render_report(args.job_id))
    return 0


_HANDLERS = {
    "inspect": _cmd_inspect,
    "offline": _cmd_offline,
    "compare": _cmd_compare,
    "semantic": _cmd_semantic,
}

_NETWORK_HANDLERS = {
    "profiles": _cmd_network_profiles,
    "validate": _cmd_network_validate,
    "plan": _cmd_network_plan,
    "run": _cmd_network_run,
    "status": _cmd_network_status,
    "stop": _cmd_network_stop,
    "report": _cmd_network_report,
}
