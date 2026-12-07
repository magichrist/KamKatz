"""argparse integration for hardware capability and control commands.

``kamkatz/cli.py`` (owned by another subagent) will call
:func:`add_hardware_commands` when it wires the ``camera`` subcommands, then
dispatch to :func:`cmd_camera_hardware`.  Keeping parsers and handlers here
lets the hardware core stay independent of the main CLI module.

Every state-changing command requires ``--confirm``; the flag is checked
before any manager or provider is touched.
"""

from __future__ import annotations

import argparse
import asyncio
import json
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.table import Table
from rich.text import Text

from ..ptz.controller import PtzController, PtzError
from ..ptz.models import PtzDirection, PtzMove
from .manager import CameraHardwareManager
from .models import (
    DEFAULT_OPERATION_TIMEOUT,
    HardwareError,
    OperationResult,
    StateSnapshot,
)
from .snapshots import load_snapshot, save_snapshot

__all__ = ["add_hardware_commands", "cmd_camera_hardware", "parse_duration"]

_DIRECTION_CHOICES = tuple(direction.value for direction in PtzDirection if direction.value != "stop")


def add_hardware_commands(camera_subparsers: argparse._SubParsersAction) -> None:
    """Register ``capabilities``, ``controls`` and ``ptz`` under ``camera``."""
    capabilities = camera_subparsers.add_parser(
        "capabilities", help="list discovered hardware capabilities for an asset"
    )
    capabilities.add_argument("asset", help="asset id or host")
    capabilities.add_argument("--output", help="write the capability inventory as JSON")
    capabilities.set_defaults(hardware_command="capabilities")

    controls = camera_subparsers.add_parser(
        "controls", help="read, snapshot, change or restore hardware controls"
    )
    controls_sub = controls.add_subparsers(dest="controls_command", required=True)

    read = controls_sub.add_parser("read", help="read current control state")
    read.add_argument("asset", help="asset id or host")
    read.add_argument("--output", help="write the state as JSON")
    read.set_defaults(hardware_command="controls-read")

    set_parser = controls_sub.add_parser("set", help="change one control (requires --confirm)")
    set_parser.add_argument("asset", help="asset id or host")
    set_parser.add_argument("--control", required=True, help="canonical capability id")
    set_parser.add_argument("--value", required=True, help="requested value")
    set_parser.add_argument(
        "--confirm", action="store_true", help="explicitly confirm the device change"
    )
    set_parser.add_argument(
        "--timeout", type=float, default=DEFAULT_OPERATION_TIMEOUT, help="bounded timeout in seconds"
    )
    set_parser.add_argument("--output", help="write the operation result as JSON")
    set_parser.set_defaults(hardware_command="controls-set")

    snapshot = controls_sub.add_parser("snapshot", help="capture control state to a JSON file")
    snapshot.add_argument("asset", help="asset id or host")
    snapshot.add_argument("--output", required=True, help="destination snapshot path")
    snapshot.set_defaults(hardware_command="controls-snapshot")

    restore = controls_sub.add_parser(
        "restore", help="restore a snapshot (requires --confirm)"
    )
    restore.add_argument("asset", help="asset id or host")
    restore.add_argument("--snapshot", required=True, help="snapshot JSON file to restore")
    restore.add_argument(
        "--confirm", action="store_true", help="explicitly confirm the device changes"
    )
    restore.add_argument(
        "--timeout", type=float, default=DEFAULT_OPERATION_TIMEOUT, help="bounded timeout in seconds"
    )
    restore.add_argument("--output", help="write the per-control results as JSON")
    restore.set_defaults(hardware_command="controls-restore")

    ptz = camera_subparsers.add_parser("ptz", help="bounded PTZ status, presets, movement and stop")
    ptz_sub = ptz.add_subparsers(dest="ptz_command", required=True)

    status = ptz_sub.add_parser("status", help="read PTZ position")
    status.add_argument("asset", help="asset id or host")
    status.add_argument("--output", help="write the status as JSON")
    status.set_defaults(hardware_command="ptz-status")

    presets = ptz_sub.add_parser("presets", help="list stored PTZ presets")
    presets.add_argument("asset", help="asset id or host")
    presets.add_argument("--output", help="write the preset list as JSON")
    presets.set_defaults(hardware_command="ptz-presets")

    move = ptz_sub.add_parser("move", help="bounded PTZ move (requires --confirm)")
    move.add_argument("asset", help="asset id or host")
    move.add_argument("--direction", required=True, choices=_DIRECTION_CHOICES)
    move.add_argument("--duration", default="1s", help="bounded duration, e.g. 1s or 500ms")
    move.add_argument("--speed", type=float, default=0.5, help="normalized speed (0, 1]")
    move.add_argument(
        "--confirm", action="store_true", help="explicitly confirm the camera movement"
    )
    move.add_argument("--output", help="write the operation result as JSON")
    move.set_defaults(hardware_command="ptz-move")

    stop = ptz_sub.add_parser("stop", help="stop PTZ movement")
    stop.add_argument("asset", help="asset id or host")
    stop.add_argument("--output", help="write the operation result as JSON")
    stop.set_defaults(hardware_command="ptz-stop")

    # Every leaf accepts a scope file.  State-changing commands fail closed
    # without one; read-only commands run unscoped with an explicit note.
    for leaf in (
        capabilities,
        read,
        set_parser,
        snapshot,
        restore,
        status,
        presets,
        move,
        stop,
    ):
        leaf.add_argument(
            "--scope",
            metavar="FILE",
            help=(
                "scope YAML authorizing the asset and action class "
                "(required for state-changing operations)"
            ),
        )


def parse_duration(text: str) -> float:
    """Parse ``1s``, ``500ms``, ``2`` or ``1.5s`` into seconds."""
    raw = (text or "").strip().lower()
    try:
        if raw.endswith("ms"):
            seconds = float(raw[:-2]) / 1000.0
        elif raw.endswith("s"):
            seconds = float(raw[:-1])
        else:
            seconds = float(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid duration: {text!r}") from exc
    if not 0 < seconds <= 30:
        raise argparse.ArgumentTypeError("duration must be within (0, 30] seconds")
    return seconds


# --------------------------------------------------------------------- dispatch


def cmd_camera_hardware(console: Console, args: argparse.Namespace) -> int:
    """Dispatch one ``camera`` hardware subcommand."""
    command = getattr(args, "hardware_command", None)
    if command in ("controls-set", "controls-restore") and not getattr(args, "confirm", False):
        console.print(
            f"refusing to change hardware without --confirm ({command})",
            style="red",
            markup=False,
        )
        return 2
    if command == "ptz-move" and not getattr(args, "confirm", False):
        console.print("refusing to move the camera without --confirm", style="red", markup=False)
        return 2
    handlers = {
        "capabilities": _cmd_capabilities,
        "controls-read": _cmd_controls_read,
        "controls-set": _cmd_controls_set,
        "controls-snapshot": _cmd_controls_snapshot,
        "controls-restore": _cmd_controls_restore,
        "ptz-status": _cmd_ptz_status,
        "ptz-presets": _cmd_ptz_presets,
        "ptz-move": _cmd_ptz_move,
        "ptz-stop": _cmd_ptz_stop,
    }
    handler = handlers.get(command)  # type: ignore[arg-type]
    if handler is None:
        console.print(
            "[red]camera hardware subcommand required: capabilities | controls | ptz[/red]"
        )
        return 2
    try:
        return handler(console, args)
    except (HardwareError, PtzError, ValueError, OSError) as exc:
        console.print("camera hardware error:", style="red", markup=False)
        console.print(str(exc), style="red", markup=False)
        return 1


def _manager_from_args(args: argparse.Namespace) -> CameraHardwareManager:
    manager = getattr(args, "hardware_manager", None)
    if isinstance(manager, CameraHardwareManager):
        return manager
    policy = None
    scope_path = getattr(args, "scope", None)
    if scope_path:
        from kamkatz.scope import ScopePolicy, load_scope

        policy = ScopePolicy(load_scope(scope_path))
    return CameraHardwareManager(
        asset_id=getattr(args, "asset", "") or "camera",
        policy=policy,
        operator=getattr(args, "operator", "") or "",
    )


async def _discover(manager: CameraHardwareManager) -> list[Any]:
    return await manager.discover()


def _ptz_controller(manager: CameraHardwareManager, args: argparse.Namespace) -> PtzController:
    return PtzController(
        manager,
        stop_verified=bool(getattr(args, "stop_verified", False)),
    )


# --------------------------------------------------------------------- handlers


def _cmd_capabilities(console: Console, args: argparse.Namespace) -> int:
    manager = _manager_from_args(args)
    capabilities = asyncio.run(_discover(manager))
    if not capabilities:
        console.print(
            f"no hardware capabilities discovered for {args.asset}", style="yellow", markup=False
        )
        return 1
    table = Table(title=Text(f"Hardware capabilities: {args.asset}"), title_justify="left")
    for column in ("control", "category", "status", "read", "write", "provider", "range"):
        table.add_column(column, overflow="fold")
    for capability in capabilities:
        table.add_row(
            Text(capability.capability_id),
            Text(capability.category.value),
            Text(capability.discovery_status.value),
            Text("yes" if capability.readable else "no"),
            Text("yes" if capability.writable else "no"),
            Text(capability.provider or "-"),
            Text(capability.value_range.describe() if capability.value_range else "-"),
        )
    console.print(table)
    if getattr(args, "output", None):
        _write_json(args.output, [capability.to_dict() for capability in capabilities])
        console.print(f"inventory written to {args.output}", markup=False)
    return 0


def _cmd_controls_read(console: Console, args: argparse.Namespace) -> int:
    manager = _manager_from_args(args)
    asyncio.run(_discover(manager))
    states = asyncio.run(manager.read())
    if not states:
        console.print(f"no readable controls for {args.asset}", style="yellow", markup=False)
        return 1
    table = Table(title=Text(f"Control state: {args.asset}"), title_justify="left")
    for column in ("control", "readable", "value", "source"):
        table.add_column(column, overflow="fold")
    for capability_id, state in sorted(states.items()):
        table.add_row(
            Text(capability_id),
            Text("yes" if state.readable else "no"),
            Text(_format_value(state.value)),
            Text(state.source or "-"),
        )
    console.print(table)
    if getattr(args, "output", None):
        _write_json(
            args.output,
            {capability_id: state.to_dict() for capability_id, state in sorted(states.items())},
        )
        console.print(f"state written to {args.output}", markup=False)
    return 0


def _cmd_controls_set(console: Console, args: argparse.Namespace) -> int:
    manager = _manager_from_args(args)
    asyncio.run(_discover(manager))
    result = asyncio.run(
        manager.set(
            args.control,
            args.value,
            confirm=True,
            timeout=args.timeout,
            reason="operator control change",
        )
    )
    _print_result(console, result)
    if getattr(args, "output", None):
        _write_json(args.output, result.to_dict())
    return 0 if result.ok else 1


def _cmd_controls_snapshot(console: Console, args: argparse.Namespace) -> int:
    manager = _manager_from_args(args)
    asyncio.run(_discover(manager))
    snapshot: StateSnapshot = asyncio.run(manager.snapshot())
    path = save_snapshot(snapshot, args.output)
    console.print(f"snapshot written to {path} ({len(snapshot.values)} controls)", markup=False)
    return 0


def _cmd_controls_restore(console: Console, args: argparse.Namespace) -> int:
    manager = _manager_from_args(args)
    asyncio.run(_discover(manager))
    snapshot = load_snapshot(args.snapshot)
    results = asyncio.run(manager.restore(snapshot, confirm=True, timeout=args.timeout))
    for result in results:
        _print_result(console, result)
    if getattr(args, "output", None):
        _write_json(args.output, [result.to_dict() for result in results])
    return 0 if all(result.ok for result in results) else 1


def _cmd_ptz_status(console: Console, args: argparse.Namespace) -> int:
    manager = _manager_from_args(args)
    asyncio.run(_discover(manager))
    status = asyncio.run(_ptz_controller(manager, args).status())
    console.print(Text(f"PTZ status: {args.asset}"))
    for label, value in status.to_dict().items():
        console.print(f"  {label}: {value}", markup=False)
    if getattr(args, "output", None):
        _write_json(args.output, status.to_dict())
    return 0


def _cmd_ptz_presets(console: Console, args: argparse.Namespace) -> int:
    manager = _manager_from_args(args)
    asyncio.run(_discover(manager))
    presets = asyncio.run(_ptz_controller(manager, args).presets())
    if not presets:
        console.print("no PTZ presets reported", style="yellow", markup=False)
        return 1
    for preset in presets:
        console.print(f"{preset.token}  {preset.name}".rstrip(), markup=False)
    if getattr(args, "output", None):
        _write_json(args.output, [preset.to_dict() for preset in presets])
    return 0


def _cmd_ptz_move(console: Console, args: argparse.Namespace) -> int:
    manager = _manager_from_args(args)
    asyncio.run(_discover(manager))
    move = PtzMove(
        direction=PtzDirection(args.direction),
        speed=args.speed,
        duration_seconds=parse_duration(args.duration),
    )
    result = asyncio.run(
        _ptz_controller(manager, args).move(move, confirm=True)
    )
    _print_result(console, result)
    if getattr(args, "output", None):
        _write_json(args.output, result.to_dict())
    return 0 if result.ok else 1


def _cmd_ptz_stop(console: Console, args: argparse.Namespace) -> int:
    manager = _manager_from_args(args)
    asyncio.run(_discover(manager))
    result = asyncio.run(_ptz_controller(manager, args).stop())
    _print_result(console, result)
    if getattr(args, "output", None):
        _write_json(args.output, result.to_dict())
    return 0 if result.ok else 1


# --------------------------------------------------------------------- helpers


def _print_result(console: Console, result: OperationResult) -> None:
    style = "green" if result.ok else "red"
    console.print(
        f"{result.capability_id}: {result.outcome.value} "
        f"({result.provider or 'unknown provider'})",
        style=style,
        markup=False,
    )
    if result.reason:
        console.print(f"  {result.reason}", markup=False)
    if result.readback is not None:
        console.print(f"  readback: {_format_value(result.readback)}", markup=False)
    if result.audit_id:
        console.print(f"  audit: {result.audit_id}", markup=False)


def _format_value(value: Any) -> str:
    if value is None:
        return "-"
    if isinstance(value, str):
        return value
    try:
        return json.dumps(value, sort_keys=True, default=str)
    except (TypeError, ValueError):
        return str(value)


def _write_json(path: str, payload: Any) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(payload, indent=2, sort_keys=True, default=str) + "\n",
        encoding="utf-8",
    )
