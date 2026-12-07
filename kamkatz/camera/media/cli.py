"""argparse integration for camera media commands.

``kamkatz/cli.py`` calls :func:`add_media_commands` and
:func:`add_playback_parser` when it wires the ``camera`` and ``playback``
commands, then dispatches to :func:`cmd_camera_media` and
:func:`cmd_playback`.  Keeping the parsers and handlers here lets the media
core stay independent of the main CLI module.
"""

from __future__ import annotations

import argparse
import asyncio
from pathlib import Path

from rich.console import Console
from rich.table import Table
from rich.text import Text

from .backends.embedded import EmbeddedBackend
from .backends.snapshot import SnapshotBackend
from .backends.vlc import VLCBackend
from .manager import CameraStreamManager, PlaybackController, default_backends
from .models import (
    BackendKind,
    MediaError,
    PlaybackStatus,
    ProfileConfidence,
    StreamDescriptor,
    StreamProfile,
)

__all__ = [
    "add_media_commands",
    "add_playback_parser",
    "cmd_camera_media",
    "cmd_playback",
]

_BACKEND_CHOICES = tuple(kind.value for kind in BackendKind)
_PROFILE_CHOICES = ("main", "sub", "auto")


def add_media_commands(camera_subparsers: argparse._SubParsersAction) -> None:
    """Register ``streams``, ``view`` and ``snapshot`` under ``camera``."""
    streams = camera_subparsers.add_parser("streams", help="list discovered stream profiles for an asset")
    streams.add_argument("asset", help="asset id or host")
    streams.set_defaults(media_command="streams")

    view = camera_subparsers.add_parser("view", help="open live playback for an asset")
    view.add_argument("asset", help="asset id or host")
    view.add_argument(
        "--backend",
        choices=_BACKEND_CHOICES,
        default=BackendKind.AUTO.value,
        help="playback backend (default: auto)",
    )
    view.add_argument(
        "--profile",
        choices=_PROFILE_CHOICES,
        default="main",
        help="stream profile to negotiate (default: main)",
    )
    view.set_defaults(media_command="view")

    snapshot = camera_subparsers.add_parser("snapshot", help="capture a JPEG snapshot from an asset")
    snapshot.add_argument("asset", help="asset id or host")
    snapshot.add_argument("--output", required=True, help="destination JPEG path")
    snapshot.set_defaults(media_command="snapshot")


def add_playback_parser(subparsers: argparse._SubParsersAction) -> argparse.ArgumentParser:
    """Register ``playback <file>`` and return its parser."""
    parser = subparsers.add_parser(
        "playback", help="play a recorded media file through the available backend"
    )
    parser.add_argument("file", help="media file to play")
    parser.set_defaults(media_command="playback")
    return parser


def cmd_camera_media(console: Console, args: argparse.Namespace) -> int:
    """Dispatch one ``camera`` media subcommand."""
    command = getattr(args, "media_command", None)
    if command == "streams":
        return _cmd_streams(console, args)
    if command == "view":
        return _cmd_view(console, args)
    if command == "snapshot":
        return _cmd_snapshot(console, args)
    console.print("[red]camera media subcommand required: streams | view | snapshot[/red]")
    return 2


def cmd_playback(console: Console, args: argparse.Namespace) -> int:
    """Play a local media file through VLC or the embedded backend."""
    path = Path(args.file)
    if not path.is_file():
        console.print(f"media file not found: {path}", style="red", markup=False)
        return 1
    descriptor = StreamDescriptor(
        profile=StreamProfile(
            profile_id="operator-file",
            name=path.name,
            transport="file",
            uri_source="operator-file",
            confidence=ProfileConfidence.HIGH,
            is_main_stream=True,
        ),
        uri=str(path),
    )
    controller = PlaybackController([VLCBackend(), EmbeddedBackend()])
    try:
        status = asyncio.run(controller.open(descriptor))
    except MediaError as exc:
        console.print("cannot start playback:", style="red", markup=False)
        console.print(str(exc), style="red", markup=False)
        return 1
    _print_status(console, status)
    return 0


# --------------------------------------------------------------------- helpers
def _manager_from_args(args: argparse.Namespace) -> CameraStreamManager:
    """Build the manager for one invocation.

    The main CLI (wired later) may attach a fully configured ``media_manager``;
    otherwise a manager with no discovery source is returned, which lets the
    commands explain what is missing instead of guessing.
    """
    manager = getattr(args, "media_manager", None)
    if isinstance(manager, CameraStreamManager):
        return manager
    return CameraStreamManager(controller=PlaybackController(default_backends()))


def _cmd_streams(console: Console, args: argparse.Namespace) -> int:
    manager = _manager_from_args(args)
    streams = asyncio.run(manager.discover())
    if not streams:
        _print_no_streams(console, args.asset)
        return 1
    table = Table(title=Text(f"Stream profiles: {args.asset}"), title_justify="left")
    for column in ("profile", "codec", "resolution", "transport", "source", "confidence", "uri"):
        table.add_column(column, overflow="fold")
    for stream in streams:
        table.add_row(
            Text(stream.profile.profile_id),
            Text(stream.profile.codec or "-"),
            Text(stream.profile.resolution or "-"),
            Text(stream.profile.transport or "-"),
            Text(stream.profile.uri_source),
            Text(stream.profile.confidence.value),
            Text(stream.display_uri),
        )
    console.print(table)
    main_id = next((s.profile.profile_id for s in streams if s.profile.is_main_stream), "none")
    console.print(Text(f"main stream: {main_id}", style="dim"))
    return 0


def _cmd_view(console: Console, args: argparse.Namespace) -> int:
    manager = _manager_from_args(args)
    streams = asyncio.run(manager.discover())
    if not streams:
        _print_no_streams(console, args.asset)
        return 1
    try:
        status = asyncio.run(
            manager.view(
                streams,
                profile=args.profile,
                backend=BackendKind(args.backend),
                asset=args.asset,
            )
        )
    except MediaError as exc:
        console.print("cannot start playback:", style="red", markup=False)
        console.print(str(exc), style="red", markup=False)
        return 1
    _print_status(console, status)
    return 0


def _cmd_snapshot(console: Console, args: argparse.Namespace) -> int:
    manager = _manager_from_args(args)
    streams = asyncio.run(manager.discover())
    if not streams:
        _print_no_streams(console, args.asset)
        return 1
    snapshot = next(
        (
            stream
            for stream in streams
            if stream.profile.codec.upper() == "JPEG" or stream.uri.startswith(("http://", "https://"))
        ),
        None,
    )
    if snapshot is None:
        console.print(
            f"no snapshot endpoint was discovered for {args.asset}",
            style="red",
            markup=False,
        )
        return 1
    backend = SnapshotBackend()
    try:
        path = asyncio.run(backend.capture(snapshot, snapshot.secret_ref, args.output))
    except MediaError as exc:
        console.print("snapshot failed:", style="red", markup=False)
        console.print(str(exc), style="red", markup=False)
        return 1
    console.print(f"snapshot written to {path}", markup=False)
    return 0


def _print_no_streams(console: Console, asset: str) -> None:
    console.print(f"no stream profiles discovered for {asset}", style="red", markup=False)
    console.print(
        "[dim]configure an ONVIF/RTSP/snapshot discovery source for this asset, or run a scan first[/dim]"
    )


def _print_status(console: Console, status: PlaybackStatus) -> None:
    console.print(
        f"session {status.session_id} ({status.backend.value}): {status.state.value}",
        markup=False,
    )
    if status.detail:
        console.print(f"  {status.detail}", markup=False)
