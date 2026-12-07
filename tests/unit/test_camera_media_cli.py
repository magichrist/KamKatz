"""Code-only tests for the camera media argparse integration contract."""

from __future__ import annotations

import argparse
import io
from pathlib import Path

import pytest
from rich.console import Console

from kamkatz.camera.media import (
    CameraStreamManager,
    PlaybackController,
    ProfileConfidence,
    StreamDescriptor,
    StreamProfile,
)
from kamkatz.camera.media import cli as cli_module
from kamkatz.camera.media.backends.vlc import VLCBackend
from kamkatz.camera.media.cli import (
    add_media_commands,
    add_playback_parser,
    cmd_camera_media,
    cmd_playback,
)


class _StubDiscovery:
    def __init__(self, streams: list[StreamDescriptor]) -> None:
        self._streams = streams

    async def discover(self) -> list[StreamDescriptor]:
        return list(self._streams)


def _descriptor() -> StreamDescriptor:
    return StreamDescriptor(
        profile=StreamProfile(
            profile_id="main",
            codec="H264",
            transport="rtsp",
            uri_source="onvif-media1",
            confidence=ProfileConfidence.HIGH,
            is_main_stream=True,
        ),
        uri="rtsp://192.0.2.10:554/live",
    )


def _console() -> tuple[Console, io.StringIO]:
    buffer = io.StringIO()
    return Console(file=buffer, force_terminal=False, width=200), buffer


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers()
    camera = subparsers.add_parser("camera")
    add_media_commands(camera.add_subparsers())
    add_playback_parser(subparsers)
    return parser


def test_media_and_playback_parsers_build() -> None:
    parser = _parser()

    streams = parser.parse_args(["camera", "streams", "asset-1"])
    assert streams.media_command == "streams"
    assert streams.asset == "asset-1"

    view = parser.parse_args(["camera", "view", "asset-1", "--backend", "vlc", "--profile", "sub"])
    assert view.media_command == "view"
    assert view.backend == "vlc"
    assert view.profile == "sub"

    snapshot = parser.parse_args(["camera", "snapshot", "asset-1", "--output", "evidence/camera.jpg"])
    assert snapshot.media_command == "snapshot"
    assert snapshot.output == "evidence/camera.jpg"

    playback = parser.parse_args(["playback", "clip.mp4"])
    assert playback.media_command == "playback"
    assert playback.file == "clip.mp4"


def test_unknown_media_subcommand_returns_usage_error() -> None:
    console, buffer = _console()
    assert cmd_camera_media(console, argparse.Namespace()) == 2
    assert "streams | view | snapshot" in buffer.getvalue()


def test_view_without_discovered_streams_exits_nonzero() -> None:
    console, buffer = _console()
    args = argparse.Namespace(media_command="view", asset="asset-1", backend="auto", profile="main")
    assert cmd_camera_media(console, args) == 1
    text = buffer.getvalue()
    assert "no stream profiles discovered for asset-1" in text
    assert "discovery source" in text


def test_view_with_unavailable_backend_explains_why(monkeypatch: pytest.MonkeyPatch) -> None:
    manager = CameraStreamManager(
        discovery=_StubDiscovery([_descriptor()]),
        controller=PlaybackController([VLCBackend(which=lambda _name: None)]),
    )
    monkeypatch.setattr(cli_module, "_manager_from_args", lambda _args: manager)
    console, buffer = _console()
    args = argparse.Namespace(media_command="view", asset="asset-1", backend="vlc", profile="main")
    assert cmd_camera_media(console, args) == 1
    text = buffer.getvalue()
    assert "cannot start playback" in text
    assert "VLC is not installed" in text


def test_streams_renders_discovered_profiles(monkeypatch: pytest.MonkeyPatch) -> None:
    manager = CameraStreamManager(
        discovery=_StubDiscovery([_descriptor()]),
        controller=PlaybackController([]),
    )
    monkeypatch.setattr(cli_module, "_manager_from_args", lambda _args: manager)
    console, buffer = _console()
    args = argparse.Namespace(media_command="streams", asset="asset-1")
    assert cmd_camera_media(console, args) == 0
    text = buffer.getvalue()
    assert "onvif-media1" in text
    assert "high" in text
    assert "main stream: main" in text


def test_playback_missing_file_exits_nonzero(tmp_path: Path) -> None:
    console, buffer = _console()
    args = argparse.Namespace(media_command="playback", file=str(tmp_path / "missing.mp4"))
    assert cmd_playback(console, args) == 1
    assert "media file not found" in buffer.getvalue()
