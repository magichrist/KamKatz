"""Playback backends: VLC, embedded GStreamer and HTTP snapshots."""

from __future__ import annotations

from .base import MediaBackend, redact_argv
from .embedded import EmbeddedBackend
from .snapshot import SnapshotBackend
from .vlc import VLCBackend, cleanup_all_processes

__all__ = [
    "EmbeddedBackend",
    "MediaBackend",
    "SnapshotBackend",
    "VLCBackend",
    "cleanup_all_processes",
    "redact_argv",
]
