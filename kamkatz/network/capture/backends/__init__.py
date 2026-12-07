"""Capture adapters behind one protocol.

``dumpcap`` is the supported live backend, ``imported-file`` handles offline
captures without privileges, and ``libpcap`` is probed but not implemented in
this build.
"""

from __future__ import annotations

from .base import (
    BackendProbe,
    BackendStartResult,
    BackendStatus,
    BackendStopResult,
    CaptureBackend,
)
from .dumpcap import DumpcapBackend, parse_rotation_segments
from .imported import ImportedCapture, ImportedFileBackend
from .libpcap import LibpcapBackend

__all__ = [
    "BackendProbe",
    "BackendStartResult",
    "BackendStatus",
    "BackendStopResult",
    "CaptureBackend",
    "DumpcapBackend",
    "ImportedCapture",
    "ImportedFileBackend",
    "LibpcapBackend",
    "parse_rotation_segments",
]
