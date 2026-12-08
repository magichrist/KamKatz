"""Backend contract shared by every capture adapter.

A backend wraps one way of producing packets (a subprocess, a Python binding
or a file import).  The domain layer only depends on this protocol and on the
plain dataclasses it returns - never on subprocess output text.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from ..models import CaptureRequest

__all__ = [
    "BackendProbe",
    "BackendStartResult",
    "BackendStatus",
    "BackendStopResult",
    "CaptureBackend",
]


@dataclass(frozen=True, slots=True)
class BackendProbe:
    """Whether a backend can run here, and why not when it cannot."""

    available: bool
    reason: str = ""
    version: str = ""
    executable: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "available": self.available,
            "reason": self.reason,
            "version": self.version,
            "executable": self.executable,
        }


@dataclass(frozen=True, slots=True)
class BackendStartResult:
    """Outcome of starting one capture."""

    started: bool
    output_path: str = ""
    pid: int | None = None
    command: tuple[str, ...] = ()
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "started": self.started,
            "output_path": self.output_path,
            "pid": self.pid,
            "command": list(self.command),
            "message": self.message,
        }


@dataclass(frozen=True, slots=True)
class BackendStatus:
    """Observed backend state; unavailable counters stay ``None``."""

    running: bool
    output_path: str = ""
    pid: int | None = None
    exit_code: int | None = None
    packet_count: int | None = None
    byte_count: int | None = None
    dropped_packets: int | None = None
    rotation_segments: tuple[str, ...] = ()
    message: str = ""
    #: Explicit statement about metrics the backend cannot report; empty when
    #: every requested counter is available.  Never used to imply a clean run.
    metrics_note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "running": self.running,
            "output_path": self.output_path,
            "pid": self.pid,
            "exit_code": self.exit_code,
            "packet_count": self.packet_count,
            "byte_count": self.byte_count,
            "dropped_packets": self.dropped_packets,
            "rotation_segments": list(self.rotation_segments),
            "message": self.message,
            "metrics_note": self.metrics_note,
        }


@dataclass(frozen=True, slots=True)
class BackendStopResult:
    """Outcome of stopping one capture."""

    stopped: bool
    escalated: bool = False
    exit_code: int | None = None
    message: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "stopped": self.stopped,
            "escalated": self.escalated,
            "exit_code": self.exit_code,
            "message": self.message,
        }


@runtime_checkable
class CaptureBackend(Protocol):
    """The minimal surface a capture adapter must implement."""

    name: str
    version: str

    def probe(self) -> BackendProbe:
        """Report availability without starting a capture."""
        ...

    def start(self, request: CaptureRequest) -> BackendStartResult:
        """Begin one capture; raise a CaptureBackendError on failure."""
        ...

    def stop(self) -> BackendStopResult:
        """Stop the capture and always reap the underlying process/handle."""
        ...

    def status(self) -> BackendStatus:
        """Observe the current state, never fabricating counters."""
        ...
