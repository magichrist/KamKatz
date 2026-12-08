"""``dumpcap`` capture adapter.

Every invocation is an argv array - ``shell=True`` and shell-composed command
strings are never used.  The process starts in its own session so a terminal
SIGINT cannot orphan it, and :meth:`DumpcapBackend.stop` always reaps it:
SIGTERM to the process group, bounded wait, SIGKILL, bounded wait.

The environment handed to ``dumpcap`` is an allowlist built by
:func:`kamkatz.network.workers.build_environment`, never the whole inherited
environment.

Counters are only reported when they are real:

* packet/drop counters are parsed from dumpcap's own exit statistics and stay
  ``None`` when dumpcap printed none (never a fabricated zero);
* byte counts are measured from the files on disk;
* buffer metrics are explicitly marked unavailable because dumpcap exposes no
  buffer statistics.
"""

from __future__ import annotations

import math
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

from ...workers import build_environment
from ..models import CaptureBackendError, CaptureRequest
from .base import BackendProbe, BackendStartResult, BackendStatus, BackendStopResult

__all__ = [
    "DumpcapBackend",
    "DumpcapInterface",
    "DumpcapLinkType",
    "ensure_private_output_directory",
    "parse_dumpcap_interfaces",
    "parse_dumpcap_link_types",
    "parse_dumpcap_statistics",
    "parse_rotation_segments",
]

_PROBE_TIMEOUT_SECONDS = 5.0
_DEFAULT_STOP_GRACE_SECONDS = 5.0

#: ``dumpcap -D`` / ``dumpcap -L`` line: ``1. en0 (Ethernet)``.
_LISTING_LINE_RE = re.compile(r"^\s*(\d+)\.\s+(\S+)(?:\s+\((.*)\))?\s*$")
#: ``Packets captured: 42``
_CAPTURED_RE = re.compile(r"Packets captured:\s*(\d+)")
#: ``Packets received/dropped on interface 'en0': 100/2 (2.0%)``
_RECEIVED_DROPPED_RE = re.compile(r"Packets received/dropped on interface .*?:\s*(\d+)/(\d+)")
#: ``Packets dropped: 2``
_DROPPED_RE = re.compile(r"Packets dropped:\s*(\d+)")


@dataclass(frozen=True, slots=True)
class DumpcapInterface:
    """One interface as reported by ``dumpcap -D``."""

    index: int
    name: str
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {"index": self.index, "name": self.name, "description": self.description}


@dataclass(frozen=True, slots=True)
class DumpcapLinkType:
    """One data-link type as reported by ``dumpcap -i <iface> -L``."""

    dlt: int
    name: str

    def to_dict(self) -> dict[str, Any]:
        return {"dlt": self.dlt, "name": self.name}


def parse_rotation_segments(output_path: str | Path) -> tuple[str, ...]:
    """Return rotated segment filenames for ``output_path``, rotation order.

    ``dumpcap`` names ring files ``<stem>_<index>_<timestamp><suffix>``; the
    numeric index is what defines rotation order, so sorting is numeric rather
    than lexical (``_10`` sorts after ``_9``).
    """
    target = Path(output_path)
    directory = target.parent
    if not directory.is_dir():
        return ()
    pattern = re.compile(
        rf"^{re.escape(target.stem)}_(\d+).*{re.escape(target.suffix)}$"
    )
    found: list[tuple[int, str]] = []
    try:
        entries = list(directory.iterdir())
    except OSError:
        return ()
    for entry in entries:
        if not entry.is_file():
            continue
        match = pattern.match(entry.name)
        if match:
            found.append((int(match.group(1)), entry.name))
    return tuple(name for _, name in sorted(found))


def parse_dumpcap_interfaces(text: str) -> tuple[DumpcapInterface, ...]:
    """Parse ``dumpcap -D`` output into interfaces (unparsable lines ignored)."""
    interfaces: list[DumpcapInterface] = []
    for line in text.splitlines():
        match = _LISTING_LINE_RE.match(line)
        if match:
            interfaces.append(
                DumpcapInterface(
                    index=int(match.group(1)),
                    name=match.group(2),
                    description=(match.group(3) or "").strip(),
                )
            )
    return tuple(interfaces)


def parse_dumpcap_link_types(text: str) -> tuple[DumpcapLinkType, ...]:
    """Parse ``dumpcap -i <iface> -L`` output into data-link types."""
    link_types: list[DumpcapLinkType] = []
    for line in text.splitlines():
        match = _LISTING_LINE_RE.match(line)
        if match:
            link_types.append(
                DumpcapLinkType(dlt=int(match.group(1)), name=(match.group(3) or match.group(2)).strip())
            )
    return tuple(link_types)


def parse_dumpcap_statistics(text: str) -> tuple[int | None, int | None]:
    """Return ``(packets_captured, packets_dropped)`` from dumpcap's output.

    Anything dumpcap did not print stays ``None`` - the caller must present it
    as unavailable rather than as zero.
    """
    packets: int | None = None
    dropped: int | None = None
    for line in text.splitlines():
        match = _CAPTURED_RE.search(line)
        if match:
            packets = int(match.group(1))
            continue
        match = _RECEIVED_DROPPED_RE.search(line)
        if match:
            received, lost = int(match.group(1)), int(match.group(2))
            if packets is None:
                packets = received
            dropped = lost
            continue
        match = _DROPPED_RE.search(line)
        if match:
            dropped = int(match.group(1))
    return packets, dropped


def ensure_private_output_directory(path: str | Path) -> Path:
    """Create/validate a ``0700`` capture directory; refuse files and symlinks.

    Capture files can contain video, audio and credentials, so a capture never
    writes into a world- or group-accessible location that it could avoid.
    """
    target = Path(path)
    if target.is_symlink() or (target.exists() and not target.is_dir()):
        raise CaptureBackendError(f"capture output path is not a plain directory: {target}")
    try:
        target.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError as exc:
        raise CaptureBackendError(f"cannot create capture directory {target}: {exc}") from exc
    if os.name == "posix":
        try:
            os.chmod(target, 0o700)
        except OSError as exc:
            raise CaptureBackendError(
                f"cannot restrict capture directory {target} to 0700: {exc}"
            ) from exc
    return target


def _kilobytes(value: int) -> int:
    """Convert bytes to dumpcap's kilobyte arguments, rounded up."""
    return max(1, math.ceil(value / 1024))


def _mebibytes(value: int) -> int:
    """Convert bytes to dumpcap's ``-B`` megabyte argument, rounded up."""
    return max(1, math.ceil(value / (1024 * 1024)))


class DumpcapBackend:
    """Live capture through the ``dumpcap`` executable."""

    name = "dumpcap"

    def __init__(
        self,
        executable: str | None = None,
        *,
        probe_timeout: float = _PROBE_TIMEOUT_SECONDS,
        stop_grace_seconds: float = _DEFAULT_STOP_GRACE_SECONDS,
    ) -> None:
        if probe_timeout <= 0 or stop_grace_seconds <= 0:
            raise ValueError("timeouts must be positive")
        self._executable = executable
        self._probe_timeout = probe_timeout
        self._stop_grace = stop_grace_seconds
        self._version = ""
        self._process: subprocess.Popen[bytes] | None = None
        self._request: CaptureRequest | None = None
        self._command: tuple[str, ...] = ()
        self._stderr: BinaryIO | None = None
        self._packet_count: int | None = None
        self._dropped_packets: int | None = None
        self._started_new_session = False

    # ------------------------------------------------------------------ probe
    @property
    def version(self) -> str:
        return self._version

    @property
    def command(self) -> tuple[str, ...]:
        """The exact argv of the last start, for evidence."""
        return self._command

    def executable(self) -> str | None:
        if self._executable:
            return self._executable
        return shutil.which("dumpcap")

    def _require_executable(self) -> str:
        exe = self.executable()
        if exe is None:
            raise CaptureBackendError("dumpcap not found on PATH")
        return exe

    def _run_listing(self, argv: list[str]) -> str:
        try:
            completed = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                timeout=self._probe_timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise CaptureBackendError(
                f"cannot execute dumpcap: {type(exc).__name__}"
            ) from exc
        if completed.returncode != 0:
            detail = (completed.stderr or completed.stdout or "").strip()
            raise CaptureBackendError(
                f"dumpcap {' '.join(argv[1:])} exited with {completed.returncode}: "
                f"{detail or 'no diagnostics'}"
            )
        return completed.stdout or ""

    def list_interfaces(self) -> tuple[DumpcapInterface, ...]:
        """Discover interfaces dumpcap itself can open (``dumpcap -D``)."""
        return parse_dumpcap_interfaces(self._run_listing([self._require_executable(), "-D"]))

    def link_types(self, interface: str) -> tuple[DumpcapLinkType, ...]:
        """Discover the link-layer types offered for ``interface``."""
        if not interface:
            raise CaptureBackendError("interface is required for link-type discovery")
        return parse_dumpcap_link_types(
            self._run_listing([self._require_executable(), "-i", interface, "-L"])
        )

    def probe(self) -> BackendProbe:
        exe = self.executable()
        if exe is None:
            return BackendProbe(available=False, reason="dumpcap not found on PATH")
        try:
            completed = subprocess.run(
                [exe, "--version"],
                capture_output=True,
                text=True,
                timeout=self._probe_timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            return BackendProbe(
                available=False,
                reason=f"cannot execute dumpcap: {type(exc).__name__}",
                executable=exe,
            )
        output = (completed.stdout or completed.stderr or "").strip()
        first_line = output.splitlines()[0] if output else ""
        self._version = first_line
        if completed.returncode != 0:
            return BackendProbe(
                available=False,
                reason=f"dumpcap --version exited with {completed.returncode}",
                version=first_line,
                executable=exe,
            )
        return BackendProbe(
            available=True,
            reason="dumpcap is available",
            version=first_line,
            executable=exe,
        )

    def permission_diagnostics(self) -> str:
        """Explain why a capture might be refused for lack of privileges.

        Never elevates anything: this is a read-only hint for the operator.
        """
        if os.name != "posix" or not hasattr(os, "geteuid"):
            return "capture privileges cannot be inspected on this platform"
        if os.geteuid() == 0:
            return "running as root (uid 0): live capture is permitted"
        exe = self.executable()
        setuid = False
        if exe is not None:
            with suppress(OSError):
                setuid = bool(os.stat(exe).st_mode & stat.S_ISUID)
        if setuid:
            return f"{exe} is setuid: capture may work without root"
        return (
            "live capture normally requires root, a setuid dumpcap or BPF device "
            "permissions; KAMKATZ never elevates privileges"
        )

    # ------------------------------------------------------------------ argv
    def build_argv(self, request: CaptureRequest) -> list[str]:
        """The exact argv for one capture; the filter is a single element."""
        exe = self._require_executable()
        interface = request.source.interface_name
        if not interface:
            raise CaptureBackendError("dumpcap capture requires a resolved interface name")
        limits = request.limits
        if limits.ring_enabled and (limits.ring_files or 0) < 2:
            # dumpcap's ring buffer needs at least two files to rotate.
            raise CaptureBackendError("ring buffering requires at least two files")
        argv = [
            exe,
            "-i",
            interface,
            "-w",
            str(request.output_path),
            "-s",
            str(limits.snaplen),
            "-f",
            request.filter.expression,
        ]
        if limits.buffer_bytes is not None:
            argv += ["-B", str(_mebibytes(limits.buffer_bytes))]
        if limits.duration_seconds is not None:
            argv += ["-a", f"duration:{max(1, math.ceil(limits.duration_seconds))}"]
        if limits.max_bytes is not None:
            argv += ["-a", f"filesize:{_kilobytes(limits.max_bytes)}"]
        if limits.max_packets is not None:
            argv += ["-a", f"packets:{limits.max_packets}"]
        if limits.ring_enabled:
            argv += ["-b", f"filesize:{_kilobytes(limits.ring_max_bytes or 1)}"]
            argv += ["-b", f"files:{limits.ring_files}"]
        return argv

    def check_disk_space(self, request: CaptureRequest) -> int:
        """Refuse to start when the output device is below the free threshold."""
        output = Path(request.output_path)
        candidate = output
        while not candidate.exists() and candidate != candidate.parent:
            candidate = candidate.parent
        try:
            free = shutil.disk_usage(candidate).free
        except OSError as exc:
            raise CaptureBackendError(f"cannot measure free disk space: {exc}") from exc
        required = request.limits.min_free_bytes
        if free < required:
            raise CaptureBackendError(
                f"insufficient free disk space: {free} bytes available, {required} required"
            )
        return free

    # ------------------------------------------------------------------ lifecycle
    def start(self, request: CaptureRequest) -> BackendStartResult:
        argv = self.build_argv(request)
        output = Path(request.output_path)
        ensure_private_output_directory(output.parent)
        self.check_disk_space(request)
        stderr = tempfile.TemporaryFile()  # noqa: SIM115 - outlives start(), closed by _close_stderr()
        popen_kwargs: dict[str, object] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": stderr,
            "shell": False,
            "env": build_environment(),
        }
        if os.name == "posix":
            popen_kwargs["start_new_session"] = True
        try:
            process = subprocess.Popen(argv, **popen_kwargs)
        except OSError as exc:
            stderr.close()
            raise CaptureBackendError(
                f"cannot start dumpcap: {exc}; {self.permission_diagnostics()}"
            ) from exc
        self._process = process
        self._request = request
        self._command = tuple(argv)
        self._stderr = stderr
        self._started_new_session = bool(popen_kwargs.get("start_new_session"))
        self._packet_count = None
        self._dropped_packets = None
        exit_code = process.poll()
        if exit_code is not None and exit_code != 0:
            diagnostics = self._read_stderr()
            self._process = None
            self._close_stderr()
            raise CaptureBackendError(
                f"dumpcap exited immediately with code {exit_code}: "
                f"{diagnostics or 'no diagnostics'}; {self.permission_diagnostics()}"
            )
        return BackendStartResult(
            started=True,
            output_path=str(output),
            pid=process.pid,
            command=tuple(argv),
            message=f"dumpcap started (pid {process.pid})",
        )

    def _signal(self, sig: int, *, fallback: str) -> None:
        """Signal the whole capture process group, falling back to the leader."""
        process = self._process
        if process is None:
            return
        if os.name == "posix" and self._started_new_session and hasattr(os, "killpg"):
            try:
                os.killpg(os.getpgid(process.pid), sig)
                return
            except (ProcessLookupError, PermissionError, OSError):
                pass
        if fallback == "terminate":
            process.terminate()
        else:
            process.kill()

    def stop(self) -> BackendStopResult:
        process = self._process
        if process is None:
            return BackendStopResult(stopped=True, message="no capture process")
        escalated = False
        try:
            if process.poll() is None:
                self._signal(int(getattr(signal, "SIGTERM", 15)), fallback="terminate")
                try:
                    process.wait(timeout=self._stop_grace)
                except subprocess.TimeoutExpired:
                    escalated = True
                    self._signal(int(getattr(signal, "SIGKILL", 9)), fallback="kill")
                    try:
                        process.wait(timeout=self._stop_grace)
                    except subprocess.TimeoutExpired:
                        return BackendStopResult(
                            stopped=False,
                            escalated=True,
                            message="dumpcap did not exit after SIGKILL",
                        )
            else:
                process.wait()
        finally:
            self._process = None
            diagnostics = self._read_stderr()
            self._close_stderr()
            packets, dropped = parse_dumpcap_statistics(diagnostics)
            self._packet_count = packets
            self._dropped_packets = dropped
        exit_code = process.returncode
        message = "dumpcap stopped"
        if escalated:
            message = "dumpcap stopped after SIGKILL escalation"
        if exit_code not in (None, 0):
            message += f" (exit code {exit_code})"
        if diagnostics:
            message += f": {diagnostics.splitlines()[-1][:200]}"
        return BackendStopResult(
            stopped=True, escalated=escalated, exit_code=exit_code, message=message
        )

    def status(self) -> BackendStatus:
        process = self._process
        running = process is not None and process.poll() is None
        request = self._request
        output = Path(request.output_path) if request is not None else None
        segments = parse_rotation_segments(output) if output is not None else ()
        byte_count: int | None = None
        if output is not None:
            files = [output.parent / name for name in segments] if segments else [output]
            sizes = [item.stat().st_size for item in files if item.is_file()]
            if sizes:
                byte_count = sum(sizes)
        unavailable: list[str] = []
        if self._dropped_packets is None:
            unavailable.append("dropped packet count (dumpcap reported none)")
        if self._packet_count is None:
            unavailable.append("packet count (dumpcap reported none)")
        unavailable.append("buffer metrics (dumpcap exposes no buffer statistics)")
        return BackendStatus(
            running=running,
            output_path=str(output) if output is not None else "",
            pid=process.pid if process is not None else None,
            exit_code=process.returncode if process is not None else None,
            packet_count=self._packet_count,
            byte_count=byte_count,
            dropped_packets=self._dropped_packets,
            rotation_segments=segments,
            message="running" if running else "stopped",
            metrics_note="unavailable: " + "; ".join(unavailable),
        )

    # ------------------------------------------------------------------ helpers
    def _read_stderr(self) -> str:
        handle = self._stderr
        if handle is None:
            return ""
        try:
            handle.seek(0)
            data = handle.read(65536)
        except OSError:
            return ""
        if isinstance(data, bytes):
            return data.decode("utf-8", errors="replace").strip()
        return str(data).strip()

    def _close_stderr(self) -> None:
        handle = self._stderr
        self._stderr = None
        if handle is not None:
            with suppress(OSError):
                handle.close()
