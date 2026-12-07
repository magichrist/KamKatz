"""``dumpcap`` capture adapter.

Every invocation is an argv array - ``shell=True`` and shell-composed command
strings are never used.  The process starts in its own session so a terminal
SIGINT cannot orphan it, and :meth:`DumpcapBackend.stop` always reaps it:
SIGTERM, bounded wait, SIGKILL, bounded wait.

Counters the backend cannot report honestly (packet count, drops) stay
``None``; byte counts are measured from the files on disk.
"""

from __future__ import annotations

import math
import os
import re
import shutil
import subprocess
import tempfile
from contextlib import suppress
from pathlib import Path
from typing import BinaryIO

from ..models import CaptureBackendError, CaptureRequest
from .base import BackendProbe, BackendStartResult, BackendStatus, BackendStopResult

__all__ = ["DumpcapBackend", "parse_rotation_segments"]

_PROBE_TIMEOUT_SECONDS = 5.0
_DEFAULT_STOP_GRACE_SECONDS = 5.0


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


def _kilobytes(value: int) -> int:
    """Convert bytes to dumpcap's kilobyte arguments, rounded up."""
    return max(1, math.ceil(value / 1024))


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

    # ------------------------------------------------------------------ argv
    def build_argv(self, request: CaptureRequest) -> list[str]:
        """The exact argv for one capture; the filter is a single element."""
        exe = self.executable()
        if exe is None:
            raise CaptureBackendError("dumpcap not found on PATH")
        interface = request.source.interface_name
        if not interface:
            raise CaptureBackendError("dumpcap capture requires a resolved interface name")
        limits = request.limits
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

    # ------------------------------------------------------------------ lifecycle
    def start(self, request: CaptureRequest) -> BackendStartResult:
        argv = self.build_argv(request)
        output = Path(request.output_path)
        try:
            output.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        except OSError as exc:
            raise CaptureBackendError(f"cannot create capture directory: {exc}") from exc
        stderr = tempfile.TemporaryFile()  # noqa: SIM115 - outlives start(), closed by _close_stderr()
        popen_kwargs: dict[str, object] = {
            "stdin": subprocess.DEVNULL,
            "stdout": subprocess.DEVNULL,
            "stderr": stderr,
            "shell": False,
        }
        if os.name == "posix":
            popen_kwargs["start_new_session"] = True
        try:
            process = subprocess.Popen(argv, **popen_kwargs)
        except OSError as exc:
            stderr.close()
            raise CaptureBackendError(f"cannot start dumpcap: {exc}") from exc
        self._process = process
        self._request = request
        self._command = tuple(argv)
        self._stderr = stderr
        exit_code = process.poll()
        if exit_code is not None and exit_code != 0:
            diagnostics = self._read_stderr()
            self._process = None
            self._close_stderr()
            raise CaptureBackendError(
                f"dumpcap exited immediately with code {exit_code}: "
                f"{diagnostics or 'no diagnostics'}"
            )
        return BackendStartResult(
            started=True,
            output_path=str(output),
            pid=process.pid,
            command=tuple(argv),
            message=f"dumpcap started (pid {process.pid})",
        )

    def stop(self) -> BackendStopResult:
        process = self._process
        if process is None:
            return BackendStopResult(stopped=True, message="no capture process")
        escalated = False
        try:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=self._stop_grace)
                except subprocess.TimeoutExpired:
                    escalated = True
                    process.kill()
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
        return BackendStatus(
            running=running,
            output_path=str(output) if output is not None else "",
            pid=process.pid if process is not None else None,
            exit_code=process.returncode if process is not None else None,
            packet_count=None,
            byte_count=byte_count,
            dropped_packets=None,
            rotation_segments=segments,
            message="running" if running else "stopped",
        )

    # ------------------------------------------------------------------ helpers
    def _read_stderr(self) -> str:
        handle = self._stderr
        if handle is None:
            return ""
        try:
            handle.seek(0)
            data = handle.read(8192)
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
