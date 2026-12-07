"""Offline capture import: validate, bound and hash an existing PCAP/PCAPNG.

No capture privileges are required and nothing is executed: the file is
untrusted data whose magic is checked before any parsing, whose size is
bounded before it is read, and whose content is streamed through SHA-256.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ..manifest import hash_capture_file
from ..models import CaptureBackendError, CaptureLimitError, CaptureRequest
from ..pcapng import DEFAULT_MAX_FILE_BYTES, PcapFormatError, detect_format
from .base import BackendProbe, BackendStartResult, BackendStatus, BackendStopResult

__all__ = ["ImportedCapture", "ImportedFileBackend"]


@dataclass(frozen=True, slots=True)
class ImportedCapture:
    """What the import verified about one capture file."""

    path: Path
    format: str
    size_bytes: int
    sha256: str


class ImportedFileBackend:
    """A backend-shaped wrapper around importing one existing capture file."""

    name = "imported-file"
    version = "1.0"

    def __init__(self, *, max_bytes: int = DEFAULT_MAX_FILE_BYTES) -> None:
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
            raise ValueError("max_bytes must be a positive integer")
        self._max_bytes = max_bytes
        self._imported: ImportedCapture | None = None

    @property
    def max_bytes(self) -> int:
        return self._max_bytes

    @property
    def imported(self) -> ImportedCapture | None:
        return self._imported

    def probe(self) -> BackendProbe:
        return BackendProbe(
            available=True,
            reason="offline import needs no capture privileges",
            version=self.version,
        )

    def start(self, request: CaptureRequest) -> BackendStartResult:
        path = Path(request.output_path)
        if not path.is_file():
            raise CaptureBackendError(f"capture file not found: {path}")
        try:
            size = path.stat().st_size
        except OSError as exc:
            raise CaptureBackendError(f"cannot stat capture file {path}: {exc}") from exc
        if size > self._max_bytes:
            raise CaptureLimitError(
                f"capture file is {size} bytes, over the {self._max_bytes}-byte import limit"
            )
        if size == 0:
            raise CaptureBackendError(f"capture file is empty: {path}")
        try:
            capture_format = detect_format(path)
        except PcapFormatError as exc:
            raise CaptureBackendError(f"invalid capture file: {exc}") from exc
        try:
            digest, hashed_size = hash_capture_file(path)
        except OSError as exc:
            raise CaptureBackendError(f"cannot hash capture file {path}: {exc}") from exc
        self._imported = ImportedCapture(
            path=path, format=capture_format, size_bytes=hashed_size, sha256=digest
        )
        return BackendStartResult(
            started=True,
            output_path=str(path),
            message=f"imported {capture_format} capture ({hashed_size} bytes)",
        )

    def stop(self) -> BackendStopResult:
        return BackendStopResult(stopped=True, message="import is already complete")

    def status(self) -> BackendStatus:
        imported = self._imported
        if imported is None:
            return BackendStatus(running=False, message="no capture imported")
        return BackendStatus(
            running=False,
            output_path=str(imported.path),
            byte_count=imported.size_bytes,
            message=f"imported {imported.format} capture",
        )
