"""``libpcap`` adapter candidate.

Availability is honest: the backend is only "available" when a Python pcap
binding actually imports.  This build does not implement live capture over
that binding - :meth:`LibpcapBackend.start` refuses rather than pretending -
so ``dumpcap`` remains the supported live backend.
"""

from __future__ import annotations

import importlib
from types import ModuleType

from ..models import CaptureBackendError, CaptureRequest
from .base import BackendProbe, BackendStartResult, BackendStatus, BackendStopResult

__all__ = ["LibpcapBackend"]


class LibpcapBackend:
    """Python pcap binding adapter, probed but not implemented."""

    name = "libpcap"

    def __init__(self, module_name: str = "pcap") -> None:
        self._module_name = module_name
        self._module: ModuleType | None = None

    @property
    def version(self) -> str:
        module = self._module
        if module is None:
            return ""
        return str(getattr(module, "__version__", "") or "")

    def probe(self) -> BackendProbe:
        try:
            module = importlib.import_module(self._module_name)
        except ImportError:
            return BackendProbe(
                available=False,
                reason=f"python pcap binding {self._module_name!r} is not installed",
            )
        self._module = module
        return BackendProbe(
            available=True,
            reason="python pcap binding is importable",
            version=self.version,
        )

    def start(self, request: CaptureRequest) -> BackendStartResult:
        raise CaptureBackendError(
            "the libpcap backend is not implemented in this build; use the dumpcap backend"
        )

    def stop(self) -> BackendStopResult:
        return BackendStopResult(stopped=True, message="no capture process")

    def status(self) -> BackendStatus:
        return BackendStatus(running=False, message="not running")
