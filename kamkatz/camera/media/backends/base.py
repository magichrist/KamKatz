"""The async backend contract shared by VLC, embedded and snapshot playback.

The blueprint contract is intentional minimal: probe capability first, open a
stream into a session, read status, stop.  Backends own their child processes
and in-process pipelines; the manager never reaches inside them.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import Protocol, runtime_checkable

from kamkatz.evidence.redaction import Redactor

from ..models import (
    BackendCapabilities,
    BackendKind,
    PlaybackStatus,
    SecretRef,
    StreamDescriptor,
)

__all__ = ["MediaBackend", "redact_argv"]


@runtime_checkable
class MediaBackend(Protocol):
    """One way to play a camera stream.

    Implementations are async because process supervision and HTTP fetches
    are; ``probe`` must never raise for an absent dependency, it reports
    ``available=False`` with an actionable reason instead.
    """

    @property
    def kind(self) -> BackendKind:
        """Which backend this is (never :attr:`BackendKind.AUTO`)."""
        ...

    @property
    def name(self) -> str:
        """Human-readable backend name."""
        ...

    async def probe(self) -> BackendCapabilities:
        """Report availability and capabilities without side effects."""
        ...

    async def open(self, stream: StreamDescriptor, credentials: SecretRef | None = None) -> str:
        """Open ``stream`` and return a new session id."""
        ...

    async def status(self, session_id: str) -> PlaybackStatus:
        """Return the current status of ``session_id``."""
        ...

    async def stop(self, session_id: str) -> None:
        """Stop ``session_id``; must be idempotent and bounded."""
        ...


def redact_argv(argv: Sequence[str], secrets: Iterable[str] = ()) -> list[str]:
    """Redact every argument before it is logged.

    Process arguments are world-readable on most systems, so a backend must
    never put a secret there in the first place; this is defence in depth for
    URIs that a device returned with embedded userinfo.
    """
    redactor = Redactor(secrets)
    return [redactor.redact_text(part) for part in argv]
