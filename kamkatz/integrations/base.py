"""Common contract for optional external-tool integrations.

Every integration reports the same six things so the CLI can list and
diagnose them uniformly: ``status``, ``version``, ``capabilities``,
``health``, ``diagnose`` and a human-readable ``missing_tool_report``.

An integration is an optional dependency: a missing tool is a normal state,
not an error.  Implementations must never raise from ``status``/``health``
merely because the tool is absent - they report it.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class IntegrationStatus:
    """Uniform snapshot of one integration's local state.

    ``rpc_endpoint`` only ever carries a URL - never a token, password or any
    other secret.  ``details`` holds short human-readable notes.
    """

    name: str
    available: bool
    version: str | None = None
    location: str | None = None
    source_kind: str | None = None
    rpc_endpoint: str | None = None
    details: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "available": self.available,
            "version": self.version,
            "location": self.location,
            "source_kind": self.source_kind,
            "rpc_endpoint": self.rpc_endpoint,
            "details": list(self.details),
        }


class IntegrationError(RuntimeError):
    """Base error for integration failures."""


class IntegrationUnavailable(IntegrationError):
    """Raised when an operation needs an integration that is not installed."""


class Integration(ABC):
    """Abstract base for one external-tool integration.

    Subclasses implement :meth:`status`, :meth:`version` and
    :meth:`capabilities`; :meth:`health`, :meth:`diagnose` and
    :meth:`missing_tool_report` have safe generic implementations that can be
    overridden when a tool needs deeper checks.
    """

    #: stable identifier used by the CLI and in reports
    name: str = "integration"

    @abstractmethod
    def status(self) -> IntegrationStatus:
        """Return the current local state without raising for a missing tool."""

    @abstractmethod
    def version(self) -> str | None:
        """Return the detected tool version, or ``None`` when unknown."""

    @abstractmethod
    def capabilities(self) -> tuple[str, ...]:
        """Return the capability identifiers this integration currently offers."""

    def health(self) -> dict[str, Any]:
        """Return a JSON-friendly health summary."""
        status = self.status()
        problems = self.diagnose()
        return {
            "name": status.name,
            "available": status.available,
            "healthy": status.available and not problems,
            "problems": problems,
            "capabilities": list(self.capabilities()),
        }

    def diagnose(self) -> list[str]:
        """Return human-readable problems, empty when everything is fine."""
        status = self.status()
        if not status.available:
            return [self.missing_tool_report()]
        problems: list[str] = []
        if status.version is None:
            problems.append(f"{self.name}: version could not be determined")
        return problems

    def missing_tool_report(self) -> str:
        """Explain what is missing and that the rest of KAMKATZ still works."""
        return (
            f"{self.name} was not found on this system. The integration is optional; "
            "every other KAMKATZ feature keeps working without it."
        )

    def require_available(self) -> None:
        """Raise :class:`IntegrationUnavailable` when the tool is missing."""
        if not self.status().available:
            raise IntegrationUnavailable(self.missing_tool_report())
