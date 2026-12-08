"""Provider-neutral vulnerability intelligence interfaces and registry.

Every source - local Exploit-DB, NVD, CISA KEV, and later EPSS/OSV/GitHub
advisories - implements the same three operations::

    health()        -> ProviderHealth      # what state is this source in?
    search(query)   -> [VulnerabilityRecord]
    sync(options)   -> SyncResult          # refresh the local cache

The :class:`ProviderRegistry` fans a query out across providers while keeping
one rule absolute: **a failing provider never blocks the others**.  Each
provider is called inside its own guard; an exception becomes a
:class:`ProviderIssue` in the :class:`SearchOutcome` and the remaining
providers - in particular the local ones - still run.

Nothing here performs network I/O itself.  Providers own that decision and
report it through :attr:`ProviderHealth.data_mode`.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from .records import VulnerabilityRecord, dedupe_records


def utc_now() -> str:
    """Current UTC time as an ISO-8601 string with a ``Z`` suffix."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class ProviderCapability(str, Enum):
    """What a provider can do."""

    SEARCH = "search"
    SYNC = "sync"
    LOCAL = "local"
    NETWORK = "network"
    OFFLINE_CACHE = "offline-cache"


class DataMode(str, Enum):
    """Where a provider's answers come from right now."""

    LOCAL = "local"           # local database/tool, no network
    NETWORK = "network"       # live network source
    CACHE = "cache"           # answering from the offline cache
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class ProviderHealth:
    """Uniform health snapshot for one provider.

    ``stale`` is only meaningful when ``source_timestamp`` is set; a provider
    that has never synced reports ``stale=True`` and a problem explaining it.
    """

    name: str
    available: bool
    data_mode: str = DataMode.UNAVAILABLE.value
    source_timestamp: str | None = None
    content_hash: str = ""
    stale: bool = False
    detail: str = ""
    capabilities: tuple[str, ...] = ()
    problems: tuple[str, ...] = ()

    @property
    def usable(self) -> bool:
        """Available now, from a local source or a non-empty cache."""
        return self.available and self.data_mode != DataMode.UNAVAILABLE.value

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "available": self.available,
            "usable": self.usable,
            "data_mode": self.data_mode,
            "source_timestamp": self.source_timestamp,
            "content_hash": self.content_hash,
            "stale": self.stale,
            "detail": self.detail,
            "capabilities": list(self.capabilities),
            "problems": list(self.problems),
        }


@dataclass(frozen=True, slots=True)
class VulnerabilityQuery:
    """One provider-neutral search request.

    All fields are optional and combine with AND semantics during local
    matching.  ``cve`` is kept separate because providers such as NVD index by
    CVE id rather than free text.
    """

    text: str = ""
    cve: str = ""
    component: str = ""
    vendor: str = ""
    model: str = ""
    firmware: str = ""
    service: str = ""
    limit: int = 100

    def terms(self) -> list[str]:
        """Non-empty search terms in a stable, de-duplicated order."""
        chunks: list[str] = []
        chunks.extend(self.text.split())
        for value in (self.vendor, self.model, self.firmware, self.component, self.service):
            if value and value.strip():
                chunks.append(value.strip())
        seen: dict[str, None] = {}
        for item in chunks:
            seen.setdefault(item, None)
        return list(seen)

    def describe(self) -> str:
        if self.cve:
            return self.cve.upper()
        return " ".join(self.terms()) or "*"


@dataclass(frozen=True, slots=True)
class SyncOptions:
    """Options for one cache refresh."""

    cves: tuple[str, ...] = ()
    force: bool = False
    max_age_seconds: int | None = None
    extra: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class SyncResult:
    """Outcome of one provider sync."""

    provider: str
    status: str            # ok / unavailable / error / skipped
    fetched: int = 0
    stored: int = 0
    source_timestamp: str | None = None
    content_hash: str = ""
    message: str = ""

    @property
    def ok(self) -> bool:
        return self.status == "ok"

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "status": self.status,
            "ok": self.ok,
            "fetched": self.fetched,
            "stored": self.stored,
            "source_timestamp": self.source_timestamp,
            "content_hash": self.content_hash,
            "message": self.message,
        }


@dataclass(frozen=True, slots=True)
class ProviderIssue:
    """One provider failure, recorded instead of raised to the caller."""

    provider: str
    message: str
    error_type: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider,
            "message": self.message,
            "error_type": self.error_type,
        }


@dataclass(slots=True)
class SearchOutcome:
    """Aggregated search across providers plus every per-provider failure."""

    records: list[VulnerabilityRecord] = field(default_factory=list)
    issues: list[ProviderIssue] = field(default_factory=list)
    providers_searched: list[str] = field(default_factory=list)
    providers_failed: list[str] = field(default_factory=list)

    def by_provider(self, provider: str) -> list[VulnerabilityRecord]:
        return [record for record in self.records if record.provider == provider]

    def to_dict(self) -> dict[str, Any]:
        return {
            "records": [record.to_dict() for record in self.records],
            "issues": [issue.to_dict() for issue in self.issues],
            "providers_searched": list(self.providers_searched),
            "providers_failed": list(self.providers_failed),
        }


@dataclass(frozen=True, slots=True)
class UpdateStatusReport:
    """`update-status`-style health report (a data function, not a CLI)."""

    generated_at: str
    providers: tuple[ProviderHealth, ...]

    @property
    def summary(self) -> dict[str, int]:
        return {
            "total": len(self.providers),
            "available": sum(1 for item in self.providers if item.available),
            "usable": sum(1 for item in self.providers if item.usable),
            "stale": sum(1 for item in self.providers if item.stale),
            "unavailable": sum(1 for item in self.providers if not item.available),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "summary": self.summary,
            "providers": [item.to_dict() for item in self.providers],
        }


@runtime_checkable
class VulnerabilityProvider(Protocol):
    """The one contract every vulnerability source implements."""

    name: str

    def health(self) -> ProviderHealth: ...

    def search(self, query: VulnerabilityQuery) -> list[VulnerabilityRecord]: ...

    def sync(self, options: SyncOptions) -> SyncResult: ...


class ProviderRegistry:
    """Ordered collection of providers with guarded fan-out."""

    def __init__(self) -> None:
        self._providers: dict[str, VulnerabilityProvider] = {}

    # -- registration --------------------------------------------------------
    def register(self, provider: VulnerabilityProvider) -> None:
        name = str(getattr(provider, "name", "") or "").strip()
        if not name:
            raise ValueError("provider has no name")
        if name in self._providers:
            raise ValueError(f"provider {name!r} is already registered")
        self._providers[name] = provider

    def unregister(self, name: str) -> None:
        self._providers.pop(name, None)

    def get(self, name: str) -> VulnerabilityProvider | None:
        return self._providers.get(name)

    def names(self) -> list[str]:
        return list(self._providers)

    def __len__(self) -> int:
        return len(self._providers)

    def __iter__(self):
        return iter(self._providers.values())

    # -- ordering ------------------------------------------------------------
    def _ordered(self, names: Sequence[str] | None = None) -> list[VulnerabilityProvider]:
        selected = (
            [self._providers[name] for name in names if name in self._providers]
            if names is not None
            else list(self._providers.values())
        )
        # Local-first: a slow or broken network provider must never delay or
        # suppress a local answer.
        return sorted(selected, key=lambda provider: 0 if getattr(provider, "local_first", False) else 1)

    # -- health --------------------------------------------------------------
    def health(self) -> list[ProviderHealth]:
        """Health of every provider; a provider that raises reports unavailable."""
        out: list[ProviderHealth] = []
        for provider in self._providers.values():
            try:
                out.append(provider.health())
            except Exception as exc:  # health must never take the registry down
                out.append(
                    ProviderHealth(
                        name=getattr(provider, "name", "unknown"),
                        available=False,
                        detail=f"health check failed: {exc}",
                        problems=(f"health check raised {type(exc).__name__}: {exc}",),
                    )
                )
        return out

    def update_status(self) -> UpdateStatusReport:
        """Build the `update-status` report from every provider's health."""
        return UpdateStatusReport(generated_at=utc_now(), providers=tuple(self.health()))

    # -- search --------------------------------------------------------------
    def search(
        self, query: VulnerabilityQuery, *, names: Sequence[str] | None = None
    ) -> SearchOutcome:
        """Search every selected provider, isolating failures."""
        outcome = SearchOutcome()
        collected: list[VulnerabilityRecord] = []
        for provider in self._ordered(names):
            name = getattr(provider, "name", "unknown")
            outcome.providers_searched.append(name)
            try:
                results = provider.search(query)
            except Exception as exc:
                outcome.issues.append(
                    ProviderIssue(
                        provider=name,
                        message=f"{type(exc).__name__}: {exc}",
                        error_type=type(exc).__name__,
                    )
                )
                outcome.providers_failed.append(name)
                continue
            collected.extend(results or [])
        outcome.records = dedupe_records(collected)
        return outcome

    # -- sync ----------------------------------------------------------------
    def sync(
        self, name: str, options: SyncOptions | None = None
    ) -> SyncResult:
        """Sync one provider, converting failures into an error result."""
        provider = self._providers.get(name)
        if provider is None:
            return SyncResult(provider=name, status="unavailable", message="provider not registered")
        try:
            return provider.sync(options or SyncOptions())
        except Exception as exc:
            return SyncResult(
                provider=name,
                status="error",
                message=f"{type(exc).__name__}: {exc}",
            )

    def sync_all(self, options: SyncOptions | None = None) -> list[SyncResult]:
        return [self.sync(name, options) for name in self._providers]


def provider_names(providers: Iterable[VulnerabilityProvider]) -> list[str]:
    """Helper: stable provider names for reports."""
    return [getattr(provider, "name", "unknown") for provider in providers]
