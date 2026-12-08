"""Recorder/VMS provider contract and an in-memory implementation.

Providers are the only place that would talk to a device.  The contract keeps
reads separate from the single state-changing entry point so the inspector can
gate the latter through :class:`~kamkatz.scope.policy.ScopePolicy`.

The bundled :class:`StaticRecorderProvider` performs no I/O: it serves
already-collected inventory (from an earlier authorized discovery) and records
state-change requests so tests and callers can prove what was (not) mutated.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Protocol, runtime_checkable

from .errors import ReadOnlyViolationError
from .inventory import (
    AuthPosture,
    Channel,
    ExposedService,
    ExternalDestination,
    ManagementEndpoint,
    ProductInfo,
    StateChangeResult,
    StorageConfig,
    TlsPosture,
    UpdateLifecycle,
    utc_now,
)

__all__ = ["RecorderProvider", "StaticRecorderProvider"]


@runtime_checkable
class RecorderProvider(Protocol):
    """Read-mostly contract for a recorder, VMS or storage appliance."""

    @property
    def asset_id(self) -> str: ...

    @property
    def host(self) -> str: ...

    def product_info(self) -> ProductInfo: ...

    def management_endpoints(self) -> list[ManagementEndpoint]: ...

    def exposed_services(self) -> list[ExposedService]: ...

    def channels(self) -> list[Channel]: ...

    def storage_config(self) -> StorageConfig | None: ...

    def auth_posture(self) -> AuthPosture: ...

    def tls_posture(self) -> TlsPosture: ...

    def update_lifecycle(self) -> UpdateLifecycle: ...

    def external_destinations(self) -> list[ExternalDestination]: ...

    def apply_state_change(self, action: str, value: Any = None) -> StateChangeResult:
        """Perform one state change - only ever called after policy approval."""
        ...


@dataclass(slots=True)
class StaticRecorderProvider:
    """In-memory :class:`RecorderProvider` with no network access.

    ``writable=False`` models a read-only appliance: any attempt to change
    state raises :class:`ReadOnlyViolationError` rather than pretending to
    succeed.
    """

    _asset_id: str
    _host: str
    _product: ProductInfo
    _endpoints: list[ManagementEndpoint]
    _services: list[ExposedService]
    _channels: list[Channel]
    _storage: StorageConfig | None = None
    _auth: AuthPosture = AuthPosture()
    _tls: TlsPosture = TlsPosture()
    _update: UpdateLifecycle = UpdateLifecycle()
    _destinations: list[ExternalDestination] | None = None
    writable: bool = True
    state_change_handler: Callable[[str, Any], Any] | None = None
    state_changes: list[tuple[str, Any]] = field(default_factory=list, init=False)

    def __post_init__(self) -> None:
        if self._destinations is None:
            self._destinations = []

    @property
    def asset_id(self) -> str:
        return self._asset_id

    @property
    def host(self) -> str:
        return self._host

    def product_info(self) -> ProductInfo:
        return self._product

    def management_endpoints(self) -> list[ManagementEndpoint]:
        return list(self._endpoints)

    def exposed_services(self) -> list[ExposedService]:
        return list(self._services)

    def channels(self) -> list[Channel]:
        return list(self._channels)

    def storage_config(self) -> StorageConfig | None:
        return self._storage

    def auth_posture(self) -> AuthPosture:
        return self._auth

    def tls_posture(self) -> TlsPosture:
        return self._tls

    def update_lifecycle(self) -> UpdateLifecycle:
        return self._update

    def external_destinations(self) -> list[ExternalDestination]:
        return list(self._destinations or ())

    def apply_state_change(self, action: str, value: Any = None) -> StateChangeResult:
        if not self.writable:
            raise ReadOnlyViolationError(
                f"provider {self._asset_id!r} is read-only; refusing {action!r}"
            )
        readback = (
            self.state_change_handler(action, value)
            if self.state_change_handler is not None
            else value
        )
        # Record only changes the handler accepted: a failed attempt is not an
        # applied mutation.
        self.state_changes.append((action, value))
        return StateChangeResult(
            action=action,
            value=value,
            applied=True,
            readback=readback,
            reason="applied by provider",
            evidence=f"static provider recorded {action!r}",
            observed_at=utc_now(),
        )


def build_static_provider(
    *,
    asset_id: str,
    host: str,
    product: ProductInfo,
    endpoints: Iterable[ManagementEndpoint] = (),
    services: Iterable[ExposedService] = (),
    channels: Iterable[Channel] = (),
    storage: StorageConfig | None = None,
    auth: AuthPosture | None = None,
    tls: TlsPosture | None = None,
    update: UpdateLifecycle | None = None,
    destinations: Iterable[ExternalDestination] = (),
    writable: bool = True,
    state_change_handler: Callable[[str, Any], Any] | None = None,
) -> StaticRecorderProvider:
    """Convenience constructor for a static provider."""
    return StaticRecorderProvider(
        _asset_id=asset_id,
        _host=host,
        _product=product,
        _endpoints=list(endpoints),
        _services=list(services),
        _channels=list(channels),
        _storage=storage,
        _auth=auth if auth is not None else AuthPosture(),
        _tls=tls if tls is not None else TlsPosture(),
        _update=update if update is not None else UpdateLifecycle(),
        _destinations=list(destinations),
        writable=writable,
        state_change_handler=state_change_handler,
    )
