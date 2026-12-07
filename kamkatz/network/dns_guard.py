"""DNS resolution and connection helpers that cannot bypass the policy.

Resolution is a policy-checked lookup (no probe is sent).  *Every* resolved
address is re-authorized against the same :class:`~kamkatz.scope.ScopePolicy`
before it may be used, and a connection is opened to a validated IP while the
TLS SNI / ``server_hostname`` remains the original host.  That prevents a DNS
rebinding answer from turning an authorized hostname into a connection to an
unauthorized address.

The blocking system resolver runs in a worker thread; everything else runs on
the caller's event loop.  A resolver and a connect function can be injected for
deterministic tests, which never touch real DNS or real sockets.
"""

from __future__ import annotations

import asyncio
import inspect
import ipaddress
import socket
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from typing import Any

from kamkatz.scope import ActionClass, canonical_host

from .policy import NetworkPolicy, PolicyDenied, coerce_action_class

Resolver = Callable[[str, int | None], Iterable[str] | Awaitable[Iterable[str]]]
Connector = Callable[..., Awaitable[tuple[Any, Any]]]


@dataclass(frozen=True, slots=True)
class ResolvedTarget:
    """A hostname plus the fully validated IP addresses it resolved to."""

    host: str
    addresses: tuple[str, ...]
    port: int
    protocol: str = "tcp"

    @property
    def primary(self) -> str:
        if not self.addresses:
            raise PolicyDenied("no validated addresses")
        return self.addresses[0]


@dataclass(slots=True)
class GuardedConnection:
    """A connected stream whose destination was authorized at connect time."""

    host: str
    address: str
    port: int
    server_hostname: str | None
    reader: Any
    writer: Any

    async def aclose(self) -> None:
        close = getattr(self.writer, "close", None)
        if callable(close):
            close()
        wait_closed = getattr(self.writer, "wait_closed", None)
        if callable(wait_closed):
            result = wait_closed()
            if inspect.isawaitable(result):
                await result

    async def __aenter__(self) -> GuardedConnection:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()


def _system_resolver(host: str, port: int | None) -> tuple[str, ...]:
    """Blocking ``getaddrinfo`` call, executed via ``asyncio.to_thread``."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses: list[str] = []
    for info in infos:
        sockaddr = info[4]
        candidate = sockaddr[0] if isinstance(sockaddr, (tuple, list)) else str(sockaddr)
        candidate = str(candidate).split("%", 1)[0]
        if candidate not in addresses:
            addresses.append(candidate)
    return tuple(addresses)


async def _resolve_addresses(
    host: str, port: int | None, resolver: Resolver | None
) -> tuple[str, ...]:
    if resolver is None:
        result = await asyncio.to_thread(_system_resolver, host, port)
    else:
        result = resolver(host, port)
        if inspect.isawaitable(result):
            result = await result
    if result is None:
        return ()
    if isinstance(result, str):
        return (result,)
    return tuple(str(item) for item in result)


async def resolve_in_scope(
    host: str,
    policy: NetworkPolicy,
    *,
    port: int,
    action_class: str | ActionClass = ActionClass.SAFE_READ_ONLY,
    protocol: str | None = "tcp",
    resolver: Resolver | None = None,
) -> ResolvedTarget:
    """Resolve ``host`` and validate the complete answer set before returning.

    Scope is checked *before* resolution, then every address in the answer is
    checked against the same policy.  A single out-of-scope address rejects the
    whole answer: partial filtering would leave the caller free to connect to
    whichever address happened to be first.
    """
    if not isinstance(policy, NetworkPolicy):
        raise PolicyDenied("no network policy supplied")
    klass = coerce_action_class(action_class)
    if klass is None:
        raise PolicyDenied("unknown action class")
    try:
        canonical = canonical_host(host)
    except Exception:
        raise PolicyDenied("invalid target host") from None

    pre = policy.authorize(canonical, klass, protocol=protocol, port=port)
    if not pre.allowed:
        raise PolicyDenied(f"resolution denied: {pre.reason}", pre)

    try:
        literal = ipaddress.ip_address(canonical)
    except ValueError:
        literal = None

    if literal is not None:
        addresses: tuple[str, ...] = (canonical,)
    else:
        try:
            addresses = await _resolve_addresses(canonical, port, resolver)
        except Exception:
            raise PolicyDenied("resolution failed") from None
    if not addresses:
        raise PolicyDenied("resolution returned no addresses")

    validated: list[str] = []
    for address in addresses:
        try:
            candidate = canonical_host(address)
            ipaddress.ip_address(candidate)
        except Exception:
            raise PolicyDenied(f"invalid resolved address: {address!r}") from None
        decision = policy.authorize(candidate, klass, protocol=protocol, port=port)
        if not decision.allowed:
            raise PolicyDenied(
                f"resolved address out of scope: {candidate}: {decision.reason}", decision
            )
        if candidate not in validated:
            validated.append(candidate)

    return ResolvedTarget(
        host=canonical,
        addresses=tuple(validated),
        port=int(port),
        protocol=protocol or "tcp",
    )


async def _default_connect(
    host: str,
    port: int,
    *,
    ssl: Any = None,
    server_hostname: str | None = None,
) -> tuple[Any, Any]:
    if server_hostname is None:
        return await asyncio.open_connection(host, port, ssl=ssl)
    return await asyncio.open_connection(host, port, ssl=ssl, server_hostname=server_hostname)


async def connect_validated(
    target: ResolvedTarget,
    policy: NetworkPolicy,
    *,
    action_class: str | ActionClass = ActionClass.SAFE_READ_ONLY,
    ssl_context: Any = None,
    server_hostname: str | None = None,
    timeout: float | None = None,
    connect: Connector | None = None,
) -> GuardedConnection:
    """Open a stream to a validated IP without re-resolving the hostname.

    The IP is authorized again immediately before the connect, the connect runs
    inside the policy guard (budget/rate/concurrency/cancellation), and the TLS
    handshake keeps the original hostname as SNI.  No raw socket is created
    outside this helper.
    """
    if not isinstance(policy, NetworkPolicy):
        raise PolicyDenied("no network policy supplied")
    if not isinstance(target, ResolvedTarget) or not target.addresses:
        raise PolicyDenied("no validated target addresses")
    klass = coerce_action_class(action_class)
    if klass is None:
        raise PolicyDenied("unknown action class")

    address = target.primary
    decision = policy.authorize(address, klass, protocol=target.protocol, port=target.port)
    if not decision.allowed:
        raise PolicyDenied(f"connection target denied: {decision.reason}", decision)

    opener = connect or _default_connect
    effective_timeout = policy.connect_timeout if timeout is None else timeout
    sni = server_hostname if server_hostname is not None else target.host
    kwargs: dict[str, Any] = {"ssl": ssl_context}
    if ssl_context is not None:
        kwargs["server_hostname"] = sni
    else:
        sni = None

    async with policy.guard(
        address, klass, protocol=target.protocol, port=target.port
    ):
        try:
            awaitable = opener(address, target.port, **kwargs)
            if not inspect.isawaitable(awaitable):
                raise TypeError("connect must return an awaitable")
            if effective_timeout is not None and effective_timeout > 0:
                reader, writer = await asyncio.wait_for(awaitable, effective_timeout)
            else:
                reader, writer = await awaitable
        except Exception:
            raise PolicyDenied("connection failed") from None
        return GuardedConnection(
            host=target.host,
            address=address,
            port=target.port,
            server_hostname=sni,
            reader=reader,
            writer=writer,
        )
