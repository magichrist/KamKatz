"""Unit tests for scope-safe DNS resolution and connection helpers.

Resolvers and connect functions are always injected.  Real DNS and real sockets
are monkeypatched to fail, so a regression that tries to touch the network is a
test failure rather than a query.
"""

from __future__ import annotations

import asyncio
import socket
import ssl
from datetime import datetime, timedelta, timezone

import pytest

from kamkatz.network import (
    NetworkPolicy,
    PolicyDenied,
    ResolvedTarget,
    connect_validated,
    resolve_in_scope,
)
from kamkatz.scope import ActionClass, ScopePolicy, parse_scope


def _scope(**overrides: object):
    data = {
        "schema_version": 1,
        "scope_id": "dns-lab",
        "operator": "alice",
        "engagement": "Owned camera lab",
        "authorized": ["192.168.1.0/29", "cam.example.local"],
        "exclusions": [],
        "allowed_interfaces": ["en0"],
        "discovery_methods": ["passive", "tcp-connect"],
        "allowed_action_classes": [
            "passive",
            "safe-read-only",
            "authenticated-read-only",
            "intrusive-state-change",
            "external-network",
        ],
        "allowed_ports": [80, 443],
        "allowed_protocols": ["tcp", "http", "https"],
        "credentials": [],
        "external_services": [],
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
        "max_hosts": 64,
        "max_requests": 20,
        "rate_limit": 1000.0,
        "concurrency": 4,
        "max_response_bytes": 4096,
        "max_duration_seconds": 120.0,
        "approvals": [{"approver": "bob", "decision": "approved"}],
    }
    data.update(overrides)
    return parse_scope(data)


def _policy(**kwargs: object) -> NetworkPolicy:
    kwargs.setdefault("rate", 1_000_000.0)
    return NetworkPolicy(ScopePolicy(_scope()), **kwargs)  # type: ignore[arg-type]


@pytest.fixture(autouse=True)
def _no_real_network(monkeypatch) -> None:
    def forbidden(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("real DNS or socket access attempted")

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(asyncio, "open_connection", forbidden)


def _resolver(*addresses: str):
    def resolve(host: str, port: int | None) -> list[str]:
        return list(addresses)

    return resolve


# --- resolution -------------------------------------------------------------


async def test_every_resolved_address_is_validated() -> None:
    policy = _policy()
    before = policy.remaining_requests
    calls: list[tuple[str, int | None]] = []

    def resolver(host: str, port: int | None) -> list[str]:
        calls.append((host, port))
        return ["192.168.1.1", "192.168.1.2"]

    target = await resolve_in_scope(
        "cam.example.local", policy, port=443, protocol="https", resolver=resolver
    )
    assert target.host == "cam.example.local"
    assert target.addresses == ("192.168.1.1", "192.168.1.2")
    assert target.primary == "192.168.1.1"
    assert target.port == 443 and target.protocol == "https"
    assert calls == [("cam.example.local", 443)]
    assert policy.remaining_requests == before  # resolution is not a network request


async def test_out_of_scope_hostname_is_rejected_before_resolution() -> None:
    policy = _policy()

    def forbidden_resolver(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("resolver called for an out-of-scope hostname")

    with pytest.raises(PolicyDenied, match="resolution denied"):
        await resolve_in_scope(
            "evil.example.net", policy, port=443, protocol="https", resolver=forbidden_resolver
        )


async def test_out_of_scope_action_class_blocks_resolution() -> None:
    locked = ScopePolicy(
        _scope(
            approvals=[
                {
                    "approver": "bob",
                    "decision": "approved",
                    "approved_action_classes": ["safe-read-only"],
                }
            ]
        )
    )
    policy = NetworkPolicy(locked, rate=1_000_000.0)
    with pytest.raises(PolicyDenied, match="resolution denied"):
        await resolve_in_scope(
            "cam.example.local",
            policy,
            port=443,
            protocol="https",
            action_class=ActionClass.INTRUSIVE_STATE_CHANGE,
            resolver=_resolver("192.168.1.1"),
        )


async def test_dns_rebinding_mixed_answer_set_is_rejected() -> None:
    policy = _policy()
    with pytest.raises(PolicyDenied, match=r"8\.8\.8\.8"):
        await resolve_in_scope(
            "cam.example.local",
            policy,
            port=443,
            protocol="https",
            resolver=_resolver("192.168.1.1", "8.8.8.8"),
        )
    assert policy.remaining_requests == 20


async def test_empty_or_invalid_answer_set_is_rejected() -> None:
    policy = _policy()
    with pytest.raises(PolicyDenied, match="no addresses"):
        await resolve_in_scope(
            "cam.example.local", policy, port=443, protocol="https", resolver=_resolver()
        )
    with pytest.raises(PolicyDenied, match="invalid resolved address"):
        await resolve_in_scope(
            "cam.example.local",
            policy,
            port=443,
            protocol="https",
            resolver=_resolver("not-an-ip"),
        )


async def test_ip_literal_skips_the_resolver() -> None:
    policy = _policy()

    def forbidden_resolver(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("an IP literal must not be resolved")

    target = await resolve_in_scope(
        "192.168.1.4", policy, port=80, protocol="http", resolver=forbidden_resolver
    )
    assert target.addresses == ("192.168.1.4",)


# --- connections ------------------------------------------------------------


class _FakeWriter:
    def __init__(self) -> None:
        self.closed = False
        self.waited = False

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        self.waited = True


async def test_connect_uses_validated_ip_and_preserves_sni() -> None:
    policy = _policy()
    calls: list[tuple[object, ...]] = []
    writer = _FakeWriter()

    async def fake_connect(host, port, **kwargs) -> tuple[object, _FakeWriter]:
        calls.append((host, port, kwargs.get("ssl"), kwargs.get("server_hostname")))
        return object(), writer

    target = await resolve_in_scope(
        "cam.example.local",
        policy,
        port=443,
        protocol="https",
        resolver=_resolver("192.168.1.1"),
    )
    tls = ssl.create_default_context()
    connection = await connect_validated(
        target, policy, ssl_context=tls, server_hostname="cam.example.local", connect=fake_connect
    )
    assert calls == [("192.168.1.1", 443, tls, "cam.example.local")]
    assert connection.host == "cam.example.local"
    assert connection.address == "192.168.1.1"
    assert connection.server_hostname == "cam.example.local"
    assert policy.remaining_requests == 19
    assert policy.active_requests == 0

    async with connection:
        pass
    assert writer.closed and writer.waited


async def test_connect_without_tls_does_not_pass_server_hostname() -> None:
    policy = _policy()
    calls: list[tuple[object, ...]] = []

    async def fake_connect(host, port, **kwargs) -> tuple[object, _FakeWriter]:
        calls.append((host, port, kwargs.get("ssl"), kwargs.get("server_hostname")))
        return object(), _FakeWriter()

    target = ResolvedTarget("cam.example.local", ("192.168.1.1",), 443, "https")
    connection = await connect_validated(target, policy, connect=fake_connect)
    assert calls == [("192.168.1.1", 443, None, None)]
    assert connection.server_hostname is None


async def test_connect_revalidates_ip_and_denies_unvalidated_address() -> None:
    policy = _policy()
    calls: list[tuple[object, ...]] = []

    async def fake_connect(*_args: object, **_kwargs: object) -> None:
        calls.append(_args)
        return None

    bad = ResolvedTarget("cam.example.local", ("8.8.8.8",), 443, "https")
    with pytest.raises(PolicyDenied, match="connection target denied"):
        await connect_validated(bad, policy, connect=fake_connect)
    assert calls == []
    assert policy.remaining_requests == 20


async def test_connect_timeout_fails_closed_and_releases_slot() -> None:
    policy = _policy()

    async def slow_connect(*_args: object, **_kwargs: object) -> None:
        await asyncio.Event().wait()

    target = ResolvedTarget("cam.example.local", ("192.168.1.1",), 443, "https")
    with pytest.raises(PolicyDenied, match="connection failed"):
        await connect_validated(target, policy, timeout=0.01, connect=slow_connect)
    assert policy.active_requests == 0
