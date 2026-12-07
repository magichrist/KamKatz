"""Hardening of kamkatz.core.net: redirect policy, destination validation,
DNS rebinding protection, response caps, concurrency budgets and cancellation.

No real network is used: transports are mocked and DNS resolvers injected.
"""

from __future__ import annotations

import asyncio
import socket
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from kamkatz.core.net import (
    HttpProbe,
    NetConfig,
    addresses_in_scope,
    build_client,
    resolve_host,
)
from kamkatz.network import NetworkPolicy, PolicyDenied, resolve_in_scope
from kamkatz.scope import ScopePolicy, parse_scope


def _scope(**overrides: object):
    data = {
        "schema_version": 1,
        "scope_id": "net-lab",
        "operator": "alice",
        "engagement": "Owned camera lab",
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
        "authorized": ["192.168.1.0/29", "cam.example.local"],
        "credentials": [],
        "external_services": [],
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
        "max_hosts": 64,
        "max_requests": 50,
        "rate_limit": 1000.0,
        "concurrency": 4,
        "max_response_bytes": 4096,
        "max_duration_seconds": 120.0,
        "approvals": [{"approver": "bob", "decision": "approved"}],
    }
    data.update(overrides)
    return parse_scope(data)


# --- build client --------------------------------------------------------------


def test_client_does_not_follow_redirects_by_default() -> None:
    assert build_client(NetConfig()).follow_redirects is False


# --- response size cap ----------------------------------------------------------


@pytest.mark.asyncio
async def test_response_body_is_capped_to_max_response_size() -> None:
    big = b"Z" * 10000

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=big)

    cfg = NetConfig(max_response_size=64)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        probe = HttpProbe(client, cfg)
        response = await probe.get("http://127.0.0.1:80/big")
    assert response is not None
    assert response.status_code == 200
    assert len(response.content) == 64
    assert response.content == b"Z" * 64


@pytest.mark.asyncio
async def test_response_under_cap_is_returned_whole() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"small")

    cfg = NetConfig(max_response_size=64)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        probe = HttpProbe(client, cfg)
        response = await probe.get("http://127.0.0.1:80/small")
    assert response is not None
    assert response.content == b"small"


# --- destination validation ----------------------------------------------------


@pytest.mark.asyncio
async def test_out_of_allowlist_host_is_rejected_before_connect() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, content=b"ok")

    cfg = NetConfig(allowed_hosts=["127.0.0.1"])
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        probe = HttpProbe(client, cfg)
        response = await probe.get("http://10.0.0.1:80/")
    assert response is None
    assert seen == []


@pytest.mark.asyncio
async def test_out_of_allowlist_port_is_rejected_before_connect() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, content=b"ok")

    cfg = NetConfig(allowed_ports=[80])
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        probe = HttpProbe(client, cfg)
        response = await probe.get("http://127.0.0.1:8080/")
    assert response is None
    assert seen == []


@pytest.mark.asyncio
async def test_allowed_destination_still_connects() -> None:
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"ok")

    cfg = NetConfig(allowed_hosts=["127.0.0.1"], allowed_ports=[80])
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        probe = HttpProbe(client, cfg)
        response = await probe.get("http://127.0.0.1:80/")
    assert response is not None
    assert response.status_code == 200


# --- DNS rebinding -------------------------------------------------------------


@pytest.mark.asyncio
async def test_resolve_host_uses_injected_resolver() -> None:
    addresses = await resolve_host("cam.example.local", 443, resolver=lambda h, p: ["192.168.1.1"])
    assert addresses == ("192.168.1.1",)


@pytest.mark.asyncio
async def test_resolve_host_rejects_bad_addresses() -> None:
    with pytest.raises((OSError, ValueError, socket.gaierror)):
        await resolve_host("this-name-cannot-possibly-exist.invalid", 443)


def test_dns_rebinding_mixed_answer_set_is_out_of_scope() -> None:
    assert addresses_in_scope(["192.168.1.1", "8.8.8.8"], ["192.168.1.1"]) is False
    assert addresses_in_scope(["192.168.1.1", "192.168.1.2"], ["192.168.1.1", "192.168.1.2"]) is True
    # an empty allowlist defers to the scope layer and allows everything
    assert addresses_in_scope(["8.8.8.8"], []) is True


def test_scope_policy_rebinding_is_blocked_by_the_network_layer() -> None:
    policy = NetworkPolicy(ScopePolicy(_scope()), rate=1_000_000.0)
    with pytest.raises(PolicyDenied, match=r"8\.8\.8\.8"):
        asyncio.run(
            resolve_in_scope(
                "cam.example.local",
                policy,
                port=443,
                protocol="https",
                resolver=lambda h, p: ["192.168.1.1", "8.8.8.8"],
            )
        )


# --- concurrency ----------------------------------------------------------------


def test_global_concurrency_budget_is_created_when_configured() -> None:
    assert HttpProbe(httpx.AsyncClient(), NetConfig(concurrency_global=0))._global_sem is None
    probe = HttpProbe(httpx.AsyncClient(), NetConfig(concurrency_global=2))
    assert probe._global_sem is not None
    assert probe._global_sem._value == 2


@pytest.mark.asyncio
async def test_global_concurrency_serializes_concurrent_requests() -> None:
    in_flight = 0
    peaked = 0
    first_in = asyncio.Event()
    release = asyncio.Event()

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal in_flight, peaked
        in_flight += 1
        peaked = max(peaked, in_flight)
        first_in.set()
        release.wait()  # block until the test releases
        in_flight -= 1
        return httpx.Response(200, content=b"ok")

    cfg = NetConfig(concurrency_global=1, timeout=0.0)
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        probe = HttpProbe(client, cfg)
        t1 = asyncio.create_task(probe.get("http://127.0.0.1:80/a"))
        t2 = asyncio.create_task(probe.get("http://127.0.0.1:80/b"))
        await asyncio.wait_for(first_in.wait(), timeout=1.0)
        assert peaked == 1  # the global budget admitted exactly one request
        release.set()
        results = await asyncio.gather(t1, t2)
    assert all(r is not None for r in results)


# --- cancellation ---------------------------------------------------------------


@pytest.mark.asyncio
async def test_cancellation_propagates_instead_of_being_swallowed() -> None:
    never = asyncio.Event()

    def handler(_request: httpx.Request) -> httpx.Response:
        never.wait()  # hangs until cancelled
        return httpx.Response(200, content=b"ok")

    cfg = NetConfig(timeout=0.0)  # no client-side wait_for; rely on cancellation
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        probe = HttpProbe(client, cfg)

        async def run() -> None:
            task = asyncio.create_task(probe.get("http://127.0.0.1:80/hang"))
            await asyncio.sleep(0.05)
            task.cancel()
            await task  # must re-raise CancelledError, not return None

        await asyncio.wait_for(run(), timeout=2.0)
