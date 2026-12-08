"""Central policy at the socket entry points.

These tests prove the safety invariant from the plan: a denied operation opens
no socket.  Socket creation is monkeypatched to fail loudly, so any attempt to
connect during a denial is a test failure rather than real traffic.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from kamkatz.core.net import HttpProbe, NetConfig, grab_banner, raw_exchange, tcp_connect
from kamkatz.network import GuardedClient, NetworkPolicy, PolicyDenied
from kamkatz.network.policy import authorize_request
from kamkatz.scope import ActionClass, ScopePolicy, parse_scope


def _scope(**overrides: object):
    data = {
        "schema_version": 1,
        "scope_id": "entry-lab",
        "operator": "alice",
        "engagement": "Owned camera lab",
        "authorized": ["192.168.1.0/29"],
        "exclusions": [],
        "allowed_interfaces": ["en0"],
        "discovery_methods": ["passive", "tcp-connect"],
        "allowed_action_classes": ["passive", "safe-read-only"],
        "allowed_ports": [80, 443],
        "allowed_protocols": ["tcp", "http", "https"],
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


def _allow_policy(**overrides: object) -> NetworkPolicy:
    return NetworkPolicy(ScopePolicy(_scope(**overrides)), rate=1_000_000.0)


class _FakeWriter:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


class _FakeReader:
    async def read(self, _limit: int) -> bytes:
        return b"banner"

    async def drain(self) -> None:  # pragma: no cover - writer owns drain
        return None


def _record_opener(record: list[tuple[str, int]]):
    async def opener(host: str, port: int):
        record.append((host, port))
        return _FakeReader(), _FakeWriter()

    return opener


def _forbidden_socket(*_args: object, **_kwargs: object):
    raise AssertionError("a denied operation opened a socket")


# --- tcp_connect / grab_banner / raw_exchange --------------------------------


async def test_tcp_connect_denied_opens_no_socket(monkeypatch) -> None:
    monkeypatch.setattr(asyncio, "open_connection", _forbidden_socket)
    assert await tcp_connect("192.168.1.1", 80, 1.0, policy=NetworkPolicy()) is False


async def test_grab_banner_denied_opens_no_socket(monkeypatch) -> None:
    monkeypatch.setattr(asyncio, "open_connection", _forbidden_socket)
    assert await grab_banner("192.168.1.1", 80, 1.0, policy=NetworkPolicy()) == ""


async def test_raw_exchange_denied_opens_no_socket(monkeypatch) -> None:
    monkeypatch.setattr(asyncio, "open_connection", _forbidden_socket)
    assert await raw_exchange("192.168.1.1", 80, b"x", 1.0, policy=NetworkPolicy()) == b""


async def test_tcp_connect_allowed_under_policy(monkeypatch) -> None:
    record: list[tuple[str, int]] = []
    monkeypatch.setattr(asyncio, "open_connection", _record_opener(record))
    assert await tcp_connect("192.168.1.1", 80, 1.0, policy=_allow_policy()) is True
    assert record == [("192.168.1.1", 80)]


async def test_tcp_connect_without_policy_preserves_legacy_behavior(monkeypatch) -> None:
    record: list[tuple[str, int]] = []
    monkeypatch.setattr(asyncio, "open_connection", _record_opener(record))
    assert await tcp_connect("192.168.1.1", 80, 1.0) is True
    assert record == [("192.168.1.1", 80)]


# --- HttpProbe --------------------------------------------------------------


async def test_http_probe_denied_sends_no_request(monkeypatch) -> None:
    async def fake_resolve(host: str, port: int | None = None, **_kw: object):
        return ("192.168.1.1",)

    monkeypatch.setattr("kamkatz.core.net.resolve_host", fake_resolve)
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, content=b"ok")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        probe = HttpProbe(client, NetConfig(), policy=NetworkPolicy())
        response = await probe.get("http://192.168.1.1:80/")
    assert response is None
    assert seen == []


async def test_http_probe_allowed_sends_request(monkeypatch) -> None:
    async def fake_resolve(host: str, port: int | None = None, **_kw: object):
        return ("192.168.1.1",)

    monkeypatch.setattr("kamkatz.core.net.resolve_host", fake_resolve)
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, content=b"ok")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        probe = HttpProbe(client, NetConfig(), policy=_allow_policy())
        response = await probe.get("http://192.168.1.1:80/")
    assert response is not None and response.status_code == 200
    assert len(seen) == 1


# --- GuardedClient ----------------------------------------------------------


async def test_guarded_client_denied_sends_no_request() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, content=b"ok")

    async with GuardedClient(
        NetworkPolicy(), transport=httpx.MockTransport(handler)
    ) as client:
        with pytest.raises(PolicyDenied):
            await client.get("http://192.168.1.1/")
    assert seen == []


# --- structured decisions at the request boundary ---------------------------


def test_authorize_request_returns_structured_allow() -> None:
    decision = authorize_request(
        "SAFE_READ_ONLY",
        "192.168.1.1",
        80,
        protocol="http",
        action_class=ActionClass.SAFE_READ_ONLY,
        policy=_allow_policy(),
    )
    assert decision.allowed is True
    assert decision.outcome.value == "allow"
    assert decision.policy_version == "1"


def test_authorize_request_denies_unknown_policy_class() -> None:
    decision = authorize_request(
        "not-a-class", "192.168.1.1", 80, action_class=ActionClass.SAFE_READ_ONLY
    )
    assert decision.allowed is False
    assert decision.rule == "policy_class.unknown"


def test_authorize_request_denies_unknown_action_class() -> None:
    decision = authorize_request(
        "SAFE_READ_ONLY", "192.168.1.1", 80, action_class="no-such-action"
    )
    assert decision.allowed is False
    assert decision.rule == "action_class.unknown"
