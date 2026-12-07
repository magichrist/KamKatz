"""Unit tests for the guarded HTTP client.

All requests are served by ``httpx.MockTransport``; real transports, DNS and
sockets are monkeypatched to fail.  No test uses a live host.
"""

from __future__ import annotations

import asyncio
import socket
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from kamkatz.network import (
    GuardedClient,
    NetworkPolicy,
    PolicyDenied,
    RedirectLimit,
)
from kamkatz.scope import ActionClass, CredentialRef, ScopePolicy, parse_scope


def _scope(**overrides: object):
    data = {
        "schema_version": 1,
        "scope_id": "http-lab",
        "operator": "alice",
        "engagement": "Owned camera lab",
        "authorized": ["192.168.1.0/29"],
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
        "allowed_ports": [80, 443, 8080],
        "allowed_protocols": ["tcp", "http", "https"],
        "credentials": [{"name": "cam-01", "source": "env"}],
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


def _client(policy: NetworkPolicy | None = None, handler=None) -> GuardedClient:
    if policy is None:
        policy = NetworkPolicy(ScopePolicy(_scope()), rate=1_000_000.0)
    if handler is None:
        handler = lambda request: httpx.Response(200, content=b"ok")  # noqa: E731
    return GuardedClient(policy, transport=httpx.MockTransport(handler))


@pytest.fixture(autouse=True)
def _no_real_network(monkeypatch) -> None:
    def forbidden(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("real network transport or DNS attempted")

    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(asyncio, "open_connection", forbidden)
    monkeypatch.setattr(httpx, "AsyncHTTPTransport", forbidden)
    monkeypatch.setattr(httpx, "HTTPTransport", forbidden)


# --- ordinary safe calls ----------------------------------------------------


async def test_safe_get_returns_bounded_safe_response() -> None:
    policy = NetworkPolicy(ScopePolicy(_scope()), rate=1_000_000.0)
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(
            200,
            headers={"content-type": "text/plain", "x-device": "cam"},
            content=b"ok",
        )

    async with _client(policy, handler) as client:
        assert client.follow_redirects is False
        assert client._client.follow_redirects is False
        response = await client.get("http://192.168.1.1:80/index")
    assert response.status_code == 200
    assert response.body == b"ok"
    assert response.text == "ok"
    assert response.url == "http://192.168.1.1:80/index"
    assert response.redirects == () and response.truncated is False
    assert seen == ["http://192.168.1.1/index"]  # httpx drops the default port
    assert policy.remaining_requests == 49


async def test_out_of_scope_initial_target_is_denied() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, content=b"ok")

    async with _client(handler=handler) as client:
        with pytest.raises(PolicyDenied, match="out of scope"):
            await client.get("http://10.0.0.1:80/")
    assert seen == []


async def test_disallowed_protocol_and_port_are_denied() -> None:
    async with _client() as client:
        with pytest.raises(PolicyDenied):
            await client.get("ftp://192.168.1.1/file")
        with pytest.raises(PolicyDenied):
            await client.get("http://192.168.1.1:8081/")


# --- redirects --------------------------------------------------------------


async def test_redirect_is_followed_only_after_reauthorization() -> None:
    policy = NetworkPolicy(ScopePolicy(_scope()), rate=1_000_000.0)
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if request.url.path == "/start":
            return httpx.Response(302, headers={"location": "http://192.168.1.2:80/login"})
        return httpx.Response(200, content=b"login")

    async with _client(policy, handler) as client:
        response = await client.get("http://192.168.1.1:80/start")
    assert seen == ["http://192.168.1.1/start", "http://192.168.1.2/login"]
    assert response.redirects == ("http://192.168.1.2:80/login",)
    assert response.body == b"login"
    assert policy.remaining_requests == 48


@pytest.mark.parametrize(
    "location,expected",
    [
        ("http://8.8.8.8:80/", "out of scope"),
        ("http://192.168.1.2:80/", "excluded"),
        ("http://192.168.1.1:8081/", "port"),
        ("ftp://192.168.1.1/", "scheme not allowed"),
    ],
)
async def test_redirect_destination_is_denied(location: str, expected: str) -> None:
    scope = _scope(exclusions=["192.168.1.2"]) if expected == "excluded" else _scope()
    policy = NetworkPolicy(ScopePolicy(scope), rate=1_000_000.0)
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(302, headers={"location": location})

    async with _client(policy, handler) as client:
        with pytest.raises(PolicyDenied, match=expected):
            await client.get("http://192.168.1.1:80/start")
    assert len(seen) == 1  # the redirect target was never contacted


async def test_redirect_chain_is_capped() -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(302, headers={"location": "/loop"})

    async with _client(handler=handler) as client:
        with pytest.raises(RedirectLimit):
            await client.get("http://192.168.1.1:80/loop", max_redirects=2)
    assert len(seen) == 3


async def test_stop_condition_blocks_the_next_redirect_hop() -> None:
    policy = NetworkPolicy(ScopePolicy(_scope()), rate=1_000_000.0)
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        policy.stop("device unstable")
        return httpx.Response(302, headers={"location": "http://192.168.1.2:80/"})

    async with _client(policy, handler) as client:
        with pytest.raises(PolicyDenied, match="device unstable"):
            await client.get("http://192.168.1.1:80/")
    assert len(seen) == 1


# --- response and secret handling -------------------------------------------


async def test_response_body_is_capped() -> None:
    policy = NetworkPolicy(ScopePolicy(_scope()), rate=1_000_000.0)
    handler = lambda request: httpx.Response(200, content=b"A" * 10000)  # noqa: E731
    async with _client(policy, handler) as client:
        response = await client.get("http://192.168.1.1:80/big", max_response_bytes=32)
    assert response.truncated is True
    assert len(response.body) == 32
    assert response.body == b"A" * 32


async def test_caller_supplied_raw_credentials_are_never_sent_or_returned() -> None:
    canary = "canary-HUNTER2-NOT-A-REAL-PASSWORD"
    seen: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("authorization"))
        return httpx.Response(
            200,
            headers={"x-device": request.headers.get("x-device", "")},
            content=(request.headers.get("authorization") or "none").encode(),
        )

    async with _client(handler=handler) as client:
        response = await client.get(
            "http://192.168.1.1:80/", headers={"Authorization": canary, "X-Device": "cam"}
        )
    assert seen == [None]
    assert canary not in response.body.decode()
    assert canary not in repr(response)
    assert response.headers.get("x-device") == "cam"


async def test_credentials_in_url_are_denied() -> None:
    canary = "canary-HUNTER2-NOT-A-REAL-PASSWORD"
    async with _client() as client:
        with pytest.raises(PolicyDenied, match="credentials in URL"):
            await client.get(f"http://user:{canary}@192.168.1.1:80/")


async def test_credentialed_call_requires_explicit_class_and_ref() -> None:
    canary = "canary-HUNTER2-NOT-A-REAL-PASSWORD"

    def provider(ref: CredentialRef) -> tuple[str, str]:
        return "Authorization", canary

    async with _client() as client:
        default_denied = pytest.raises(PolicyDenied, match="explicit authenticated")
        with default_denied:
            await client.get(
                "http://192.168.1.1:80/",
                credential=CredentialRef(name="cam-01"),
                credential_header=provider,
            )
        with pytest.raises(PolicyDenied, match="not approved"):
            await client.get(
                "http://192.168.1.1:80/",
                action_class=ActionClass.AUTHENTICATED_READ_ONLY,
                credential=CredentialRef(name="unknown"),
                credential_header=provider,
            )


async def test_credential_values_are_scrubbed_from_all_returned_data() -> None:
    canary = "canary-HUNTER2-NOT-A-REAL-PASSWORD"

    def provider(ref: CredentialRef) -> tuple[str, str]:
        return "Authorization", canary

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"set-cookie": f"session={canary}", "x-normal": "yes"},
            content=(request.headers.get("authorization") or "none").encode(),
        )

    async with _client(handler=handler) as client:
        response = await client.get(
            "http://192.168.1.1:80/",
            action_class=ActionClass.AUTHENTICATED_READ_ONLY,
            credential=CredentialRef(name="cam-01"),
            credential_header=provider,
        )
    assert canary not in response.body.decode()
    assert canary not in repr(response.headers)
    assert canary not in repr(response)
    assert canary not in response.url
    assert "set-cookie" not in response.headers
    assert response.headers.get("x-normal") == "yes"


async def test_sensitive_response_headers_are_dropped() -> None:
    canary = "canary-HUNTER2-NOT-A-REAL-PASSWORD"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"www-authenticate": f'Basic realm="{canary}"', "server": "GoAhead"},
            content=b"ok",
        )

    async with _client(handler=handler) as client:
        response = await client.get("http://192.168.1.1:80/")
    assert "www-authenticate" not in response.headers
    assert canary not in repr(response)
    assert response.headers.get("server") == "GoAhead"


# --- intrusive / external classes are opt-in only ---------------------------


async def test_ordinary_safe_call_cannot_use_a_state_changing_method() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, content=b"changed")

    async with _client(handler=handler) as client:
        with pytest.raises(PolicyDenied, match="state-changing"):
            await client.request("POST", "http://192.168.1.1:80/config")
    assert seen == []


async def test_intrusive_and_external_classes_need_explicit_approval() -> None:
    locked = NetworkPolicy(
        ScopePolicy(
            _scope(
                approvals=[
                    {
                        "approver": "bob",
                        "decision": "approved",
                        "approved_action_classes": ["safe-read-only"],
                    }
                ]
            )
        ),
        rate=1_000_000.0,
    )
    async with _client(locked) as client:
        for klass in (
            ActionClass.INTRUSIVE_STATE_CHANGE,
            ActionClass.EXTERNAL_NETWORK,
            "external-network",
        ):
            with pytest.raises(PolicyDenied):
                await client.get("http://192.168.1.1:80/", action_class=klass)
        with pytest.raises(PolicyDenied):
            await client.request(
                "DELETE",
                "http://192.168.1.1:80/config",
                action_class=ActionClass.INTRUSIVE_STATE_CHANGE,
            )


async def test_safe_default_class_cannot_be_escalated_by_headers() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, content=b"ok")

    async with _client(handler=handler) as client:
        response = await client.get(
            "http://192.168.1.1:80/", headers={"X-Action-Class": "intrusive-state-change"}
        )
    assert response.status_code == 200
    assert len(seen) == 1
    assert seen[0].method == "GET"
