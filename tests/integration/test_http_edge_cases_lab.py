"""HTTP edge-case lab: GuardedClient over in-memory transports.

Covers Basic/Digest/form/no-auth/multi-realm responses, redirects (including
loops and out-of-scope targets), TLS verification failures, truncated,
oversized and malformed payloads, garbage headers and timeouts.

No socket is opened: every response comes from ``httpx.MockTransport``.

Rule under test: transport failures become a sanitized policy error (never a
leaked certificate/URL detail), oversized bodies are capped, and malformed
payloads are returned as data instead of crashing.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import httpx
import pytest

from kamkatz.network import GuardedClient, NetworkPolicy, NetworkPolicyError, PolicyDenied, RedirectLimit
from kamkatz.scope import ScopePolicy, parse_scope
from tests.protocol_simulators import http_edge_cases as edge

BASE = "http://192.168.1.2"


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


def _client(handler: edge.Handler) -> GuardedClient:
    policy = NetworkPolicy(ScopePolicy(_scope()), rate=1_000_000.0)
    return GuardedClient(policy, transport=httpx.MockTransport(handler))


async def test_no_auth_response() -> None:
    async with _client(edge.routes_handler({"/": edge.no_auth_ok()})) as client:
        response = await client.get(BASE + "/")
    assert response.status_code == 200
    assert response.text == "ok"


@pytest.mark.parametrize(
    "challenge",
    [edge.basic_challenge(), edge.digest_challenge(), edge.multi_realm_challenge()],
    ids=["basic", "digest", "multi-realm"],
)
async def test_auth_challenges_are_returned_without_auth_header(challenge: httpx.Response) -> None:
    async with _client(edge.routes_handler({"/": challenge})) as client:
        response = await client.get(BASE + "/")
    assert response.status_code == 401
    assert "www-authenticate" not in response.headers


async def test_form_login_page() -> None:
    async with _client(edge.routes_handler({"/": edge.form_login_page()})) as client:
        response = await client.get(BASE + "/")
    assert response.status_code == 200
    assert "<form" in response.text


async def test_redirect_chain_is_reauthorized() -> None:
    handler = edge.routes_handler({"/start": edge.redirect("/final"), "/final": edge.no_auth_ok(b"done")})
    async with _client(handler) as client:
        response = await client.get(BASE + "/start")
    assert response.status_code == 200
    assert response.text == "done"
    assert response.redirects == (BASE + "/final",)


async def test_redirect_loop_is_bounded() -> None:
    async with _client(edge.redirect_loop()) as client:
        with pytest.raises(RedirectLimit):
            await client.get(BASE + "/loop")


async def test_redirect_out_of_scope_is_denied() -> None:
    handler = edge.routes_handler({"/start": edge.redirect("http://10.0.0.1/final")})
    async with _client(handler) as client:
        with pytest.raises(PolicyDenied):
            await client.get(BASE + "/start")


@pytest.mark.parametrize("kind", ["self-signed", "expired"])
async def test_tls_failures_are_sanitized(kind: str) -> None:
    async with _client(edge.tls_failure(kind)) as client:
        with pytest.raises(NetworkPolicyError) as excinfo:
            await client.get(BASE + "/")
    message = str(excinfo.value).lower()
    assert "certificate" not in message
    assert "ssl" not in message


async def test_truncated_html_is_returned_as_data() -> None:
    async with _client(edge.routes_handler({"/": edge.truncated_html()})) as client:
        response = await client.get(BASE + "/")
    assert response.status_code == 200
    assert response.text == "<html><body><h1>Camera"


async def test_oversized_body_is_capped() -> None:
    async with _client(edge.routes_handler({"/": edge.oversized_html()})) as client:
        response = await client.get(BASE + "/")
    assert response.truncated
    assert len(response.body) <= 4096


@pytest.mark.parametrize(
    "payload", [edge.malformed_xml(), edge.truncated_xml()], ids=["malformed", "truncated"]
)
async def test_malformed_xml_is_returned_as_data(payload: httpx.Response) -> None:
    async with _client(edge.routes_handler({"/": payload})) as client:
        response = await client.get(BASE + "/")
    assert response.status_code == 200
    assert response.text


async def test_garbage_headers_are_filters_not_crashes() -> None:
    async with _client(edge.routes_handler({"/": edge.garbage_headers()})) as client:
        response = await client.get(BASE + "/")
    assert response.status_code == 200
    assert "set-cookie" not in response.headers
    assert "server" in response.headers


@pytest.mark.parametrize(
    "handler", [edge.slow_response(), edge.connection_refused()], ids=["timeout", "refused"]
)
async def test_transport_errors_become_policy_errors(handler: edge.Handler) -> None:
    async with _client(handler) as client:
        with pytest.raises(NetworkPolicyError):
            await client.get(BASE + "/")
