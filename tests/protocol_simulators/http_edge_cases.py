"""Deterministic HTTP edge-case fixtures.

Builds ``httpx`` responses (and ``httpx.MockTransport`` handlers) for the
awkward HTTP cases: Basic/Digest/multi-realm challenges, form login, no auth,
redirects, TLS failures, truncated/oversized/malformed payloads and timeouts.

Nothing here touches a socket: the responses are fed to
:class:`kamkatz.network.http.GuardedClient` through ``httpx.MockTransport``.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import httpx

MAX_BODY_BYTES = 32 * 1024

Handler = Callable[[httpx.Request], httpx.Response]


def _response(status: int, *, body: bytes = b"", headers: Any = None) -> httpx.Response:
    return httpx.Response(status, content=body, headers=headers)


def routes_handler(routes: dict[str, httpx.Response | Handler]) -> Handler:
    """One MockTransport handler dispatching by request path."""

    def handler(request: httpx.Request) -> httpx.Response:
        route = request.url.path
        entry = routes.get(route)
        if entry is None:
            return _response(404, body=b"not found")
        if callable(entry):
            return entry(request)
        return entry

    return handler


# --------------------------------------------------------------------------- auth variants
def no_auth_ok(body: bytes = b"ok") -> httpx.Response:
    return _response(200, body=body, headers={"Content-Type": "text/plain"})


def basic_challenge(realm: str = "cam") -> httpx.Response:
    return _response(401, headers={"WWW-Authenticate": f'Basic realm="{realm}"'})


def digest_challenge(
    realm: str = "cam", nonce: str = "0123456789abcdef", *, qop: str | None = None
) -> httpx.Response:
    challenge = f'Digest realm="{realm}", nonce="{nonce}", algorithm=MD5'
    if qop:
        challenge += f', qop="{qop}"'
    return _response(401, headers={"WWW-Authenticate": challenge})


def multi_realm_challenge() -> httpx.Response:
    """One 401 offering Basic and Digest for two different realms."""
    headers = [
        ("WWW-Authenticate", 'Basic realm="admin"'),
        ("WWW-Authenticate", 'Digest realm="camera", nonce="deadbeef", algorithm=MD5'),
    ]
    return _response(401, headers=headers)


def form_login_page() -> httpx.Response:
    body = (
        b"<html><body><form method='post' action='/login'>"
        b"<input name='user'/><input name='pass' type='password'/>"
        b"</form></body></html>"
    )
    return _response(200, body=body, headers={"Content-Type": "text/html"})


# --------------------------------------------------------------------------- redirects
def redirect(location: str, status_code: int = 302) -> httpx.Response:
    return _response(status_code, headers={"Location": location})


def redirect_loop(path: str = "/loop") -> Handler:
    def handler(_request: httpx.Request) -> httpx.Response:
        return redirect(path)

    return handler


# --------------------------------------------------------------------------- TLS failures
def tls_failure(kind: str = "self-signed") -> Handler:
    """Transport error matching a TLS verification failure.

    ``MockTransport`` has no TLS layer, so the exact exception httpx raises
    for a bad certificate is raised directly.  The message must never leak
    into the guarded client's surfaced error.
    """
    messages = {
        "self-signed": "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate",
        "expired": "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: certificate has expired",
    }

    def handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(messages.get(kind, messages["self-signed"]))

    return handler


# --------------------------------------------------------------------------- payload variants
def truncated_html() -> httpx.Response:
    return _response(
        200, body=b"<html><body><h1>Camera", headers={"Content-Type": "text/html"}
    )


def oversized_html(limit: int = MAX_BODY_BYTES) -> httpx.Response:
    body = (b"<p>padding</p>" * ((limit // 14) + 1))[:limit]
    return _response(
        200, body=b"<html><body>" + body, headers={"Content-Type": "text/html"}
    )


def malformed_xml() -> httpx.Response:
    return _response(
        200,
        body=b"<DeviceInfo><model>DS-2CD</model></DeviceInfoExtra>",
        headers={"Content-Type": "text/xml"},
    )


def truncated_xml() -> httpx.Response:
    return _response(
        200,
        body=b'<DeviceInfo xmlns="http://www.hikvision.com/ver20/XMLSchema"><model>DS-2C',
        headers={"Content-Type": "text/xml"},
    )


def garbage_headers() -> httpx.Response:
    return _response(
        200,
        body=b"ok",
        headers={"Server": "a" * 2000, "X-Odd": "\x01\x02", "Set-Cookie": "session=secret"},
    )


def slow_response() -> Handler:
    def handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("simulated read timeout")

    return handler


# --------------------------------------------------------------------------- misc
def connection_refused() -> Handler:
    def handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused")

    return handler
