"""Unit tests for kamkatz.recon.fingerprint: HTTP surface characterization.

Tests the pure characterization helpers and the bounded, scope-gated redirect
loop.  No real network is used: probes and scope policies are faked in memory.
No documentation is read and no sockets are opened.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from kamkatz.recon import fingerprint
from kamkatz.recon.fingerprint import (
    _EMBEDDED_SERVERS,
    _detect_app_style,
    _detect_server,
    _fetch_with_redirects,
    _login_indicators,
    _tls_metadata,
)
from kamkatz.scope import ScopePolicy, parse_scope


class _FakeResponse:
    def __init__(self, status_code: int, headers: dict[str, str], content: bytes = b"") -> None:
        self.status_code = status_code
        self.headers = dict(headers)
        self.content = content
        self.extensions: dict[str, object] = {}


class _FakeProbe:
    def __init__(self, replies: dict[str, _FakeResponse]) -> None:
        self.replies = replies
        self.requested: list[str] = []

    async def get(self, url: str):  # type: ignore[no-untyped-def]
        self.requested.append(url)
        return self.replies.get(url)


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
        "allowed_action_classes": ["passive", "safe-read-only"],
        "allowed_ports": [80, 443, 8080],
        "allowed_protocols": ["tcp", "http", "https"],
        "credentials": [],
        "external_services": [],
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
        "max_hosts": 64,
        "max_requests": 1000,
        "rate_limit": 1000.0,
        "concurrency": 4,
        "max_response_bytes": 262144,
        "max_duration_seconds": 3600.0,
        "approvals": [{"approver": "bob", "decision": "approved"}],
    }
    data.update(overrides)
    return parse_scope(data)


# ------------------------------------------------------------------ server / style / login detection


@pytest.mark.parametrize("server", _EMBEDDED_SERVERS)
def test_detect_server_from_header(server: str) -> None:
    assert _detect_server(server, "") == server


def test_detect_server_from_body_hint() -> None:
    assert _detect_server("Unknown", "powered by GoAhead") == "GoAhead"
    assert _detect_server("Unknown", "nginx") == "nginx"
    assert _detect_server("Unknown", "nothing here") == ""


@pytest.mark.parametrize(
    "body,expected",
    [
        ("<html>soap action</html>", "sdk"),
        ("onvif device", "sdk"),
        ("isapi endpoint", "sdk"),
        ("/api/v1/camera", "rest"),
        ("swagger ui", "rest"),
        ("openapi spec", "rest"),
        ("/cgi-bin/login.cgi", "cgi"),
        ("plain page", ""),
    ],
)
def test_detect_app_style(body: str, expected: str) -> None:
    assert _detect_app_style(body, []) == expected


def test_detect_app_style_paths_considered() -> None:
    assert _detect_app_style("", ["/onvif/device"]) == "sdk"


@pytest.mark.parametrize(
    "headers,body,expected",
    [
        ({"www-authenticate": 'Basic realm="cam"'}, "", True),
        ({}, "<html>please login</html>", True),
        ({}, "<html>sign in here</html>", True),
        ({}, '<form><input type=password></form>', True),
        ({}, "<html>welcome to the camera</html>", False),
    ],
)
def test_login_indicators(headers: dict[str, str], body: str, expected: bool) -> None:
    assert _login_indicators(body, headers) is expected


# ------------------------------------------------------------------ TLS metadata (best effort)


def test_tls_metadata_absent_on_plain_http() -> None:
    assert _tls_metadata(object()) == {}


def test_tls_metadata_from_ssl_response() -> None:
    class _SSLSocket:
        def version(self) -> str:
            return "TLSv1.2"

        def cipher(self):
            return ("ECDHE-RSA-AES256-GCM-SHA384", "TLSv1.2", 256)

        def getpeercert(self):
            return {
                "subject": ((("commonName", "cam.local"),),),
                "issuer": ((("commonName", "cam.local"),),),
                "notAfter": "Jan  1 00:00:00 2030 GMT",
            }

    resp = _FakeResponse(200, {})
    resp.extensions["ssl_response"] = _SSLSocket()
    meta = _tls_metadata(resp)
    assert meta["protocol"] == "TLSv1.2"
    assert meta["cipher"] == "ECDHE-RSA-AES256-GCM-SHA384"
    assert "cam.local" in meta["cert_subject"]
    assert meta["cert_self_signed"] == "True"


def test_tls_metadata_missing_ssl_response_is_empty() -> None:
    resp = _FakeResponse(200, {})
    resp.extensions["ssl_response"] = object()  # no version/cipher/getpeercert
    assert _tls_metadata(resp) == {}


# ------------------------------------------------------------------ bounded redirect chain with scope gating


@pytest.mark.asyncio
async def test_fetch_redirects_follows_only_in_scope_chain() -> None:
    in_scope = _scope()
    policy = ScopePolicy(in_scope)
    replies = {
        "http://192.168.1.1:80/": _FakeResponse(
            302, {"location": "http://192.168.1.1:80/login"}
        ),
        "http://192.168.1.1:80/login": _FakeResponse(200, {}, b"login"),
    }
    probe = _FakeProbe(replies)
    resp, chain = await _fetch_with_redirects(probe, "http://192.168.1.1:80/", policy=policy)
    assert resp is not None
    assert resp.status_code == 200
    assert [c["url"] for c in chain] == [
        "http://192.168.1.1:80/",
        "http://192.168.1.1:80/login",
    ]


@pytest.mark.asyncio
async def test_fetch_redirects_stops_at_out_of_scope_hop() -> None:
    in_scope = _scope(authorized=["192.168.1.0/29"])  # 10.0.0.1 out of scope
    policy = ScopePolicy(in_scope)
    replies = {
        "http://192.168.1.1:80/": _FakeResponse(
            302, {"location": "http://10.0.0.1:80/exfil"}
        ),
    }
    probe = _FakeProbe(replies)
    resp, chain = await _fetch_with_redirects(probe, "http://192.168.1.1:80/", policy=policy)
    assert resp is None  # redirect denied, chain aborted
    assert len(chain) == 1  # only the first request was made
    assert probe.requested == ["http://192.168.1.1:80/"]


@pytest.mark.asyncio
async def test_fetch_redirects_respects_max_hops() -> None:
    in_scope = _scope()
    policy = ScopePolicy(in_scope)
    # a redirect loop, all in scope
    replies = {
        "http://192.168.1.1:80/a": _FakeResponse(302, {"location": "http://192.168.1.1:80/b"}),
        "http://192.168.1.1:80/b": _FakeResponse(302, {"location": "http://192.168.1.1:80/a"}),
    }
    probe = _FakeProbe(replies)
    resp, chain = await _fetch_with_redirects(probe, "http://192.168.1.1:80/a", policy=policy)
    assert resp is None
    assert len(chain) == fingerprint._REDIRECT_MAX + 1


@pytest.mark.asyncio
async def test_fetch_without_policy_still_uses_destination_validation() -> None:
    # No policy -> no redirect following at all (safe default).
    replies = {
        "http://192.168.1.1:80/": _FakeResponse(302, {"location": "http://192.168.1.1:80/login"}),
    }
    probe = _FakeProbe(replies)
    resp, chain = await _fetch_with_redirects(probe, "http://192.168.1.1:80/", policy=None)
    assert resp is None
    assert len(chain) == 1


def test_scope_policy_blocking_redirect_is_used_by_helper() -> None:
    # Explicitly: out-of-scope host cannot be authorized for http.
    out_of_scope = _scope(authorized=["10.0.0.0/29"])
    policy = ScopePolicy(out_of_scope)
    decision = policy.authorize("192.168.1.1", "safe-read-only", protocol="http", port=80)
    assert decision.allowed is False
