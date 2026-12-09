"""Regression tests for the generic admin/config checks.

A router login page that happens to mention users and passwords is not
"configuration data returned without authentication", and a catch-all web
server cannot make any path-based admin check fire.
"""

from __future__ import annotations

import pytest

from kamkatz.checks.base import CheckContext
from kamkatz.checks.generic import _looks_like_config, unauth_admin
from kamkatz.core.models import Device, Service
from kamkatz.core.net import NetConfig

_ROUTER_PAGE = (
    "<html><head><title>Web Configurator</title></head><body>"
    "<form action='/login.cgi'><input name='loginuse'>"
    "<input type='password' name='loginpsw'></form>"
    "admin user password"
    "</body></html>"
)


class _Response:
    def __init__(self, status: int = 200, text: str = "") -> None:
        self.status_code = status
        self.text = text
        self.content = text.encode()
        self.headers: dict[str, str] = {}


class _Probe:
    def __init__(self, page: str) -> None:
        self.page = page

    async def get(self, url: str) -> _Response:
        return _Response(200, self.page)


def _ctx(page: str) -> CheckContext:
    device = Device(host="192.168.1.1")
    device.services.append(Service(port=80, name="http"))
    return CheckContext(device=device, probe=_Probe(page), cfg=NetConfig())


def test_login_page_is_not_configuration_data() -> None:
    assert _looks_like_config(_ROUTER_PAGE) is False


def test_plain_error_page_is_not_configuration_data() -> None:
    assert _looks_like_config("<html><body>404 not found</body></html>") is False


def test_ini_configuration_is_configuration_data() -> None:
    assert _looks_like_config("[users]\nadmin=password123\nuser=guest\n") is True


def test_json_configuration_is_configuration_data() -> None:
    assert _looks_like_config('{"admin": {"user": "root", "pass": "x"}}') is True


@pytest.mark.asyncio
async def test_catch_all_server_never_triggers_unauth_admin() -> None:
    # Even a config-looking body served for every path is not evidence that a
    # specific administrative endpoint leaked data.
    ctx = _ctx("[users]\nadmin=password123\nuser=guest\n")

    assert await unauth_admin(ctx) == []


@pytest.mark.asyncio
async def test_distinct_config_response_still_triggers_unauth_admin() -> None:
    class _MixedProbe:
        async def get(self, url: str) -> _Response:
            if "kamkatz-probe-nonexistent" in url:
                return _Response(200, "<html><body>default page</body></html>")
            return _Response(200, "[users]\nadmin=password123\nuser=guest\n")

    device = Device(host="192.168.1.1")
    device.services.append(Service(port=80, name="http"))
    ctx = CheckContext(device=device, probe=_MixedProbe(), cfg=NetConfig())

    findings = await unauth_admin(ctx)

    assert len(findings) == 1
    assert findings[0].severity.value == "critical"
