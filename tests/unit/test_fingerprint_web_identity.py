"""Regression tests: generic web surfaces must not be identified as cameras.

The motivating case is a consumer router/modem that answers every HTTP path with
the same GoAhead login page.  It previously scored as a WIFICAM camera because
path rules matched its catch-all 200s and the GoAhead ``loginuse`` field carried
camera-level weight.  No socket is opened here: the probe is a fake.
"""

from __future__ import annotations

import pytest

from kamkatz.core import kb
from kamkatz.core.models import Device, Service
from kamkatz.recon.fingerprint import Evidence, _collect_http

_ROUTER_PAGE = (
    "<html><head><title>Web Configurator</title></head>"
    "<body><form action='/login.cgi' method='post'>"
    "<input name='loginuse'><input type='password' name='loginpsw'>"
    "</form></body></html>"
)


class _Response:
    def __init__(self, status: int = 200, text: str = "", headers: dict[str, str] | None = None) -> None:
        self.status_code = status
        self.text = text
        self.content = text.encode()
        self.headers = headers or {}


class _CatchAllProbe:
    """Answers every URL with the same page, like the router did."""

    def __init__(self, page: str = _ROUTER_PAGE, headers: dict[str, str] | None = None) -> None:
        self.page = page
        self.headers = headers or {}
        self.requested: list[str] = []

    async def get(self, url: str) -> _Response:
        self.requested.append(url)
        return _Response(200, self.page, self.headers)


@pytest.mark.asyncio
async def test_catch_all_router_is_not_fingerprinted_as_a_camera() -> None:
    device = Device(host="192.168.1.1")
    service = Service(port=80, name="http")
    device.services.append(service)
    evidence = Evidence()
    probe = _CatchAllProbe(headers={"server": "WebServer/1.0 UPnP/1.0"})

    await _collect_http(device, service, probe, evidence, deep=True)

    assert evidence.catch_all is True
    assert service.extra.get("http_catch_all") is True
    vendor, score, _, _ = evidence.score()
    assert vendor == ""
    assert score == 0.0


def test_path_rules_are_ignored_when_the_server_is_catch_all() -> None:
    evidence = Evidence()
    evidence.catch_all = True
    evidence.paths["/system.ini"] = (200, "whatever the router serves")
    rule = kb.Rule(kind="path", value="/system.ini", weight=0.9)

    assert evidence._matches(rule) is False


def test_generic_goahead_login_field_is_not_camera_evidence() -> None:
    evidence = Evidence()
    evidence.bodies.append("loginuse loginpsw")

    vendor, score, _, _ = evidence.score()

    assert vendor == "" or score < kb.vendor_db().min_score


def test_upnp_internet_gateway_body_classifies_as_gateway() -> None:
    evidence = Evidence()
    evidence.bodies.append("InternetGatewayDevice WANIPConnection WANPPPConnection")

    assert evidence.guess_device_type() == "gateway"


def test_router_management_phrases_classify_as_gateway() -> None:
    evidence = Evidence()
    evidence.bodies.append("Port Forwarding / Virtual Server / DHCP Server settings")

    assert evidence.guess_device_type() == "gateway"


def test_camera_page_still_classifies_as_camera() -> None:
    evidence = Evidence()
    evidence.titles.append("IP Camera Web Interface")
    evidence.bodies.append("<html>network camera login</html>")

    assert evidence.guess_device_type() == "camera"


def test_short_brand_names_match_only_as_whole_tokens() -> None:
    from kamkatz.recon.fingerprint import _contains

    # ACTi used to match "authentication", "action" and "active" on any router.
    assert _contains("acti", "authentication enabled for admin action") is False
    assert _contains("acti", "ACTi camera firmware".lower()) is True
    assert _contains("acti", "vendor: acti/123") is True
    assert _contains("/doc/page/login.asp", "see /doc/page/login.asp here") is True
    assert _contains("loginuse", "input name='loginuse'") is True


def test_authentication_text_does_not_score_any_vendor() -> None:
    evidence = Evidence()
    evidence.bodies.append("Authentication required. Please select an action, then log in.")

    vendor, score, _, _ = evidence.score()

    assert vendor == ""
    assert score == 0.0
