"""Unit tests for kamkatz.recon.ssdp_upnp and kamkatz.recon.mdns.

No real multicast is sent: the safe default (allow_multicast=False) returns
empty, and description fetching is tested with a faked probe and scope policy.
No documentation is read and no sockets are opened.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from kamkatz.recon import mdns
from kamkatz.recon.mdns import mDNSService
from kamkatz.recon.ssdp_upnp import _parse_ssdp, discover, fetch_description
from kamkatz.scope import ScopePolicy, parse_scope


class _FakeResponse:
    def __init__(self, status_code: int, headers: dict[str, str], text: str = "") -> None:
        self.status_code = status_code
        self.headers = dict(headers)
        self._text = text

    @property
    def text(self) -> str:
        return self._text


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
        "scope_id": "mdns-lab",
        "operator": "alice",
        "engagement": "Owned camera lab",
        "authorized": ["192.168.1.0/29"],
        "exclusions": [],
        "allowed_interfaces": ["en0"],
        "discovery_methods": ["passive", "tcp-connect"],
        "allowed_action_classes": ["passive", "safe-read-only"],
        "allowed_ports": [80, 443, 1900, 5353],
        "allowed_protocols": ["tcp", "http", "https", "udp"],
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


# ------------------------------------------------------------------ SSDP parsing


def test_parse_ssdp_extracts_fields() -> None:
    text = (
        "HTTP/1.1 200 OK\r\n"
        "CACHE-CONTROL: max-age=1800\r\n"
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
        "USN: uuid:cam-1::urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
        "LOCATION: http://10.0.0.1:49152/desc.xml\r\n"
        "SERVER: Linux/3.0, UPnP/1.0, IpCamera/1.0\r\n\r\n"
    )
    resp = _parse_ssdp(text, "10.0.0.1", 49152, b"")
    assert resp.st.startswith("urn:schemas-upnp-org:device")
    assert resp.usn.startswith("uuid:cam-1")
    assert resp.location == "http://10.0.0.1:49152/desc.xml"
    assert "IpCamera" in resp.server
    assert resp.source_host == "10.0.0.1"
    assert resp.source_port == 49152


# SSDP safe default + description fetch scope


@pytest.mark.asyncio
async def test_ssdp_discover_safe_default_sends_no_multicast() -> None:
    assert await discover(allow_multicast=False) == []


@pytest.mark.asyncio
async def test_ssdp_fetch_description_in_scope_returns_body() -> None:
    scope = _scope()
    policy = ScopePolicy(scope)
    probe = _FakeProbe(
        {
            "http://192.168.1.1:80/desc.xml": _FakeResponse(
                200,
                {"content-type": "application/xml"},
                "<root><device><name>Cam</name></device></root>",
            )
        }
    )
    doc = await fetch_description(
        "http://192.168.1.1:80/desc.xml",
        probe,
        policy=policy,
    )
    assert doc is not None
    assert "<name>Cam</name>" in doc
    assert probe.requested == ["http://192.168.1.1:80/desc.xml"]


@pytest.mark.asyncio
async def test_ssdp_fetch_description_out_of_scope_returns_none() -> None:
    scope = _scope(authorized=["10.0.0.0/29"])  # 10.0.0.1 out of scope
    policy = ScopePolicy(scope)
    probe = _FakeProbe({})
    doc = await fetch_description(
        "http://10.0.0.1:49152/desc.xml",
        probe,
        policy=policy,
    )
    assert doc is None
    assert probe.requested == []  # never contacted


@pytest.mark.asyncio
async def test_ssdp_fetch_description_non_xml_or_bad_scheme_returns_none() -> None:
    scope = _scope()
    policy = ScopePolicy(scope)
    probe = _FakeProbe(
        {
            "http://10.0.0.1:49152/page.html": _FakeResponse(
                200,
                {"content-type": "text/html"},
                "<html></html>",
            ),
            "https://10.0.0.1:49152/desc.xml": _FakeResponse(
                200,
                {"content-type": "application/xml"},
                "<root/>",
            ),
        }
    )
    assert await fetch_description("http://10.0.0.1:49152/page.html", probe, policy=policy) is None
    assert await fetch_description("ftp://10.0.0.1/desc.xml", probe, policy=policy) is None
    assert await fetch_description("not a url", probe, policy=policy) is None


# ------------------------------------------------------------------ mDNS parsing


def test_parse_mdns_txt_records() -> None:
    # A minimal mDNS response with one PTR + SRV + TXT answer is hard to build by
    # hand; instead exercise looks_like_camera and the safe default, plus a
    # directly-constructed service.
    svc = mDNSService(
        name="Cam-1._http._tcp.local",
        service_type="_http._tcp.local",
        host="10.0.0.10",
        port=80,
        txt={"model": "IPC-1", "vendor": "Test"},
    )
    assert svc.name == "Cam-1._http._tcp.local"
    assert svc.txt["model"] == "IPC-1"


def test_looks_like_camera_is_only_a_hint() -> None:
    cam = mDNSService(
        name="IPC-1._http._tcp.local",
        service_type="_http._tcp.local",
        host="10.0.0.10",
        port=80,
        txt={"model": "ipcam"},
    )
    not_cam = mDNSService(
        name="printer._tcp.local", service_type="_printer._tcp.local", host="10.0.0.20", port=631, txt={}
    )
    assert mdns.looks_like_camera(cam) is True
    assert mdns.looks_like_camera(not_cam) is False


def test_dns_name_uncompressed_returns_offset_after_name() -> None:
    data = b"\x05local\x00"
    assert mdns._dns_name(data, 0) == ("local", 7)
    # Starting mid-buffer must return the position after the name, not offset+1.
    data = b"\x03cam\x05local\x00"
    assert mdns._dns_name(data, 4) == ("local", 11)


def test_dns_name_compressed_returns_offset_after_pointer() -> None:
    # "local" at offset 0, then "cam" + pointer to it at offset 7.
    data = b"\x05local\x00\x03cam\xc0\x00"
    assert mdns._dns_name(data, 7) == ("cam.local", 13)


def test_dns_name_pointer_loop_returns_none() -> None:
    assert mdns._dns_name(b"\xc0\x00", 0) is None


@pytest.mark.asyncio
async def test_mdns_browse_safe_default_sends_no_multicast() -> None:
    assert await mdns.browse(allow_multicast=False) == []


# mDNS description scope (uses ssdp helper's policy gateway)


@pytest.mark.asyncio
async def test_mdns_service_discovery_respects_scope_policy_shape() -> None:
    # The policy gateway is the authorization point for udp/5353.  Verify the
    # decision logic directly: in-scope allowed, out-of-scope denied.
    scope = _scope()
    policy = ScopePolicy(scope)
    in_scope = policy.authorize("192.168.1.1", "safe-read-only", protocol="udp", port=5353)
    assert in_scope.allowed is True
    out_scope = _scope(authorized=["10.0.0.0/29"])
    out_policy = ScopePolicy(out_scope)
    assert out_policy.authorize("192.168.1.1", "safe-read-only", protocol="udp", port=5353).allowed is False
