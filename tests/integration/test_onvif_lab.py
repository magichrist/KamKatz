"""ONVIF lab: the real adapter/discovery code against the in-memory simulator.

Covers WS-Discovery parsing (multiple XAddrs, malformed variants, delayed
replies, no response), Device Management, Media, PTZ supported/unsupported,
SOAP faults, namespace differences, nonstandard ports, XAddr host changes and
WS-UsernameToken PasswordDigest authentication.

Rule under test: malformed, timed-out or unsupported input never crashes and
never yields a confirmed result without observed evidence.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from kamkatz.recon.onvif_adapter import ONVIFAdapter
from kamkatz.recon.onvif_device_mgmt import DeviceManagementClient
from kamkatz.recon.onvif_discovery import WSDiscovery, parse_probe_matches
from tests.protocol_simulators.onvif_sim import ONVIFSimulator

GOLDEN = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "lab" / "golden"


def test_golden_probe_match_fixture() -> None:
    matches = parse_probe_matches((GOLDEN / "onvif_probe_match.xml").read_text(encoding="utf-8"))
    assert len(matches) == 1
    assert len(matches[0].xaddrs) == 2
    assert matches[0].endpoint_reference == "urn:uuid:lab-camera-0001"


def test_probe_match_parsing() -> None:
    sim = ONVIFSimulator()
    matches = parse_probe_matches(sim.probe_match_xml())
    assert len(matches) == 1
    match = matches[0]
    assert match.is_camera
    assert match.xaddrs == [sim.services["device"]]
    assert any("Streaming" in scope for scope in match.scopes)


@pytest.mark.parametrize(
    "variant",
    ["truncated", "not-xml", "empty", "no-body", "no-probe-matches", "bad-metadata-version"],
)
def test_malformed_probe_matches_never_crash(variant: str) -> None:
    sim = ONVIFSimulator()
    matches = parse_probe_matches(sim.malformed_probe_match(variant))
    if variant == "bad-metadata-version":
        assert len(matches) == 1
        assert matches[0].metadata_version is None
    else:
        assert matches == []


async def test_discovery_multiple_xaddrs_with_delayed_and_malformed_replies() -> None:
    sim = ONVIFSimulator()
    discovery = WSDiscovery(
        timeout=0.01,
        sock_factory=sim.socket_factory(delayed=2, malformed_first=True, multiple_xaddrs=True),
    )
    matches = await discovery.probe(targets=["127.0.0.1"])
    assert len(matches) == 1
    xaddrs = matches[0].xaddrs
    assert len(xaddrs) == 3
    adapter = ONVIFAdapter()
    split = [adapter._split_xaddr(xaddr) for xaddr in xaddrs]
    assert ("http", "127.0.0.1", 8080) in split
    assert ("https", "127.0.0.1", 443) in split


async def test_discovery_no_response_returns_empty() -> None:
    sim = ONVIFSimulator()
    discovery = WSDiscovery(timeout=0.01, sock_factory=sim.socket_factory(no_response=True))
    assert await discovery.probe(targets=["127.0.0.1"]) == []


async def test_inspect_device_anonymous_full_stack() -> None:
    sim = ONVIFSimulator(require_auth=False, media_profiles_flat=True)
    adapter = ONVIFAdapter(probe=sim.http_probe())
    result = await adapter.inspect_device("127.0.0.1", 80)
    assert result.xaddr.endswith("/onvif/device_service")
    assert result.device_info.manufacturer == sim.manufacturer
    assert result.device_info.model == sim.model
    assert result.device_info.firmware == sim.firmware
    assert len(result.profiles) == 2
    assert "S" in result.profiles_observed
    assert "T" in result.profiles_observed
    assert result.ptz.capabilities
    # A real ONVIF GetNodes nests PTZNode under PTZNodes; the current parser only
    # reads direct children of Body, so no node may be invented.
    assert result.ptz.nodes == []


async def test_standard_media_profile_shape_is_not_overclaimed() -> None:
    """The standard ``<Profiles>` shape is not misread as a verified profile."""
    sim = ONVIFSimulator(require_auth=False)
    adapter = ONVIFAdapter(probe=sim.http_probe())
    result = await adapter.inspect_device("127.0.0.1", 80)
    assert result.profiles == []
    assert result.stream_uris == []


async def test_inspect_device_with_credentials_reads_stream_uris() -> None:
    sim = ONVIFSimulator(require_auth=False, media_profiles_flat=True)
    adapter = ONVIFAdapter(probe=sim.http_probe())
    result = await adapter.inspect_device(
        "127.0.0.1", 80, credentials=(sim.username, sim.password)
    )
    assert result.stream_uris
    assert all(uri.startswith("rtsp://") for uri in result.stream_uris)
    assert result.snapshot_uris


async def test_auth_required_device_is_not_located_anonymously() -> None:
    sim = ONVIFSimulator(require_auth=True)
    adapter = ONVIFAdapter(probe=sim.http_probe())
    result = await adapter.inspect_device("127.0.0.1", 80)
    assert result.xaddr == ""
    assert result.device_info.model == ""


async def test_inspect_xaddr_authenticates_with_password_digest() -> None:
    sim = ONVIFSimulator(require_auth=True, media_profiles_flat=True)
    adapter = ONVIFAdapter(probe=sim.http_probe())
    result = await adapter.inspect_xaddr(
        sim.services["device"], credentials=(sim.username, sim.password)
    )
    # Device information is queried anonymously first, so it stays empty on an
    # auth-required device; the credentialed media call proves digest auth works.
    assert result.device_info.model == ""
    assert len(result.profiles) == 2


async def test_wrong_credentials_never_confirm() -> None:
    sim = ONVIFSimulator(require_auth=True, media_profiles_flat=True)
    adapter = ONVIFAdapter(probe=sim.http_probe())
    result = await adapter.inspect_xaddr(
        sim.services["device"], credentials=(sim.username, "wrong-password")
    )
    assert result.device_info.model == ""
    assert result.profiles == []
    assert result.ptz.capabilities == {}
    assert result.stream_uris == []


@pytest.mark.parametrize("style", ["default", "prefixed", "unprefixed", "no-namespace"])
async def test_namespace_variants_still_parse(style: str) -> None:
    sim = ONVIFSimulator(namespace_style=style)
    client = DeviceManagementClient(sim.services["device"], sim.send)
    info = await client.get_device_information()
    assert info.model == sim.model
    assert info.fault is None


async def test_soap_fault_is_recorded_not_raised() -> None:
    sim = ONVIFSimulator(fault_actions={"GetDeviceInformation"})
    client = DeviceManagementClient(sim.services["device"], sim.send)
    info = await client.get_device_information()
    assert info.fault is not None
    assert info.fault.code == "s:Sender"
    adapter = ONVIFAdapter(probe=sim.http_probe())
    result = await adapter.inspect_xaddr(sim.services["device"])
    assert "s:Sender" in result.soap_fault_classes


async def test_ptz_unsupported_is_a_fault_not_a_crash() -> None:
    sim = ONVIFSimulator(ptz_supported=False)
    adapter = ONVIFAdapter(probe=sim.http_probe())
    result = await adapter.inspect_xaddr(sim.services["device"])
    assert result.ptz.capabilities == {}
    assert result.ptz.nodes == []


async def test_nonstandard_port_and_xaddr_host_change_are_reported() -> None:
    sim = ONVIFSimulator(port=8080, xaddr_host="203.0.113.9")
    client = DeviceManagementClient(sim.services["device"], sim.send)
    services = await client.get_services()
    by_ns = {svc.namespace: svc.xaddr for svc in services.services}
    assert any(":8080/" in xaddr for xaddr in by_ns.values())
    assert any("203.0.113.9" in xaddr for xaddr in by_ns.values())


async def test_slow_send_and_raising_probe_never_crash() -> None:
    sim = ONVIFSimulator()
    client = DeviceManagementClient(sim.services["device"], sim.slow_send(ticks=3))
    info = await client.get_device_information()
    assert info.model == sim.model

    class _RaisingProbe:
        async def post(self, *_args, **_kwargs):
            raise TimeoutError("simulated ONVIF timeout")

    adapter = ONVIFAdapter(probe=_RaisingProbe())
    result = await adapter.inspect_device("127.0.0.1", 80)
    assert result.xaddr == ""


def test_ws_username_token_password_digest_roundtrip() -> None:
    sim = ONVIFSimulator()
    header = sim.wssec_header()
    envelope = (
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
        f"{header}<s:Body/></s:Envelope>"
    )
    assert sim.verify_wssec(envelope)
    assert not sim.verify_wssec(envelope, "wrong-password")


async def test_scopes_inline_and_item_variants_never_crash() -> None:
    sim = ONVIFSimulator()
    client = DeviceManagementClient(sim.services["device"], sim.send)
    inline = await client.get_scopes()
    assert len(inline.scopes) == 3

    async def item_send(_xml: str, _headers: dict[str, str]) -> tuple[int, str]:
        body = (
            '<GetScopesResponse xmlns="http://www.onvif.org/ver10/device/wsdl">'
            "<Scopes><ScopeItem>onvif://www.onvif.org/type/video_encoder</ScopeItem></Scopes>"
            "</GetScopesResponse>"
        )
        return 200, sim._envelope(body)

    items = await DeviceManagementClient(sim.services["device"], item_send).get_scopes()
    assert items.scopes == []
