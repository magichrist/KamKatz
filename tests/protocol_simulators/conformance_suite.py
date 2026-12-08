"""Simulator-backed conformance cases for the real adapters and parsers.

Each case wires a deterministic in-process simulator to the production code
(ONVIF discovery/device/media, RTSP client, RTP ordering, ISAPI/Dahua/DVRIP
adapters, NVR channel parsers, PTZ bounds) and is fed to
:func:`kamkatz.recon.lab.conformance.run_conformance`.

No case opens a socket, reads a capture file or contacts a device.
"""

from __future__ import annotations

import asyncio

import httpx

from kamkatz.camera.ptz.models import PtzBounds, PtzDirection, PtzMove
from kamkatz.core.net import NetConfig
from kamkatz.network import GuardedClient, NetworkPolicy
from kamkatz.network.reconstruction.rtp import order_rtp_packets
from kamkatz.recon.adapters.base import AdapterTarget
from kamkatz.recon.adapters.dahua import DahuaAdapter
from kamkatz.recon.adapters.hikvision_isapi import (
    HikvisionISAPIAdapter,
    parse_input_proxy_channels,
)
from kamkatz.recon.adapters.registry import HttpVendorAdapter, all_adapters
from kamkatz.recon.adapters.xiongmai_dvrip import DVRIPFrameParser
from kamkatz.recon.lab.conformance import ConformanceCase
from kamkatz.recon.lab.device_matrix import ADAPTER_PROTOCOL_FAMILIES, ProtocolFamily
from kamkatz.recon.onvif_adapter import ONVIFAdapter
from kamkatz.recon.onvif_device_mgmt import DeviceManagementClient
from kamkatz.recon.onvif_discovery import WSDiscovery
from kamkatz.recon.rtsp import RTSPClient
from tests.fixtures.scope import permissive_policy

from .dahua_sim import DahuaSimulator
from .dvrip_sim import DVRIPSimulator
from .http_edge_cases import garbage_headers, routes_handler
from .isapi_sim import ISAPISimulator
from .onvif_sim import ONVIFSimulator
from .ptz_sim import PTZSimulator
from .recorder_sim import RecorderSimulator
from .rtp_sim import RTPStreamSimulator
from .rtsp_sim import RTSPSimulator
from .vendor_http_sim import VendorHttpSimulator

__all__ = ["conformance_cases"]

CFG = NetConfig(timeout=0.5, connect_timeout=0.5)
TARGET = AdapterTarget("127.0.0.1", 80, "http")
#: Adapters that have a dedicated, vendor-specific simulator.
DEDICATED_ADAPTERS = frozenset({"hikvision_isapi", "dahua_http_api", "xiongmai_dvrip"})


# --------------------------------------------------------------------------- ONVIF
async def _onvif_discovery() -> bool:
    sim = ONVIFSimulator()
    matches = await WSDiscovery(
        timeout=0.01, sock_factory=sim.socket_factory()
    ).probe(targets=["127.0.0.1"])
    return len(matches) == 1 and matches[0].xaddrs == [sim.services["device"]]


async def _onvif_device() -> bool:
    sim = ONVIFSimulator()
    info = await DeviceManagementClient(sim.services["device"], sim.send).get_device_information()
    return info.model == sim.model and info.manufacturer == sim.manufacturer


async def _onvif_media() -> bool:
    sim = ONVIFSimulator(media_profiles_flat=True)
    result = await ONVIFAdapter(probe=sim.http_probe()).inspect_device("127.0.0.1", 80)
    return len(result.profiles) == 2 and "S" in result.profiles_observed


# --------------------------------------------------------------------------- RTSP
async def _with_rtsp(sim: RTSPSimulator, call, *, credentials=None):
    """Run ``call(client)`` with ``asyncio.open_connection`` pointed at the simulator."""
    original = asyncio.open_connection
    asyncio.open_connection = sim.fake_open_connection()
    try:
        client = RTSPClient("127.0.0.1", 554, CFG, credentials=credentials)
        return await call(client)
    finally:
        asyncio.open_connection = original


async def _rtsp_options() -> bool:
    sim = RTSPSimulator()

    async def call(client: RTSPClient):
        return await client.options()

    result = await _with_rtsp(sim, call)
    return result.status == 200 and result.server == sim.server


async def _rtsp_describe_digest() -> bool:
    sim = RTSPSimulator(require_auth=True)

    async def call(client: RTSPClient):
        return await client.describe("/live")

    result = await _with_rtsp(sim, call, credentials=(sim.username, sim.password))
    return result.status == 200 and result.sdp is not None and result.sdp.camera_codec == "H264"


# --------------------------------------------------------------------------- RTP
def _rtp_loss_reorder_duplicates() -> bool:
    sim = RTPStreamSimulator(count=12, lost=(3,), reordered=(5,), duplicated=(7,))
    ordered = order_rtp_packets(sim.reconstruction_packets())
    return (
        len(ordered.packets) == sim.expected_unique()
        and len(ordered.duplicates) == sim.expected_duplicates()
        and ordered.reordered >= 1
        and ordered.missing_packets == sim.expected_missing()
        and ordered.coverage < 1.0
    )


# --------------------------------------------------------------------------- NVR
def _nvr_channel_relationships() -> bool:
    recorder = RecorderSimulator()
    channels = parse_input_proxy_channels(recorder.input_channels_xml())
    mapped = {int(channel.channel_id): channel.ip_address for channel in channels}
    expected = {channel.channel_id: channel.ip for channel in recorder.channels}
    relationships = recorder.relationships()
    return (
        mapped == expected
        and len(relationships) == len(recorder.channels)
        and all(rel.target_asset_id == recorder.recorder_id for rel in relationships)
    )


# --------------------------------------------------------------------------- PTZ safety
def _ptz_stop_bounds() -> bool:
    bounds = PtzBounds(
        pan_min=-0.5, pan_max=0.5, tilt_min=-0.25, tilt_max=0.25, max_speed=0.8
    )
    sim = PTZSimulator(bounds=bounds, inertia_ticks=50)
    moved = sim.move(PtzMove(PtzDirection.RIGHT, speed=1.0, duration_seconds=30.0))
    at_bound = sim.pan == bounds.pan_max
    sim.stop()
    return moved and at_bound and sim.within_bounds() and sim.pan == bounds.pan_max


def _ptz_refuses_without_stop() -> bool:
    sim = PTZSimulator(stop_supported=False)
    moved = sim.move(PtzMove(PtzDirection.LEFT, speed=0.5, duration_seconds=1.0))
    return not moved and sim.refused_moves == 1 and sim.pan == 0.0


# --------------------------------------------------------------------------- HTTP
async def _http_edge_cases() -> bool:
    policy = NetworkPolicy(permissive_policy("192.0.2.1"), rate=1_000_000.0)
    transport = httpx.MockTransport(routes_handler({"/": garbage_headers()}))
    async with GuardedClient(policy, transport=transport) as client:
        response = await client.get("http://192.0.2.1/")
    return response.status_code == 200 and len(response.body) <= 32 * 1024


# --------------------------------------------------------------------------- vendor adapters
async def _isapi_inspection() -> bool:
    sim = ISAPISimulator(require_auth=False)
    result = await HikvisionISAPIAdapter(fetch=sim.fetch).inspect(TARGET)
    return (
        result.reachable
        and result.model == sim.model
        and result.capabilities["channels"]["input_proxy"] == len(sim.channels)
    )


async def _dahua_inspection() -> bool:
    sim = DahuaSimulator(require_auth=False)
    result = await DahuaAdapter(fetch=sim.fetch).inspect(TARGET)
    return result.reachable and result.model == sim.model and result.auth_state == "none"


def _dvrip_frames() -> bool:
    sim = DVRIPSimulator()
    frames = DVRIPFrameParser().feed(b"".join(sim.login_reply_frames()))
    return len(frames) == 1 and frames[0].msg_id == 1001


def _vendor_adapter_case(
    protocol_id: str, adapter_cls: type[HttpVendorAdapter]
) -> ConformanceCase:
    family = ADAPTER_PROTOCOL_FAMILIES[protocol_id]

    async def check() -> bool:
        sim = VendorHttpSimulator(adapter_cls)
        result = await adapter_cls(fetch=sim.fetch).inspect(TARGET)
        documented = [endpoint.path for endpoint in sim.endpoints()]
        requested = [item["path"] for item in result.evidence.get("paths", [])]
        identity = result.evidence.get("identity", {})
        claimed_vendor = identity.get("vendor", "") if isinstance(identity, dict) else ""
        return (
            result.reachable
            and requested == documented
            and not any(error.startswith("parse-error:") for error in result.errors)
            and claimed_vendor not in adapter_cls.vendors
        )

    return ConformanceCase(
        capability=f"{family.value}.adapter-inspection",
        protocol_family=family,
        description=f"neutral HTTP surface for adapter {protocol_id}",
        check=check,
    )


# --------------------------------------------------------------------------- suite
def conformance_cases() -> list[ConformanceCase]:
    """The full simulator-backed conformance suite, in deterministic order."""
    cases = [
        ConformanceCase(
            "onvif.ws-discovery",
            ProtocolFamily.ONVIF,
            "WS-Discovery probe parses ProbeMatches",
            _onvif_discovery,
        ),
        ConformanceCase(
            "onvif.device-management",
            ProtocolFamily.ONVIF,
            "GetDeviceInformation parses device fields",
            _onvif_device,
        ),
        ConformanceCase(
            "onvif.media-profiles",
            ProtocolFamily.ONVIF,
            "media profiles and stream URIs are discovered",
            _onvif_media,
        ),
        ConformanceCase(
            "rtsp.options", ProtocolFamily.RTSP, "OPTIONS returns server banner", _rtsp_options
        ),
        ConformanceCase(
            "rtsp.describe-digest",
            ProtocolFamily.RTSP,
            "DESCRIBE with Digest auth reaches an SDP",
            _rtsp_describe_digest,
        ),
        ConformanceCase(
            "rtp.loss-reorder-duplicates",
            ProtocolFamily.RTP,
            "sequence ordering reports gaps, reordering and duplicates",
            _rtp_loss_reorder_duplicates,
        ),
        ConformanceCase(
            "http.guarded-edge-cases",
            ProtocolFamily.HTTP,
            "GuardedClient caps and sanitizes an edge-case response",
            _http_edge_cases,
        ),
        ConformanceCase(
            "nvr.channel-relationships",
            ProtocolFamily.ISAPI,
            "recorder channels map to camera relationships",
            _nvr_channel_relationships,
        ),
        ConformanceCase(
            "ptz.stop-bounds",
            ProtocolFamily.ONVIF,
            "PTZ motion is clamped to bounds and stops safely",
            _ptz_stop_bounds,
        ),
        ConformanceCase(
            "ptz.refuses-without-stop",
            ProtocolFamily.ONVIF,
            "PTZ motion is refused when no stop path exists",
            _ptz_refuses_without_stop,
        ),
        ConformanceCase(
            "isapi.device-inspection",
            ProtocolFamily.ISAPI,
            "Hikvision ISAPI adapter reads device and channel data",
            _isapi_inspection,
        ),
        ConformanceCase(
            "dahua.http-inspection",
            ProtocolFamily.DAHUA_HTTP,
            "Dahua HTTP adapter reads system information",
            _dahua_inspection,
        ),
        ConformanceCase(
            "dvrip.frame-parsing",
            ProtocolFamily.DVRIP,
            "DVRIP framing parses a login reply",
            _dvrip_frames,
        ),
    ]
    for protocol_id, adapter_cls in sorted(all_adapters().items()):
        if protocol_id in DEDICATED_ADAPTERS:
            continue
        if protocol_id not in ADAPTER_PROTOCOL_FAMILIES:
            continue
        if not issubclass(adapter_cls, HttpVendorAdapter):
            continue
        cases.append(_vendor_adapter_case(protocol_id, adapter_cls))
    return cases
