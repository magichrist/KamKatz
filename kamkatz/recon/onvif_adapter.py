"""Unified ONVIF protocol adapter.

Implements the protocol adapter contract from ``docs/.../spec/07`` (module
contracts): a stable ``protocol_id`` and schema version, declared device roles
and transport requirements, discovery and fingerprint operations, capability
extraction, safe read-only operations, and version-gated profile conformance.

The adapter is safe by default: WS-Discovery multicast is off, only read-only
SOAP calls are issued, and no PTZ movement, stream capture, config write or I/O
toggle is ever performed.

It is transport-agnostic where useful: WS-Discovery accepts an injected socket
factory and the SOAP clients accept an injected ``send`` callable, so the whole
adapter can be exercised without the network.  It also satisfies the
``ReconPipeline`` stage-2/stage-5 integration point: ``adapter()`` returns
``list[recon.models.Service]``.
"""

from __future__ import annotations

import asyncio
import re
import socket
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from kamkatz.fingerprint.onvif_conformance import (
    ConformanceListing,
    from_ws_discovery,
    resolve,
)

from . import models
from .adapters.base import AdapterUnsupportedOperation
from .onvif_device_mgmt import DeviceInfo, DeviceManagementClient
from .onvif_discovery import WSDiscovery
from .onvif_media import MediaClient, MediaProfile
from .onvif_ptz import (
    AnalyticsClient,
    AnalyticsResult,
    DeviceIOClient,
    DeviceIOResult,
    EventsClient,
    EventsResult,
    ImagingClient,
    ImagingResult,
    PTZClient,
    PTZResult,
    RecordingClient,
    RecordingResult,
    ReplayClient,
    ReplayResult,
)

PROTOCOL_ID = "onvif"
SCHEMA_VERSION = "1.0.0"

#: Device roles an ONVIF endpoint can imply.
DEVICE_ROLES = (
    models.DeviceRole.CAMERA,
    models.DeviceRole.PTZ,
    models.DeviceRole.ENCODER,
    models.DeviceRole.DVR,
    models.DeviceRole.NVR,
)

#: Transport requirements.
TRANSPORTS = ("http", "https", "udp-ws-discovery")

ONVIF_PATHS = ("/onvif/device_service", "/onvif/services", "/onvif/device", "/onvif/Device")

# Profile letters: S = core/media/PTZ, T = streaming/media2,
# G = recording/replay, M = metadata/events.
PROFILE_LETTERS = ("S", "T", "G", "M")

#: What each ONVIF service is allowed to do.  ``supported`` operations are
#: read-only; ``unsupported`` operations are refused explicitly (many of them are
#: state-changing and are never issued).  "Unknown" service support is not
#: claimed: a service only appears here when the adapter has a client for it.
SERVICE_CAPABILITIES: dict[str, dict[str, tuple[str, ...]]] = {
    "device": {
        "supported": (
            "get_device_information",
            "get_services",
            "get_capabilities",
            "get_scopes",
            "get_network_interfaces",
            "get_system_date_and_time",
        ),
        "unsupported": (
            "reboot",
            "factory_default",
            "set_system_date_and_time",
            "upgrade_firmware",
            "set_network_interfaces",
        ),
    },
    "media": {
        "supported": (
            "get_profiles",
            "get_stream_uri",
            "get_snapshot_uri",
            "get_video_encoder_configurations",
        ),
        "unsupported": (
            "set_video_encoder_configuration",
            "create_profile",
            "delete_profile",
        ),
    },
    "ptz": {
        "supported": (
            "get_nodes",
            "get_node_spaces",
            "get_status",
            "get_presets",
            "get_service_capabilities",
        ),
        "unsupported": (
            "continuous_move",
            "relative_move",
            "absolute_move",
            "goto_preset",
            "set_preset",
            "remove_preset",
            "stop",
        ),
    },
    "imaging": {
        "supported": ("get_imaging_options", "get_service_capabilities"),
        "unsupported": ("set_imaging_settings", "focus_move"),
    },
    "events": {
        "supported": ("get_event_properties", "get_service_capabilities"),
        "unsupported": (
            "create_pullpoint_subscription",
            "renew_subscription",
            "unsubscribe",
        ),
    },
    "analytics": {
        "supported": ("get_supported_analytics_modules", "get_service_capabilities"),
        "unsupported": (
            "create_analytics_rule",
            "delete_analytics_rule",
            "modify_analytics_rule",
        ),
    },
    "recording": {
        "supported": ("get_recording_service_capabilities",),
        "unsupported": (
            "start_recording",
            "stop_recording",
            "create_recording_job",
            "delete_recording_job",
        ),
    },
    "replay": {
        "supported": ("get_replay_service_capabilities",),
        "unsupported": ("start_replay", "stop_replay"),
    },
    "deviceio": {
        "supported": ("get_deviceio_service_capabilities",),
        "unsupported": ("set_relay_output_settings", "set_auxiliary_command"),
    },
}

#: Every read-only operation the adapter may issue, across services.
SUPPORTED_OPERATIONS: tuple[str, ...] = tuple(
    sorted({op for entry in SERVICE_CAPABILITIES.values() for op in entry["supported"]})
)
#: Every operation the adapter explicitly refuses.
UNSUPPORTED_OPERATIONS: tuple[str, ...] = tuple(
    sorted({op for entry in SERVICE_CAPABILITIES.values() for op in entry["unsupported"]})
)


def _local(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _parse_version(text: str) -> str | None:
    """Best-effort ONVIF version string (e.g. ``10.20``) from a version token."""
    if not text:
        return None
    digits = re.findall(r"\d+", text)
    if len(digits) >= 2:
        return f"{digits[0]}.{digits[1]}"
    if digits:
        return digits[0]
    return None


@dataclass(slots=True)
class DiscoveredEndpoint:
    """One endpoint discovered by WS-Discovery."""

    host: str
    port: int
    xaddr: str
    scheme: str
    types: list[str] = field(default_factory=list)
    scopes: list[str] = field(default_factory=list)
    endpoint_reference: str = ""


@dataclass(slots=True)
class ServiceEvidence:
    """Recorded evidence for one ONVIF service endpoint."""

    name: str
    namespace: str
    xaddr: str
    version: str | None = None
    auth_result: str = "not-tested"  # anonymous-ok | auth-required | auth-failed | not-tested
    soap_fault_class: str | None = None  # Sender | Receiver | None
    capabilities: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class ONVIFDeviceResult:
    """Full read-only inspection result for one ONVIF device."""

    host: str
    xaddr: str
    scheme: str
    device_info: DeviceInfo = field(default_factory=DeviceInfo)
    services: list[ServiceEvidence] = field(default_factory=list)
    profiles: list[MediaProfile] = field(default_factory=list)
    stream_uris: list[str] = field(default_factory=list)
    snapshot_uris: list[str] = field(default_factory=list)
    ptz: PTZResult = field(default_factory=PTZResult)
    imaging: ImagingResult = field(default_factory=ImagingResult)
    events: EventsResult = field(default_factory=EventsResult)
    analytics: AnalyticsResult = field(default_factory=AnalyticsResult)
    recording: RecordingResult = field(default_factory=RecordingResult)
    replay: ReplayResult = field(default_factory=ReplayResult)
    deviceio: DeviceIOResult = field(default_factory=DeviceIOResult)
    profiles_claimed: list[str] = field(default_factory=list)
    profiles_observed: list[str] = field(default_factory=list)
    soap_fault_classes: list[str] = field(default_factory=list)
    conformance: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host,
            "xaddr": self.xaddr,
            "scheme": self.scheme,
            "device_info": {
                "manufacturer": self.device_info.manufacturer,
                "model": self.device_info.model,
                "firmware": self.device_info.firmware,
                "serial": self.device_info.serial,
                "hardware_id": self.device_info.hardware_id,
            },
            "services": [
                {
                    "name": s.name,
                    "namespace": s.namespace,
                    "xaddr": s.xaddr,
                    "version": s.version,
                    "auth_result": s.auth_result,
                    "soap_fault_class": s.soap_fault_class,
                    "capabilities": s.capabilities,
                }
                for s in self.services
            ],
            "profiles_claimed": list(self.profiles_claimed),
            "profiles_observed": list(self.profiles_observed),
            "soap_fault_classes": list(self.soap_fault_classes),
            "conformance": dict(self.conformance),
        }


class ONVIFAdapter:
    """Unified read-only ONVIF adapter.

    Parameters
    ----------
    probe:
        :class:`kamkatz.core.net.HttpProbe` used for SOAP calls.  When
        ``None`` only discovery (which can be socket-faked) works.
    cfg:
        :class:`kamkatz.core.net.NetConfig` for timeouts.
    multicast:
        Enable WS-Discovery multicast.  Disabled by default (safe).
    interfaces:
        Local interface IPs for WS-Discovery.
    cancellation:
        Optional cancellation event.
    read_only:
        Enforced read-only mode (always True; kept explicit for the contract).
    """

    protocol_id = PROTOCOL_ID
    schema_version = SCHEMA_VERSION

    def __init__(
        self,
        *,
        probe: Any | None = None,
        cfg: Any | None = None,
        multicast: bool = False,
        interfaces: list[str] | None = None,
        cancellation: asyncio.Event | None = None,
        read_only: bool = True,
        sock_factory: Callable[[int, int], socket.socket] | None = None,
    ) -> None:
        self.probe = probe
        self.cfg = cfg
        self.multicast = multicast
        self.interfaces = list(interfaces or [])
        self.cancellation = cancellation
        self.read_only = True  # enforced; constructor value is accepted for API compat
        self._sock_factory = sock_factory

    # ------------------------------------------------------------------ contract

    @classmethod
    def supported_services(cls) -> list[str]:
        return list(SERVICE_CAPABILITIES)

    @classmethod
    def supported_operations(cls) -> list[str]:
        return list(SUPPORTED_OPERATIONS)

    @classmethod
    def unsupported_operations(cls) -> list[str]:
        return list(UNSUPPORTED_OPERATIONS)

    @classmethod
    def service_capabilities(cls) -> dict[str, dict[str, list[str]]]:
        return {
            service: {
                "supported": list(entry["supported"]),
                "unsupported": list(entry["unsupported"]),
            }
            for service, entry in SERVICE_CAPABILITIES.items()
        }

    @classmethod
    def require_supported_operation(cls, operation: str) -> None:
        """Raise unless ``operation`` is a declared read-only ONVIF operation."""
        if operation in UNSUPPORTED_OPERATIONS:
            raise AdapterUnsupportedOperation(
                f"{cls.protocol_id}: operation {operation!r} is explicitly unsupported"
            )
        if operation not in SUPPORTED_OPERATIONS:
            raise AdapterUnsupportedOperation(f"{cls.protocol_id}: operation {operation!r} is not declared")

    @classmethod
    def discovery_conformance(cls, responded: bool, *, xaddr: str = "") -> dict[str, Any]:
        """Conformance implied by WS-Discovery - at most compatible behaviour.

        A responding device is never reported as ONVIF conformant; official
        conformance requires an exact model/firmware listing.
        """
        return from_ws_discovery(responded, xaddr=xaddr).to_dict()

    @classmethod
    def conformance(
        cls,
        *,
        discovery_responded: bool = False,
        discovery_xaddr: str = "",
        local_test_passed: bool | None = None,
        listing: ConformanceListing | None = None,
        device_manufacturer: str = "",
        device_model: str = "",
        device_firmware: str = "",
        software_version: str = "",
    ) -> dict[str, Any]:
        """Full conformance record combining every honest signal."""
        return resolve(
            discovery_responded=discovery_responded,
            discovery_xaddr=discovery_xaddr,
            local_test_passed=local_test_passed,
            listing=listing,
            device_manufacturer=device_manufacturer,
            device_model=device_model,
            device_firmware=device_firmware,
            software_version=software_version,
        ).to_dict()

    @classmethod
    def contract(cls) -> dict[str, Any]:
        """The protocol adapter contract (spec/07 module contract)."""
        return {
            "protocol_id": cls.protocol_id,
            "schema_version": cls.schema_version,
            "oem_family": "onvif",
            "vendors": ["ONVIF"],
            "device_roles": [r.value for r in DEVICE_ROLES],
            "transports": list(TRANSPORTS),
            "discovery": "ws-discovery-udp",
            "operations": list(SUPPORTED_OPERATIONS),
            "services": cls.service_capabilities(),
            "unsupported_operations": cls.unsupported_operations(),
            "auth_modes": ["none", "basic", "digest", "ws-username-token"],
            "capability_map": {
                "device_info": "device service GetDeviceInformation",
                "services": "device service GetServices",
                "capabilities": "device service GetCapabilities",
                "profiles": "media service GetProfiles",
                "stream_uri": "media service GetStreamUri (credentials required)",
                "snapshot_uri": "media service GetSnapshotUri (credentials required)",
                "ptz": "PTZ service GetNodes/GetStatus (read-only)",
                "imaging": "imaging service GetOptions",
                "events": "events service GetEventProperties",
                "analytics": "analytics service supported modules",
                "recording_replay": "recording/replay service capabilities",
                "deviceio": "deviceIO service capabilities",
            },
            "evidence_emitted": [
                "services",
                "profiles_claimed",
                "profiles_observed",
                "soap_fault_classes",
                "conformance",
            ],
            "rate_timeout_requirements": {
                "request_timeout_seconds": 4.0,
                "connect_timeout_seconds": 2.0,
                "max_requests_per_host": 24,
                "min_delay_between_requests": 0.0,
                "credential_lockout_aware": True,
                "retry_policy": "anonymous-first; authenticated retry only with operator credentials",
            },
            "fixtures": [
                "onvif_probe_match",
                "onvif_device_information",
                "onvif_services",
                "onvif_capabilities",
                "onvif_media_profiles",
                "onvif_ptz_nodes",
                "onvif_imaging_options",
            ],
            "physical_devices_tested": [],
            "model_families": [],
            "firmware_families": [],
            "unknowns": [
                "A WS-Discovery reply proves compatible behaviour, not conformance.",
                "Profile claims from scopes are weaker evidence than observed profiles.",
                "Media2, replay and deviceIO behaviour varies by firmware.",
            ],
            "conformance": {
                "ws_discovery_implies": "compatible-behavior-observed",
                "officially_conformant": False,
                "official_requires": "ONVIF conformant-product listing for the exact model and firmware",
            },
            "read_only": True,
            "safe_by_default": True,
            "multicast_default": False,
            "intrusive_enabled": False,
        }

    # ------------------------------------------------------------------ discovery

    async def discover(self) -> list[DiscoveredEndpoint]:
        """WS-Discovery Probe; multicast only when explicitly enabled."""
        discovery = WSDiscovery(
            multicast=self.multicast,
            interfaces=self.interfaces,
            cancellation=self.cancellation,
            sock_factory=self._sock_factory,
        )
        matches = await discovery.probe()
        endpoints: list[DiscoveredEndpoint] = []
        for match in matches:
            for xaddr in match.xaddrs:
                scheme, host, port = self._split_xaddr(xaddr)
                if scheme is None:
                    continue
                endpoints.append(
                    DiscoveredEndpoint(
                        host=host,
                        port=port,
                        xaddr=xaddr,
                        scheme=scheme,
                        types=list(match.types),
                        scopes=list(match.scopes),
                        endpoint_reference=match.endpoint_reference,
                    )
                )
        return endpoints

    async def __call__(self) -> list[models.Service]:
        """ReconPipeline stage-2/stage-5 integration: discovered ONVIF services."""
        services: list[models.Service] = []
        for endpoint in await self.discover():
            services.append(
                models.Service(
                    service_id=f"onvif:{endpoint.host}:{endpoint.port}",
                    host=endpoint.host,
                    port=endpoint.port,
                    protocol="tcp",
                    transport=endpoint.scheme,
                    state=models.ServiceState.OPEN,
                    service_name="onvif",
                    version=self.schema_version,
                    product="ONVIF device",
                    confidence=0.7,
                    evidence_refs=[endpoint.endpoint_reference or endpoint.xaddr],
                )
            )
        return services

    # ------------------------------------------------------------------ inspection

    async def inspect_device(
        self,
        host: str,
        port: int,
        scheme: str = "http",
        credentials: tuple[str, str] | None = None,
    ) -> ONVIFDeviceResult:
        """Read-only inspection of one ONVIF device at ``scheme://host:port``.

        Locates the device service (ONVIF paths), then queries device
        management, media, PTZ, imaging, events, analytics, recording, replay
        and DeviceIO — all read-only.
        """
        xaddr = await self._locate_device_service(host, port, scheme)
        if xaddr is None:
            return ONVIFDeviceResult(host=host, xaddr="", scheme=scheme)
        return await self.inspect_xaddr(xaddr, credentials=credentials)

    async def inspect_xaddr(
        self,
        xaddr: str,
        credentials: tuple[str, str] | None = None,
    ) -> ONVIFDeviceResult:
        """Read-only inspection of one ONVIF device service at ``xaddr``."""
        scheme, host, _port = self._split_xaddr(xaddr)
        result = ONVIFDeviceResult(host=host or "", xaddr=xaddr, scheme=scheme or "http")

        send = self._make_send(xaddr)
        mgmt = DeviceManagementClient(xaddr, send)

        # --- Device management (always safe, anonymous first) ---
        info = await mgmt.get_device_information()
        result.device_info = info
        if info.fault is not None:
            result.soap_fault_classes.append(info.fault.code)
            result.services.append(
                ServiceEvidence(
                    name="device",
                    namespace="http://www.onvif.org/ver10/device/wsdl",
                    xaddr=xaddr,
                    auth_result="auth-failed",
                    soap_fault_class=info.fault.code,
                    capabilities={"fault": info.fault.reason},
                )
            )
        else:
            result.services.append(
                ServiceEvidence(
                    name="device",
                    namespace="http://www.onvif.org/ver10/device/wsdl",
                    xaddr=xaddr,
                    auth_result="anonymous-ok",
                    capabilities={
                        "manufacturer": info.manufacturer,
                        "model": info.model,
                        "firmware": info.firmware,
                        "serial": info.serial,
                    },
                )
            )

        model = (info.model or "").lower()
        # SOAP answers prove ONVIF-compatible behaviour, never official
        # conformance: only an exact model/firmware listing can do that.
        result.conformance = type(self).conformance(device_model=info.model, device_firmware=info.firmware)

        # --- GetServices: namespaces, XAddrs, versions ---
        svc_result = await mgmt.get_services()
        service_map: dict[str, str] = {}  # service name -> xaddr
        for svc in svc_result.services:
            ns = svc.namespace or ""
            xaddr_s = svc.xaddr or ""
            name = self._service_name_from_ns(ns)
            ver = _parse_version(f"{svc.version_major or ''}.{svc.version_minor or ''}")
            result.services.append(
                ServiceEvidence(
                    name=name,
                    namespace=ns,
                    xaddr=xaddr_s,
                    version=ver,
                    auth_result="not-tested",
                    capabilities={"version": f"{svc.version_major or ''}.{svc.version_minor or ''}"},
                )
            )
            if name and xaddr_s:
                service_map[name] = xaddr_s

        # --- GetCapabilities ---
        caps_result = await mgmt.get_capabilities()
        caps = caps_result.capabilities
        for category in ("network", "io", "imaging", "events", "ptz", "media"):
            data = getattr(caps, category, {})
            if data:
                result.services.append(
                    ServiceEvidence(
                        name=f"capability:{category}",
                        namespace="http://www.onvif.org/ver10/device/wsdl",
                        xaddr=caps.xaddrs.get(category, xaddr),
                        capabilities=data,
                    )
                )
        if caps_result.capabilities.fault is not None:
            result.soap_fault_classes.append(caps_result.capabilities.fault.code)

        # Claimed profiles from scopes + types hints.
        scopes_result = await mgmt.get_scopes()
        scopes = " ".join(scopes_result.scopes)
        result.profiles_claimed = self._claim_profiles(scopes, model)

        # --- Media (profile S/T) ---
        media_xaddr = service_map.get("media") or xaddr
        media = MediaClient(media_xaddr, send)
        profiles_result = await media.get_profiles(credentials=credentials)
        result.profiles = profiles_result.profiles
        if profiles_result.fault:
            result.soap_fault_classes.append("Sender")
        if profiles_result.profiles:
            result.profiles_observed.append("S")
            # Media2 / profile T hinted by the presence of a working media service.
            result.profiles_observed.append("T")

        # Stream URIs only when credentials were supplied (approved credentials).
        if credentials:
            for profile in result.profiles[:4]:
                token = profile.token
                if not token:
                    continue
                stream = await media.get_stream_uri(token, credentials=credentials)
                if stream.uri:
                    result.stream_uris.append(stream.uri)
                snap = await media.get_snapshot_uri(token, credentials=credentials)
                if snap.uri:
                    result.snapshot_uris.append(snap.uri)

        # --- PTZ (profile S) ---
        if service_map.get("ptz") or any("PTZ" in s.namespace for s in result.services):
            ptz = PTZClient(service_map.get("ptz", xaddr), send)
            caps = await ptz.get_service_capabilities(credentials=credentials)
            result.ptz = caps
            if caps.capabilities:
                result.profiles_observed.append("S")
            nodes = await ptz.get_nodes(credentials=credentials)
            if nodes.nodes:
                result.ptz.nodes = nodes.nodes
            # Read-only status on the first profile, never moves the camera.
            if result.profiles:
                result.ptz.status = await ptz.get_status(result.profiles[0].token, credentials=credentials)

        # --- Imaging ---
        imaging = ImagingClient(service_map.get("imaging", xaddr), send)
        img_caps = await imaging.get_service_capabilities(credentials=credentials)
        result.imaging = img_caps
        if img_caps.capabilities:
            result.profiles_observed.append("S")

        # --- Events (profile M) ---
        events = EventsClient(service_map.get("events", xaddr), send)
        ev_props = await events.get_event_properties(credentials=credentials)
        result.events = ev_props
        if ev_props.topics or ev_props.capabilities:
            result.profiles_observed.append("M")

        # --- Analytics ---
        analytics = AnalyticsClient(service_map.get("analytics", xaddr), send)
        an_caps = await analytics.get_service_capabilities(credentials=credentials)
        result.analytics = an_caps
        an_mods = await analytics.get_supported_analytics_modules(credentials=credentials)
        result.analytics.modules = an_mods.modules
        if an_caps.capabilities or an_mods.modules:
            pass  # analytics presence recorded via capabilities evidence

        # --- Recording / Replay (profile G) ---
        recording = RecordingClient(service_map.get("recording", xaddr), send)
        rec_caps = await recording.get_service_capabilities(credentials=credentials)
        result.recording = rec_caps
        replay = ReplayClient(service_map.get("replay", xaddr), send)
        rep_caps = await replay.get_service_capabilities(credentials=credentials)
        result.replay = rep_caps
        if rec_caps.capabilities or rep_caps.capabilities:
            result.profiles_observed.append("G")

        # --- DeviceIO ---
        deviceio = DeviceIOClient(service_map.get("deviceio", xaddr), send)
        dio_caps = await deviceio.get_service_capabilities(credentials=credentials)
        result.deviceio = dio_caps

        # Deduplicate observed profiles while preserving order.
        seen: set[str] = set()
        result.profiles_observed = [p for p in result.profiles_observed if not (p in seen or seen.add(p))]
        return result

    # ------------------------------------------------------------------ helpers

    def _make_send(self, xaddr: str):
        async def send(xml: str, headers: dict[str, str]) -> tuple[int, str]:
            if self.probe is None:
                return 0, ""
            resp = await self.probe.post(xaddr, content=xml.encode(), headers=headers)
            if resp is None:
                return 0, ""
            return resp.status_code, resp.text[:20000]

        return send

    async def _locate_device_service(self, host: str, port: int, scheme: str) -> str | None:
        """Try the standard ONVIF device-service paths anonymously."""
        if self.probe is None:
            return None
        base = f"{scheme}://{host}:{port}"
        for path in ONVIF_PATHS:
            url = base + path
            send = self._make_send(url)
            try:
                status, text = await send(
                    _soap_device_info_envelope(), {"Content-Type": "application/soap+xml; charset=utf-8"}
                )
            except Exception:
                continue
            if status and "GetDeviceInformationResponse" in text:
                return url
        return None

    @staticmethod
    def _split_xaddr(xaddr: str) -> tuple[str | None, str, int]:
        from urllib.parse import urlsplit

        try:
            parts = urlsplit(xaddr)
        except Exception:
            return None, "", 0
        if not parts.hostname:
            return None, "", 0
        scheme = parts.scheme or "http"
        port = parts.port or (443 if scheme == "https" else 80)
        return scheme, parts.hostname, port

    @staticmethod
    def _service_name_from_ns(ns: str) -> str:
        if "device/wsdl" in ns:
            return "device"
        if "media/wsdl" in ns:
            return "media"
        if "ptz/wsdl" in ns:
            return "ptz"
        if "imaging/wsdl" in ns:
            return "imaging"
        if "events/wsdl" in ns:
            return "events"
        if "analytics/wsdl" in ns:
            return "analytics"
        if "recording/wsdl" in ns:
            return "recording"
        if "replay/wsdl" in ns:
            return "replay"
        if "deviceio/wsdl" in ns:
            return "deviceio"
        return "unknown"

    @staticmethod
    def _claim_profiles(scopes: str, model: str) -> list[str]:
        """Claimed profiles from WS-Discovery scopes and model hints."""
        claimed: list[str] = []
        text = (scopes + " " + model).lower()
        # Nearly every ONVIF device claims profile S.
        if "onvif" in text or "networkvideotransmitter" in text:
            claimed.append("S")
        if any(k in text for k in ("streaming", "profile t", "rtsp")):
            claimed.append("T")
        if any(k in text for k in ("recording", "replay", "profile g")):
            claimed.append("G")
        if any(k in text for k in ("event", "metadata", "profile m")):
            claimed.append("M")
        return claimed

    @staticmethod
    def _device_version(model: str, firmware: str) -> str | None:
        return _parse_version(firmware or "")


def _soap_device_info_envelope() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
        "<s:Body>"
        '<GetDeviceInformation xmlns="http://www.onvif.org/ver10/device/wsdl"/>'
        "</s:Body>"
        "</s:Envelope>"
    )
