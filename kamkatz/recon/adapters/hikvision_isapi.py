"""Hikvision ISAPI vendor adapter.

ISAPI (the Hikvision HTTP API) is the supported management surface on current
firmware.  This adapter performs only read-only ``GET`` requests:

* ``/ISAPI/System/deviceInfo``           - model, firmware, serial, device name
* ``/ISAPI/System/status``               - runtime status block
* ``/ISAPI/ContentMgmt/InputProxy/channels`` - recorder channel inventory
* ``/ISAPI/Streaming/channels``          - stream metadata (codecs, resolution)

The legacy CGI tree (``/System/deviceInfo``, ``/System/status``, ...) is
deliberately **not** assumed: recent firmware does not expose it, and probing
it produces noise.  Authentication is HTTP Basic or Digest, and credentials are
only ever used when the operator supplied them - the adapter never guesses.

No state-changing operation is declared or performed: no PTZ movement, no
configuration write, no user management, no firmware update.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, ClassVar
from xml.etree import ElementTree

from .base import (
    AdapterCredentials,
    AdapterHttpResponse,
    AdapterResult,
    AdapterTarget,
    AuthScheme,
    HttpFetcher,
    VendorAdapter,
    describe_auth_challenge,
    preferred_auth_scheme,
    probe_fetcher,
)

PROTOCOL_ID = "hikvision_isapi"
SCHEMA_VERSION = 1

ISAPI_DEVICE_INFO = "/ISAPI/System/deviceInfo"
ISAPI_STATUS = "/ISAPI/System/status"
ISAPI_INPUT_PROXY_CHANNELS = "/ISAPI/ContentMgmt/InputProxy/channels"
ISAPI_STREAMING_CHANNELS = "/ISAPI/Streaming/channels"

#: The complete set of endpoints this adapter may request.
SAFE_ISAPI_PATHS: tuple[str, ...] = (
    ISAPI_DEVICE_INFO,
    ISAPI_STATUS,
    ISAPI_INPUT_PROXY_CHANNELS,
    ISAPI_STREAMING_CHANNELS,
)

#: Old firmware served these CGI paths; recent firmware does not, so they are
#: never probed.  Kept as an explicit, documented declaration.
LEGACY_CGI_PATHS_NOT_ASSUMED: tuple[str, ...] = (
    "/System/deviceInfo",
    "/System/status",
    "/System/capabilities",
    "/cgi-bin/",
)

HIKVISION_XML_NAMESPACE = "http://www.hikvision.com/ver20/XMLSchema"

#: fields that must never leak into evidence
_SENSITIVE_TAGS = frozenset({"username", "password", "passwd", "userpassword"})

#: model prefixes that imply a device class (evidence, not proof)
_MODEL_ROLE_HINTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("DS-2DE", ("camera", "ptz")),
    ("DS-2CD", ("camera",)),
    ("DS-2CE", ("camera",)),
    ("IDS-", ("camera",)),
    ("DS-76", ("nvr",)),
    ("DS-77", ("nvr",)),
    ("DS-78", ("nvr",)),
    ("DS-96", ("nvr",)),
)


# --------------------------------------------------------------------------- XML helpers

def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_xml(text: str) -> ElementTree.Element | None:
    """Parse XML tolerantly; embedded servers truncate bodies all the time."""
    if not text or "<" not in text:
        return None
    try:
        return ElementTree.fromstring(text)
    except ElementTree.ParseError:
        return None


def _find_local(root: ElementTree.Element, name: str) -> ElementTree.Element | None:
    needle = name.casefold()
    for element in root.iter():
        if _local_name(element.tag).casefold() == needle:
            return element
    return None


def _find_all_local(root: ElementTree.Element, name: str) -> list[ElementTree.Element]:
    needle = name.casefold()
    return [
        element
        for element in root.iter()
        if _local_name(element.tag).casefold() == needle
    ]


def xml_value(root: ElementTree.Element, name: str) -> str:
    element = _find_local(root, name)
    if element is None or element.text is None:
        return ""
    return " ".join(element.text.split())[:200]


def _child_text(element: ElementTree.Element, name: str) -> str:
    needle = name.casefold()
    for child in element:
        if _local_name(child.tag).casefold() == needle and child.text:
            return " ".join(child.text.split())[:200]
    return ""


def _child_element(element: ElementTree.Element, name: str) -> ElementTree.Element | None:
    needle = name.casefold()
    for child in element:
        if _local_name(child.tag).casefold() == needle:
            return child
    return None


def _bool_text(text: str) -> bool | None:
    lowered = (text or "").strip().casefold()
    if lowered in ("true", "1", "yes"):
        return True
    if lowered in ("false", "0", "no"):
        return False
    return None


def _int_text(text: str) -> int | None:
    try:
        return int((text or "").strip())
    except (TypeError, ValueError):
        return None


def _float_text(text: str) -> float | None:
    try:
        return float((text or "").strip())
    except (TypeError, ValueError):
        return None


# --------------------------------------------------------------------------- parsed models

@dataclass(slots=True)
class HikvisionDeviceInfo:
    """Fields of the ISAPI ``DeviceInfo`` document worth keeping."""

    device_name: str = ""
    device_id: str = ""
    model: str = ""
    serial: str = ""
    firmware: str = ""
    firmware_released: str = ""
    hardware_version: str = ""
    encoder_version: str = ""
    device_type: str = ""
    mac_address: str = ""
    raw: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_name": self.device_name,
            "device_id": self.device_id,
            "model": self.model,
            "serial": self.serial,
            "firmware": self.firmware,
            "firmware_released": self.firmware_released,
            "hardware_version": self.hardware_version,
            "encoder_version": self.encoder_version,
            "device_type": self.device_type,
            "mac_address": self.mac_address,
            "raw": dict(self.raw),
        }


@dataclass(slots=True)
class HikvisionInputChannel:
    """One analog/remote input on a recorder (never its credentials)."""

    channel_id: str = ""
    name: str = ""
    protocol: str = ""
    ip_address: str = ""
    manage_port: int | None = None
    src_input_port: int | None = None
    online: bool | None = None
    streaming: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.channel_id,
            "name": self.name,
            "protocol": self.protocol,
            "ip_address": self.ip_address,
            "manage_port": self.manage_port,
            "src_input_port": self.src_input_port,
            "online": self.online,
            "streaming": self.streaming,
        }


@dataclass(slots=True)
class HikvisionStreamChannel:
    """One streaming channel's read-only metadata."""

    channel_id: str = ""
    name: str = ""
    enabled: bool | None = None
    codec: str = ""
    width: int | None = None
    height: int | None = None
    max_frame_rate: float | None = None
    has_ptz: bool = False
    audio_codec: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.channel_id,
            "name": self.name,
            "enabled": self.enabled,
            "codec": self.codec,
            "width": self.width,
            "height": self.height,
            "max_frame_rate": self.max_frame_rate,
            "has_ptz": self.has_ptz,
            "audio_codec": self.audio_codec,
        }


@dataclass(slots=True)
class HikvisionFingerprint:
    """Explainable ISAPI fingerprint evidence."""

    matched: bool = False
    confidence: float = 0.0
    vendor: str = "Hikvision"
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "matched": self.matched,
            "confidence": round(self.confidence, 2),
            "vendor": self.vendor,
            "reasons": list(self.reasons),
        }


# --------------------------------------------------------------------------- parsing

def parse_device_info(xml: str) -> HikvisionDeviceInfo:
    """Parse an ISAPI ``DeviceInfo`` document (namespace tolerant)."""
    root = parse_xml(xml)
    info = HikvisionDeviceInfo()
    if root is None:
        return info
    info.device_name = xml_value(root, "deviceName")
    info.device_id = xml_value(root, "deviceID")
    info.model = xml_value(root, "model")
    info.serial = xml_value(root, "serialNumber")
    info.firmware = xml_value(root, "firmwareVersion")
    info.firmware_released = xml_value(root, "firmwareReleasedDate")
    info.hardware_version = xml_value(root, "hardwareVersion")
    info.encoder_version = xml_value(root, "encoderVersion")
    info.device_type = xml_value(root, "deviceType")
    info.mac_address = xml_value(root, "macAddress")
    raw: dict[str, str] = {}
    for child in root:
        name = _local_name(child.tag)
        if name.casefold() in _SENSITIVE_TAGS or child.text is None:
            continue
        if len(raw) >= 32:
            break
        raw[name] = " ".join(child.text.split())[:200]
    info.raw = raw
    return info


def parse_status(xml: str) -> dict[str, str]:
    """Flatten a ``DeviceStatus`` document into a small string map."""
    root = parse_xml(xml)
    if root is None:
        return {}
    status: dict[str, str] = {}
    for child in root:
        name = _local_name(child.tag)
        if name.casefold() in _SENSITIVE_TAGS or child.text is None:
            continue
        if len(status) >= 32:
            break
        status[name] = " ".join(child.text.split())[:200]
    return status


def parse_input_proxy_channels(xml: str) -> list[HikvisionInputChannel]:
    """Parse recorder input channels; credential fields are never read."""
    root = parse_xml(xml)
    if root is None:
        return []
    channels: list[HikvisionInputChannel] = []
    for element in _find_all_local(root, "InputProxyChannel")[:64]:
        descriptor = _child_element(element, "sourceInputPortDescriptor")
        channel = HikvisionInputChannel(
            channel_id=_child_text(element, "id"),
            name=_child_text(element, "name"),
            online=_bool_text(_child_text(element, "online")),
            streaming=_bool_text(_child_text(element, "streaming")),
        )
        if descriptor is not None:
            channel.protocol = _child_text(descriptor, "proxyProtocol")
            channel.ip_address = _child_text(descriptor, "ipAddress")
            channel.manage_port = _int_text(_child_text(descriptor, "managePortNo"))
            channel.src_input_port = _int_text(_child_text(descriptor, "srcInputPort"))
        channels.append(channel)
    return channels


def parse_streaming_channels(xml: str) -> list[HikvisionStreamChannel]:
    """Parse ``StreamingChannelList`` metadata (codec/resolution/PTZ presence)."""
    root = parse_xml(xml)
    if root is None:
        return []
    channels: list[HikvisionStreamChannel] = []
    for element in _find_all_local(root, "StreamingChannel")[:64]:
        video = _child_element(element, "Video")
        audio = _child_element(element, "Audio")
        channel = HikvisionStreamChannel(
            channel_id=_child_text(element, "id"),
            name=_child_text(element, "channelName"),
            enabled=_bool_text(_child_text(element, "enabled")),
        )
        if video is not None:
            channel.codec = _child_text(video, "videoCodecType")
            channel.width = _int_text(_child_text(video, "videoResolutionWidth"))
            channel.height = _int_text(_child_text(video, "videoResolutionHeight"))
            channel.max_frame_rate = _float_text(_child_text(video, "maxFrameRate"))
            channel.has_ptz = (
                _child_element(video, "PTZ") is not None
                or bool(_child_text(video, "PTZChannelID"))
            )
        if audio is not None:
            channel.audio_codec = _child_text(audio, "audioCompressionType")
        channels.append(channel)
    return channels


def extract_capabilities(
    info: HikvisionDeviceInfo,
    status: dict[str, str],
    input_channels: list[HikvisionInputChannel],
    streaming_channels: list[HikvisionStreamChannel],
) -> dict[str, Any]:
    """Derive PTZ presence, channel inventory and codecs from parsed evidence."""
    model = (info.model or "").upper()
    ptz_reasons: list[str] = []
    if any(token in model for token in ("DS-2DE", "PTZ", "-DE")):
        ptz_reasons.append("model family indicates PTZ")
    if any(channel.has_ptz for channel in streaming_channels):
        ptz_reasons.append("streaming channel declares a PTZ block")
    if any("ptz" in key.casefold() for key in status):
        ptz_reasons.append("device status exposes a PTZ field")

    roles: list[str] = []
    for prefix, hinted in _MODEL_ROLE_HINTS:
        if prefix in model:
            roles.extend(role for role in hinted if role not in roles)
    if input_channels and "nvr" not in roles:
        roles.append("nvr")
    if ptz_reasons and "ptz" not in roles:
        roles.append("ptz")
    if not roles:
        roles.append("camera")

    codecs = sorted({channel.codec for channel in streaming_channels if channel.codec})
    return {
        "ptz": {"present": bool(ptz_reasons), "evidence": ptz_reasons},
        "channels": {
            "input_proxy": len(input_channels),
            "streaming": len(streaming_channels),
            "online_inputs": sum(1 for channel in input_channels if channel.online),
        },
        "codecs": codecs,
        "audio_codecs": sorted(
            {channel.audio_codec for channel in streaming_channels if channel.audio_codec}
        ),
        "recorder": bool(input_channels)
        or any(token in model for token in ("DS-76", "DS-77", "DS-78", "DS-96")),
        "device_roles": roles,
    }


def fingerprint_response(
    path: str, headers: dict[str, str], body: str
) -> HikvisionFingerprint:
    """Score one HTTP response as Hikvision ISAPI evidence."""
    reasons: list[str] = []
    score = 0.0
    server = ""
    for key, value in (headers or {}).items():
        if key.casefold() == "server":
            server = value
            break
    if "app-webs" in server.casefold():
        score += 0.6
        reasons.append(f"Server header {server!r} is the Hikvision embedded web server")
    if "/isapi/" in (path or "").casefold():
        score += 0.35
        reasons.append("request path is under /ISAPI/")
    root = parse_xml(body)
    root_name = _local_name(root.tag).casefold() if root is not None else ""
    if root_name in (
        "deviceinfo", "devicestatus", "inputproxychannellist", "streamingchannellist",
        "responseStatus",
    ):
        score += 0.5
        reasons.append(f"XML document schema is ISAPI ({root_name})")
    if "hikvision" in (body or "").casefold():
        score += 0.3
        reasons.append("body names Hikvision")
    return HikvisionFingerprint(
        matched=score >= 0.4,
        confidence=min(score, 1.0),
        reasons=reasons,
    )


# --------------------------------------------------------------------------- adapter

class HikvisionISAPIAdapter(VendorAdapter):
    """Safe read-only Hikvision ISAPI adapter."""

    protocol_id = PROTOCOL_ID
    schema_version = SCHEMA_VERSION
    oem_family = "hikvision"
    device_roles: ClassVar[tuple[str, ...]] = ("camera", "ptz", "nvr", "dvr", "encoder")
    transport_requirements: ClassVar[tuple[str, ...]] = ("http", "https")
    vendors: ClassVar[tuple[str, ...]] = ("Hikvision", "HiLook", "HiWatch")
    model_families: ClassVar[tuple[str, ...]] = (
        "DS-2CD", "DS-2DE", "DS-2CE", "iDS-", "DS-76", "DS-77", "DS-78", "DS-96", "IPC",
    )
    notes: ClassVar[tuple[str, ...]] = (
        "ISAPI is the supported management API; legacy CGI paths are NOT assumed on recent firmware.",
        "Authentication is HTTP Basic or Digest; credentials are only used when operator-supplied.",
        "No state-changing ISAPI operation is declared or performed by this adapter.",
        "HiLook/HiWatch are related brand names; applicability still requires fingerprint evidence.",
    )

    def __init__(self, fetch: HttpFetcher | None = None) -> None:
        self.fetch = fetch

    @classmethod
    def for_engine(cls, probe: Any | None = None) -> HikvisionISAPIAdapter:
        return cls(fetch=probe_fetcher(probe) if probe is not None else None)

    # ------------------------------------------------------------------ contract
    @classmethod
    def discovery_operations(cls) -> list[str]:
        return [
            "get_isapi_device_info",
            "get_isapi_status",
            "get_input_proxy_channels",
            "get_streaming_channels",
        ]

    @classmethod
    def fingerprint_operations(cls) -> list[str]:
        return ["server_header_app_webs", "isapi_path_presence", "isapi_xml_schema"]

    @classmethod
    def capability_extraction(cls) -> list[str]:
        return ["ptz_presence", "channel_inventory", "codec_inventory", "recorder_role"]

    @classmethod
    def safe_read_only_operations(cls) -> list[str]:
        return [
            "get_device_info",
            "get_device_status",
            "get_input_proxy_channels",
            "get_streaming_channels",
        ]

    @classmethod
    def authenticated_operations(cls) -> list[str]:
        return ["get_device_info_authenticated", "get_device_status_authenticated"]

    @classmethod
    def intrusive_operations(cls) -> list[str]:
        # Nothing state-changing is implemented for ISAPI at all.
        return []

    @classmethod
    def unsupported_operations(cls) -> list[str]:
        # Explicit refusals: no silent fallback if a caller asks for these.
        return [
            "ptz_move",
            "set_config",
            "io_toggle",
            "reboot_device",
            "firmware_upgrade",
        ]

    @classmethod
    def auth_modes(cls) -> list[str]:
        return ["none", "basic", "digest"]

    @classmethod
    def capability_map(cls) -> dict[str, Any]:
        return {
            "device_info": ISAPI_DEVICE_INFO,
            "device_status": ISAPI_STATUS,
            "input_channels": ISAPI_INPUT_PROXY_CHANNELS,
            "streaming_channels": ISAPI_STREAMING_CHANNELS,
            "fingerprint": "server header + ISAPI XML schema",
            "stream_uri": "unknown",
            "snapshot_uri": "unknown",
            "ptz_control": "unknown",
        }

    @classmethod
    def evidence_emitted(cls) -> list[str]:
        return [
            "paths",
            "fingerprint",
            "auth_challenge",
            "device_info",
            "status",
            "input_channels",
            "streaming_channels",
            "capabilities",
        ]

    @classmethod
    def rate_timeout_requirements(cls) -> dict[str, Any]:
        return {
            "request_timeout_seconds": 4.0,
            "connect_timeout_seconds": 2.0,
            "max_requests_per_host": 8,
            "min_delay_between_requests": 0.0,
            "credential_lockout_aware": True,
            "retry_policy": "no blind retries; one request per endpoint",
        }

    @classmethod
    def result_evidence_schema(cls) -> dict[str, Any]:
        schema = dict(super().result_evidence_schema())
        properties = dict(schema.get("properties") or {})
        properties.update(
            {
                "fingerprint": {"type": "object"},
                "auth_challenge": {"type": "object"},
                "device_info": {"type": "object"},
                "status": {"type": "object"},
                "input_channels": {"type": "array"},
                "streaming_channels": {"type": "array"},
                "paths": {"type": "array"},
            }
        )
        schema["properties"] = properties
        return schema

    @classmethod
    def fixtures(cls) -> list[str]:
        return [
            "hikvision_device_info_xml",
            "hikvision_status_xml",
            "hikvision_input_proxy_channels_xml",
            "hikvision_streaming_channels_xml",
            "hikvision_basic_challenge",
            "hikvision_isapi_404",
        ]

    @classmethod
    def unknowns(cls) -> list[str]:
        return [
            "PTZ control is never attempted; presence is inferred from channel data only.",
            "Legacy CGI paths are not assumed to exist on recent firmware.",
            "RTSP stream and snapshot URIs are not derived from ISAPI here.",
        ]

    # ------------------------------------------------------------------ inspection
    async def inspect(
        self, target: AdapterTarget, credentials: AdapterCredentials | None = None
    ) -> AdapterResult:
        result = AdapterResult(
            protocol_id=self.protocol_id, host=target.host, port=target.port
        )
        if self.fetch is None:
            result.errors.append("no HTTP fetcher configured")
            return result
        base = target.base_url.rstrip("/")
        paths: list[dict[str, Any]] = []
        auth = AuthScheme.NONE
        active_credentials: AdapterCredentials | None = None

        first = await self._get(base + ISAPI_DEVICE_INFO)
        if first is None:
            result.errors.append("ISAPI device information request got no response")
            result.evidence["paths"] = paths
            return result
        result.reachable = True
        result.evidence["fingerprint"] = fingerprint_response(
            ISAPI_DEVICE_INFO, first.headers, first.body
        ).to_dict()
        result.evidence["auth_challenge"] = describe_auth_challenge(first.www_authenticate)

        if first.status_code == 401:
            auth = preferred_auth_scheme(first.www_authenticate)
            if credentials is None:
                result.auth_state = "required-not-supplied"
            else:
                active_credentials = credentials
                retry = await self._get(base + ISAPI_DEVICE_INFO, credentials, auth)
                if retry is None:
                    result.auth_state = "failed"
                    result.errors.append("authenticated ISAPI request got no response")
                elif retry.ok:
                    result.authenticated = True
                    result.auth_state = auth.value
                    first = retry
                else:
                    result.auth_state = "failed"
                    result.evidence["auth_failure_status"] = retry.status_code
        elif first.ok:
            result.auth_state = "none"
        else:
            result.auth_state = "not-applicable"

        info = HikvisionDeviceInfo()
        if first.ok and first.body:
            info = parse_device_info(first.body)
            result.model = info.model
            result.firmware = info.firmware
            result.serial = info.serial
            result.device_type = info.device_type
            result.evidence["device_info"] = info.to_dict()
        paths.append(
            {
                "path": ISAPI_DEVICE_INFO,
                "status": first.status_code,
                "auth_required": first.status_code == 401,
                "parsed": bool(info.model or info.device_name),
            }
        )

        status_resp = await self._get(
            base + ISAPI_STATUS,
            active_credentials,
            auth if active_credentials else AuthScheme.NONE,
        )
        status = parse_status(status_resp.body) if status_resp is not None and status_resp.ok else {}
        if status:
            result.evidence["status"] = status
        paths.append(
            {
                "path": ISAPI_STATUS,
                "status": status_resp.status_code if status_resp is not None else None,
                "auth_required": bool(status_resp is not None and status_resp.status_code == 401),
                "parsed": bool(status),
            }
        )

        channels_resp = await self._get(
            base + ISAPI_INPUT_PROXY_CHANNELS,
            active_credentials,
            auth if active_credentials else AuthScheme.NONE,
        )
        input_channels = (
            parse_input_proxy_channels(channels_resp.body)
            if channels_resp is not None and channels_resp.ok
            else []
        )
        if input_channels:
            result.evidence["input_channels"] = [channel.to_dict() for channel in input_channels]
        paths.append(
            {
                "path": ISAPI_INPUT_PROXY_CHANNELS,
                "status": channels_resp.status_code if channels_resp is not None else None,
                "auth_required": bool(
                    channels_resp is not None and channels_resp.status_code == 401
                ),
                "parsed": bool(input_channels),
            }
        )

        streams_resp = await self._get(
            base + ISAPI_STREAMING_CHANNELS,
            active_credentials,
            auth if active_credentials else AuthScheme.NONE,
        )
        streaming_channels = (
            parse_streaming_channels(streams_resp.body)
            if streams_resp is not None and streams_resp.ok
            else []
        )
        if streaming_channels:
            result.evidence["streaming_channels"] = [
                channel.to_dict() for channel in streaming_channels
            ]
        paths.append(
            {
                "path": ISAPI_STREAMING_CHANNELS,
                "status": streams_resp.status_code if streams_resp is not None else None,
                "auth_required": bool(
                    streams_resp is not None and streams_resp.status_code == 401
                ),
                "parsed": bool(streaming_channels),
            }
        )
        result.evidence["paths"] = paths

        result.capabilities = extract_capabilities(info, status, input_channels, streaming_channels)

        if first.ok and result.auth_state == "none":
            result.observe(
                "Hikvision ISAPI device information exposed anonymously",
                severity="medium",
                confidence="confirmed",
                evidence=(
                    f"GET {ISAPI_DEVICE_INFO} returned 200 without credentials: "
                    + ", ".join(
                        f"{key}={value}"
                        for key, value in {
                            "model": info.model,
                            "firmware": info.firmware,
                            "serial": info.serial,
                        }.items()
                        if value
                    )
                ),
                tags=["hikvision", "isapi", "info-exposure"],
                matched_at=base + ISAPI_DEVICE_INFO,
            )
        if result.model or result.capabilities.get("channels", {}).get("streaming"):
            ptz = result.capabilities.get("ptz", {})
            result.observe(
                "Hikvision ISAPI adapter identified device",
                severity="info",
                confidence="confirmed",
                evidence=(
                    f"model={result.model or '?'} firmware={result.firmware or '?'} "
                    f"streams={result.capabilities.get('channels', {}).get('streaming', 0)} "
                    f"codecs={','.join(result.capabilities.get('codecs') or []) or '-'} "
                    f"ptz={'yes' if ptz.get('present') else 'no'}"
                ),
                tags=["hikvision", "isapi", "inventory"],
                extra={
                    "model": result.model,
                    "firmware": result.firmware,
                    "capabilities": result.capabilities,
                },
                matched_at=base + ISAPI_DEVICE_INFO,
            )
        return result

    async def _get(
        self,
        url: str,
        credentials: AdapterCredentials | None = None,
        auth: AuthScheme = AuthScheme.NONE,
    ) -> AdapterHttpResponse | None:
        if self.fetch is None:
            return None
        return await self.fetch(
            url,
            credentials=credentials,
            auth=auth,
            headers={"Accept": "application/xml, text/xml, */*"},
        )
