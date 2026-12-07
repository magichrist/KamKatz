"""Deterministic in-memory ONVIF device simulator.

Produces WS-Discovery ProbeMatches replies, SOAP responses and WS-Security
UsernameToken headers that the real KAMKATZ ONVIF code parses.  It never
opens a socket: discovery is driven through an in-memory fake datagram socket
and SOAP calls through an async ``send`` callable or a fake HTTP probe.

Everything is deterministic and bounded (``MAX_RESPONSE_BYTES``,
``MAX_DISCOVERY_DATAGRAMS``); no randomness, no wall clock, no network.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
from dataclasses import dataclass, field
from xml.etree import ElementTree as ET

MAX_RESPONSE_BYTES = 64 * 1024
MAX_DISCOVERY_DATAGRAMS = 16

SOAP_ENV_NS = "http://www.w3.org/2003/05/soap-envelope"
WS_DISCOVERY_NS = "http://schemas.xmlsoap.org/ws/2005/04/discovery"
ADDRESSING_NS = "http://schemas.xmlsoap.org/ws/2004/08/addressing"
DEVICE_NS = "http://www.onvif.org/ver10/device/wsdl"
MEDIA_NS = "http://www.onvif.org/ver10/media/wsdl"
PTZ_NS = "http://www.onvif.org/ver20/ptz/wsdl"
IMAGING_NS = "http://www.onvif.org/ver20/imaging/wsdl"
EVENTS_NS = "http://www.onvif.org/ver10/events/wsdl"
ANALYTICS_NS = "http://www.onvif.org/ver20/analytics/wsdl"
RECORDING_NS = "http://www.onvif.org/ver10/recording/wsdl"
REPLAY_NS = "http://www.onvif.org/ver10/replay/wsdl"
DEVICEIO_NS = "http://www.onvif.org/ver10/deviceIO/wsdl"
WSSEC_NS = (
    "http://docs.oasis-open.org/wss/2004/01/"
    "oasis-200401-wss-wssecurity-secext-1.0.xsd"
)
WSSEC_UTIL_NS = (
    "http://docs.oasis-open.org/wss/2004/01/"
    "oasis-200401-wss-wssecurity-utility-1.0.xsd"
)
PASSWORD_DIGEST_TYPE = (
    "http://docs.oasis-open.org/wss/2004/01/"
    "oasis-200401-wss-username-token-profile-1.0#PasswordDigest"
)
NONCE_ENCODING = (
    "http://docs.oasis-open.org/wss/2004/01/"
    "oasis-200401-wss-soap-message-security-1.0#Base64Binary"
)

#: service namespace fragment -> KAMKATZ service name
_SERVICE_NAMESPACES: tuple[tuple[str, str], ...] = (
    ("device/wsdl", "device"),
    ("media2/wsdl", "media"),
    ("media/wsdl", "media"),
    ("ptz/wsdl", "ptz"),
    ("imaging/wsdl", "imaging"),
    ("events/wsdl", "events"),
    ("analytics/wsdl", "analytics"),
    ("recording/wsdl", "recording"),
    ("replay/wsdl", "replay"),
    ("deviceio/wsdl", "deviceio"),
)

#: namespace used per simulated service
_SERVICE_NS: dict[str, str] = {
    "device": DEVICE_NS,
    "media": MEDIA_NS,
    "ptz": PTZ_NS,
    "imaging": IMAGING_NS,
    "events": EVENTS_NS,
    "analytics": ANALYTICS_NS,
    "recording": RECORDING_NS,
    "replay": REPLAY_NS,
    "deviceio": DEVICEIO_NS,
}


def _local(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _namespace(tag: str) -> str:
    return tag[1:].split("}", 1)[0] if tag.startswith("{") and "}" in tag else ""


def _soap_action(request_xml: str) -> tuple[str, str]:
    """Return ``(service_name, action_local_name)`` for a SOAP request."""
    try:
        root = ET.fromstring(request_xml)
    except ET.ParseError:
        return "", ""
    body = None
    for child in root:
        if _local(child.tag) == "Body":
            body = child
            break
    if body is None:
        return "", ""
    for action in body:
        if not isinstance(action.tag, str):
            continue
        namespace = _namespace(action.tag)
        name = _local(action.tag)
        for fragment, service in _SERVICE_NAMESPACES:
            if fragment in namespace:
                return service, name
        return "unknown", name
    return "", ""


class FakeDiscoverySocket:
    """In-memory datagram socket matching the subset WSDiscovery uses."""

    def __init__(self, datagrams: list[bytes] | None = None) -> None:
        self._datagrams = list(datagrams or [])[:MAX_DISCOVERY_DATAGRAMS]
        self.sent: list[bytes] = []
        self.options: list[tuple[object, ...]] = []
        self.bound: tuple[str, int] | None = None
        self.timeout = 0.0
        self.closed = False

    def setsockopt(self, *args: object) -> None:
        self.options.append(args)

    def bind(self, address: tuple[str, int]) -> None:
        self.bound = address

    def settimeout(self, value: float) -> None:
        self.timeout = value

    def sendto(self, data: bytes, destination: tuple[str, int]) -> None:
        self.sent.append(bytes(data))

    def recvfrom(self, size: int) -> tuple[bytes, tuple[str, int]]:
        if not self._datagrams:
            raise TimeoutError("simulated WS-Discovery timeout")
        return self._datagrams.pop(0)[:size], ("127.0.0.1", 3702)

    def close(self) -> None:
        self.closed = True


class _FakeHTTPResponse:
    """Minimal ``HttpProbe`` response (status code + text)."""

    __slots__ = ("headers", "status_code", "text")

    def __init__(self, status_code: int, text: str, headers: dict[str, str] | None = None) -> None:
        self.status_code = status_code
        self.text = text
        self.headers = dict(headers or {})


class _FakeHTTPProbe:
    """Async HTTP probe that routes SOAP requests straight into a simulator."""

    def __init__(self, simulator: ONVIFSimulator) -> None:
        self._simulator = simulator

    async def post(
        self, url: str, content: bytes | None = None, headers: dict[str, str] | None = None, **_kw: object
    ) -> _FakeHTTPResponse:
        text = content.decode("utf-8", "replace") if isinstance(content, (bytes, bytearray)) else ""
        status, body = self._simulator.handle_soap(text, headers, path=url)
        return _FakeHTTPResponse(status, body)

    async def get(self, url: str, **_kw: object) -> _FakeHTTPResponse:
        return _FakeHTTPResponse(200, "<html><body>ONVIF device</body></html>")


@dataclass
class ONVIFSimulator:
    """One simulated ONVIF device with configurable quirks."""

    host: str = "127.0.0.1"
    port: int = 80
    manufacturer: str = "AcmeCam"
    model: str = "AC-2000"
    firmware: str = "2.4.1"
    serial: str = "SN-0001"
    hardware_id: str = "HW-1"
    ptz_supported: bool = True
    media_profiles_flat: bool = False
    require_auth: bool = False
    username: str = "admin"
    password: str = "admin"
    namespace_style: str = "default"
    xaddr_host: str | None = None
    max_response_bytes: int = MAX_RESPONSE_BYTES
    fault_actions: set[str] = field(default_factory=set)
    services: dict[str, str] = field(default_factory=dict)
    profiles: list[dict[str, str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.services:
            for name in ("device", "media", "imaging", "events", "analytics", "recording", "replay"):
                self.services[name] = self.service_url(name)
            if self.ptz_supported:
                self.services["ptz"] = self.service_url("ptz")
        if not self.profiles:
            self.profiles = [
                {
                    "token": "profile_1",
                    "name": "main",
                    "encoding": "H264",
                    "width": "1920",
                    "height": "1080",
                    "bitrate": "2048",
                },
                {
                    "token": "profile_2",
                    "name": "sub",
                    "encoding": "MJPEG",
                    "width": "640",
                    "height": "480",
                    "bitrate": "512",
                },
            ]

    # ------------------------------------------------------------------ addressing
    def service_url(self, name: str, *, scheme: str = "http") -> str:
        host = self.xaddr_host or self.host
        return f"{scheme}://{host}:{self.port}/onvif/{name}"

    def _cap(self, text: str) -> str:
        return text[: self.max_response_bytes]

    # ------------------------------------------------------------------ discovery
    def probe_match_xml(
        self,
        *,
        xaddrs: list[str] | None = None,
        endpoint_reference: str | None = None,
        types: str = "dn:NetworkVideoTransmitter tds:Device",
        scopes: str | None = None,
        metadata_version: int = 1,
    ) -> str:
        endpoint = endpoint_reference or f"urn:uuid:{self.serial}"
        addresses = xaddrs if xaddrs is not None else [self.services["device"]]
        scope_text = scopes if scopes is not None else (
            f"onvif://www.onvif.org/type/video_encoder "
            f"onvif://www.onvif.org/name/{self.model} "
            f"onvif://www.onvif.org/profile/Streaming "
            f"onvif://www.onvif.org/hardware/{self.hardware_id}"
        )
        return self._cap(
            '<?xml version="1.0" encoding="UTF-8"?>'
            f'<s:Envelope xmlns:s="{SOAP_ENV_NS}" xmlns:a="{ADDRESSING_NS}" '
            f'xmlns:d="{WS_DISCOVERY_NS}">'
            "<s:Header/>"
            "<s:Body>"
            "<d:ProbeMatches>"
            "<d:ProbeMatch>"
            "<a:EndpointReference>"
            f"<a:Address>{endpoint}</a:Address>"
            "</a:EndpointReference>"
            f"<d:Types>{types}</d:Types>"
            f"<d:Scopes>{scope_text}</d:Scopes>"
            f"<d:XAddrs>{' '.join(addresses)}</d:XAddrs>"
            f"<d:MetadataVersion>{metadata_version}</d:MetadataVersion>"
            "</d:ProbeMatch>"
            "</d:ProbeMatches>"
            "</s:Body>"
            "</s:Envelope>"
        )

    def probe_matches_multiple_xaddrs(self) -> str:
        """One reply advertising several addresses, including a changed host/port."""
        return self.probe_match_xml(
            xaddrs=[
                self.services["device"],
                f"http://{self.host}:8080/onvif/device_service",
                f"https://{self.host}:443/onvif/device_service",
            ]
        )

    def malformed_probe_match(self, variant: str = "truncated") -> str:
        """Malformed WS-Discovery replies that must never crash discovery."""
        valid = self.probe_match_xml()
        variants = {
            "truncated": valid[: len(valid) // 2],
            "not-xml": "<html><body>ProbeMatch? no.</body></html>",
            "empty": "",
            "no-body": (
                f'<?xml version="1.0"?><s:Envelope xmlns:s="{SOAP_ENV_NS}">'
                "<s:Header/></s:Envelope>"
            ),
            "no-probe-matches": (
                f'<?xml version="1.0"?><s:Envelope xmlns:s="{SOAP_ENV_NS}">'
                "<s:Body><d:Hello xmlns:d=\""
                f'{WS_DISCOVERY_NS}"/></s:Body></s:Envelope>'
            ),
            "bad-metadata-version": self.probe_match_xml(metadata_version=-1).replace(
                "<d:MetadataVersion>-1</d:MetadataVersion>",
                "<d:MetadataVersion>not-a-number</d:MetadataVersion>",
            ),
        }
        return variants.get(variant, variants["truncated"])

    def discovery_datagrams(
        self,
        *,
        delayed: int = 0,
        malformed_first: bool = False,
        no_response: bool = False,
        multiple_xaddrs: bool = False,
    ) -> list[bytes]:
        """Datagrams a fake WS-Discovery socket should receive, in order."""
        if no_response:
            return []
        datagrams: list[bytes] = [b"\x00not-a-soap-envelope\x00"] * max(0, delayed)
        if malformed_first:
            datagrams.append(self.malformed_probe_match("truncated").encode())
        reply = (
            self.probe_matches_multiple_xaddrs() if multiple_xaddrs else self.probe_match_xml()
        )
        datagrams.append(reply.encode())
        return datagrams[:MAX_DISCOVERY_DATAGRAMS]

    def socket_factory(
        self,
        *,
        delayed: int = 0,
        malformed_first: bool = False,
        no_response: bool = False,
        multiple_xaddrs: bool = False,
    ):
        """``sock_factory`` for :class:`kamkatz.recon.onvif_discovery.WSDiscovery`."""
        datagrams = self.discovery_datagrams(
            delayed=delayed,
            malformed_first=malformed_first,
            no_response=no_response,
            multiple_xaddrs=multiple_xaddrs,
        )
        return lambda _family, _type: FakeDiscoverySocket(datagrams)

    # ------------------------------------------------------------------ WS-Security
    def wssec_header(
        self,
        *,
        user: str | None = None,
        password: str | None = None,
        nonce: bytes = b"0123456789abcdef",
        created: str = "2025-01-01T00:00:00Z",
    ) -> str:
        """A WS-UsernameToken PasswordDigest header (deterministic defaults)."""
        username = user if user is not None else self.username
        secret = password if password is not None else self.password
        nonce_b64 = base64.b64encode(nonce).decode()
        digest = base64.b64encode(
            hashlib.sha1(nonce + created.encode() + secret.encode()).digest()
        ).decode()
        return (
            '<s:Header>'
            f'<Security s:mustUnderstand="1" xmlns="{WSSEC_NS}">'
            "<UsernameToken>"
            f"<Username>{username}</Username>"
            f'<Password Type="{PASSWORD_DIGEST_TYPE}">{digest}</Password>'
            f'<Nonce EncodingType="{NONCE_ENCODING}">{nonce_b64}</Nonce>'
            f'<Created xmlns="{WSSEC_UTIL_NS}">{created}</Created>'
            "</UsernameToken>"
            "</Security>"
            "</s:Header>"
        )

    def verify_wssec(self, request_xml: str, password: str | None = None) -> bool:
        """Check a PasswordDigest header against the configured password."""
        secret = password if password is not None else self.password
        try:
            root = ET.fromstring(request_xml)
        except ET.ParseError:
            return False
        values: dict[str, str] = {}
        for element in root.iter():
            name = _local(element.tag)
            if name in ("Username", "Password", "Nonce", "Created") and element.text:
                values[name] = element.text.strip()
        if not {"Nonce", "Password", "Created"} <= set(values):
            return False
        try:
            nonce = base64.b64decode(values["Nonce"])
        except (ValueError, TypeError):
            return False
        expected = base64.b64encode(
            hashlib.sha1(nonce + values["Created"].encode() + secret.encode()).digest()
        ).decode()
        return expected == values["Password"]

    # ------------------------------------------------------------------ SOAP replies
    def _envelope(self, body: str, style: str | None = None) -> str:
        style = style or self.namespace_style
        if style == "prefixed":
            return (
                '<?xml version="1.0" encoding="UTF-8"?>'
                f'<env:Envelope xmlns:env="{SOAP_ENV_NS}">'
                f"<env:Body>{body}</env:Body>"
                "</env:Envelope>"
            )
        if style == "unprefixed":
            return (
                '<?xml version="1.0" encoding="UTF-8"?>'
                f'<Envelope xmlns="{SOAP_ENV_NS}"><Body>{body}</Body></Envelope>'
            )
        if style == "no-namespace":
            return f'<?xml version="1.0" encoding="UTF-8"?><Envelope><Body>{body}</Body></Envelope>'
        return (
            '<?xml version="1.0" encoding="UTF-8"?>'
            f'<s:Envelope xmlns:s="{SOAP_ENV_NS}"><s:Body>{body}</s:Body></s:Envelope>'
        )

    def soap_fault(
        self,
        *,
        code: str = "s:Sender",
        subcode: str = "ter:ActionNotSupported",
        reason: str = "The requested action is not supported",
    ) -> str:
        body = (
            "<s:Fault>"
            "<s:Code>"
            f"<s:Value>{code}</s:Value>"
            f"<s:Subcode><s:Value>{subcode}</s:Value></s:Subcode>"
            "</s:Code>"
            f"<s:Reason><s:Text xml:lang=\"en\">{reason}</s:Text></s:Reason>"
            "</s:Fault>"
        )
        return self._cap(self._envelope(body))

    def device_info_response(self) -> str:
        body = (
            f'<GetDeviceInformationResponse xmlns="{DEVICE_NS}">'
            f"<Manufacturer>{self.manufacturer}</Manufacturer>"
            f"<Model>{self.model}</Model>"
            f"<FirmwareVersion>{self.firmware}</FirmwareVersion>"
            f"<SerialNumber>{self.serial}</SerialNumber>"
            f"<HardwareId>{self.hardware_id}</HardwareId>"
            "</GetDeviceInformationResponse>"
        )
        return self._cap(self._envelope(body))

    def services_response(self) -> str:
        entries = []
        for name, xaddr in sorted(self.services.items()):
            entries.append(
                "<Service>"
                f"<Namespace>{_SERVICE_NS.get(name, DEVICE_NS)}</Namespace>"
                f"<XAddr>{xaddr}</XAddr>"
                "<Version><Major>2</Major><Minor>12</Minor></Version>"
                "</Service>"
            )
        body = (
            f'<GetServicesResponse xmlns="{DEVICE_NS}">'
            + "".join(entries)
            + "</GetServicesResponse>"
        )
        return self._cap(self._envelope(body))

    def capabilities_response(self) -> str:
        entries = [
            f'<Media XAddr="{self.services.get("media", self.service_url("media"))}"/>',
            f'<Events XAddr="{self.services.get("events", self.service_url("events"))}"/>',
            f'<Imaging XAddr="{self.services.get("imaging", self.service_url("imaging"))}"/>',
        ]
        if self.ptz_supported:
            entries.append(f'<PTZ XAddr="{self.services.get("ptz", self.service_url("ptz"))}"/>')
        body = (
            f'<GetCapabilitiesResponse xmlns="{DEVICE_NS}">'
            "<Capabilities>" + "".join(entries) + "</Capabilities>"
            "</GetCapabilitiesResponse>"
        )
        return self._cap(self._envelope(body))

    def scopes_response(self, *, inline: bool = True) -> str:
        scopes = [
            "onvif://www.onvif.org/type/NetworkVideoTransmitter",
            f"onvif://www.onvif.org/name/{self.model}",
            "onvif://www.onvif.org/profile/Streaming",
        ]
        inner = (
            " ".join(scopes)
            if inline
            else "".join(f"<ScopeItem>{scope}</ScopeItem>" for scope in scopes)
        )
        body = (
            f'<GetScopesResponse xmlns="{DEVICE_NS}"><Scopes>{inner}</Scopes></GetScopesResponse>'
        )
        return self._cap(self._envelope(body))

    def profiles_response(self) -> str:
        profiles = []
        element = "Profile" if self.media_profiles_flat else "Profiles"
        for profile in self.profiles:
            profiles.append(
                f'<{element} token="{profile["token"]}" name="{profile["name"]}">'
                '<VideoSourceConfiguration token="vsc1" name="VideoSource">'
                '<Source token="vs1"/>'
                "</VideoSourceConfiguration>"
                '<VideoEncoderConfiguration token="vec1" name="Encoder">'
                f'<Encoding>{profile["encoding"]}</Encoding>'
                "<Resolution>"
                f'<Width>{profile["width"]}</Width>'
                f'<Height>{profile["height"]}</Height>'
                "</Resolution>"
                "<RateControl>"
                f'<BitrateLimit>{profile["bitrate"]}</BitrateLimit>'
                "</RateControl>"
                "</VideoEncoderConfiguration>"
                '<PTZConfiguration token="ptz1" name="PTZ">'
                '<PTZNode token="node1"/>'
                "</PTZConfiguration>"
                f"</{element}>"
            )
        body = (
            f'<GetProfilesResponse xmlns="{MEDIA_NS}">'
            + "".join(profiles)
            + "</GetProfilesResponse>"
        )
        return self._cap(self._envelope(body))

    def stream_uri_response(self, token: str = "profile_1") -> str:
        uri = f"rtsp://{self.host}:554/live/{token}"
        body = (
            f'<GetStreamUriResponse xmlns="{MEDIA_NS}">'
            "<MediaUri>"
            f"<Uri>{uri}</Uri>"
            "<InvalidAfterConnect>false</InvalidAfterConnect>"
            "<Timeout>PT0S</Timeout>"
            "</MediaUri>"
            "</GetStreamUriResponse>"
        )
        return self._cap(self._envelope(body))

    def snapshot_uri_response(self, token: str = "profile_1") -> str:
        uri = f"http://{self.host}:{self.port}/snapshot/{token}.jpg"
        body = (
            f'<GetSnapshotUriResponse xmlns="{MEDIA_NS}">'
            f"<MediaUri><Uri>{uri}</Uri></MediaUri>"
            "</GetSnapshotUriResponse>"
        )
        return self._cap(self._envelope(body))

    def ptz_capabilities_response(self) -> str:
        body = (
            f'<GetServiceCapabilitiesResponse xmlns="{PTZ_NS}">'
            '<Capabilities EFlip="false" Reverse="false" GetCompatibleConfigurations="true"/>'
            "</GetServiceCapabilitiesResponse>"
        )
        return self._cap(self._envelope(body))

    def ptz_nodes_response(self) -> str:
        node = (
            '<PTZNode token="node1" name="PTZ-1">'
            "<SupportedPTZSpaces>"
            "<AbsolutePanTiltPositionSpace>"
            "<XRange><Min>-1</Min><Max>1</Max></XRange>"
            "<YRange><Min>-1</Min><Max>1</Max></YRange>"
            "</AbsolutePanTiltPositionSpace>"
            "</SupportedPTZSpaces>"
            "</PTZNode>"
        )
        body = f'<GetNodesResponse xmlns="{PTZ_NS}"><PTZNodes>{node}</PTZNodes></GetNodesResponse>'
        return self._cap(self._envelope(body))

    def ptz_status_response(self) -> str:
        body = (
            f'<GetStatusResponse xmlns="{PTZ_NS}">'
            "<PTZStatus>"
            '<Position><PanTilt x="0.0" y="0.0"/><Zoom x="0.0"/></Position>'
            "<MoveStatus><PanTilt>IDLE</PanTilt><Zoom>IDLE</Zoom></MoveStatus>"
            "<Error>NO_ERROR</Error>"
            "</PTZStatus>"
            "</GetStatusResponse>"
        )
        return self._cap(self._envelope(body))

    def generic_capabilities_response(self, service: str) -> str:
        body = (
            f'<GetServiceCapabilitiesResponse xmlns="{_SERVICE_NS.get(service, DEVICE_NS)}">'
            "<Capabilities/>"
            "</GetServiceCapabilitiesResponse>"
        )
        return self._cap(self._envelope(body))

    # ------------------------------------------------------------------ request handling
    def handle_soap(
        self,
        request_xml: str,
        headers: dict[str, str] | None = None,
        *,
        path: str = "",
    ) -> tuple[int, str]:
        """Route one SOAP request; returns ``(http_status, body)``."""
        service, action = _soap_action(request_xml)
        if not action:
            return 400, ""
        if self.require_auth and not self.verify_wssec(request_xml):
            return 401, "<html><body>401 Unauthorized</body></html>"
        if action in self.fault_actions:
            return 500, self.soap_fault()
        if service == "device":
            if action == "GetDeviceInformation":
                return 200, self.device_info_response()
            if action == "GetServices":
                return 200, self.services_response()
            if action == "GetCapabilities":
                return 200, self.capabilities_response()
            if action == "GetScopes":
                return 200, self.scopes_response()
            if action == "GetNetworkInterfaces":
                return 200, self._envelope(
                    f'<GetNetworkInterfacesResponse xmlns="{DEVICE_NS}">'
                    '<NetworkInterfaces token="eth0">'
                    "<Enabled>true</Enabled><IPv4><Enabled>true</Enabled></IPv4>"
                    "</NetworkInterfaces></GetNetworkInterfacesResponse>"
                )
            if action == "GetSystemDateAndTime":
                return 200, self._envelope(
                    f'<GetSystemDateAndTimeResponse xmlns="{DEVICE_NS}">'
                    "<SystemDateAndTime><DateTimeType>Manual</DateTimeType>"
                    "<UTCDateTime><Date><Year>2025</Year><Month>1</Month><Day>1</Day></Date>"
                    "<Time><Hour>0</Hour><Minute>0</Minute><Second>0</Second></Time></UTCDateTime>"
                    "</SystemDateAndTime></GetSystemDateAndTimeResponse>"
                )
        elif service == "media":
            if action == "GetProfiles":
                return 200, self.profiles_response()
            if action == "GetStreamUri":
                return 200, self.stream_uri_response()
            if action == "GetSnapshotUri":
                return 200, self.snapshot_uri_response()
            if action == "GetServiceCapabilities":
                return 200, self.generic_capabilities_response("media")
        elif service == "ptz":
            if not self.ptz_supported:
                return 500, self.soap_fault(reason="PTZ is not supported by this device")
            if action == "GetServiceCapabilities":
                return 200, self.ptz_capabilities_response()
            if action == "GetNodes":
                return 200, self.ptz_nodes_response()
            if action == "GetStatus":
                return 200, self.ptz_status_response()
        elif service in _SERVICE_NS and action == "GetServiceCapabilities":
            return 200, self.generic_capabilities_response(service)
        return 500, self.soap_fault()

    async def send(self, xml: str, headers: dict[str, str]) -> tuple[int, str]:
        """Async ``send`` callable for the ONVIF adapter and SOAP clients."""
        return self.handle_soap(xml, headers)

    def no_response_send(self):
        """A send callable that behaves like an unreachable device."""

        async def send(_xml: str, _headers: dict[str, str]) -> tuple[int, str]:
            return 0, ""

        return send

    def slow_send(self, ticks: int = 2):
        """A send callable that yields ``ticks`` times before replying.

        ``asyncio.sleep(0)`` keeps the delay deterministic and instant while
        still exercising await paths.
        """

        async def send(xml: str, headers: dict[str, str]) -> tuple[int, str]:
            for _ in range(max(0, ticks)):
                await asyncio.sleep(0)
            return self.handle_soap(xml, headers)

        return send

    def raising_send(self, exc: BaseException | None = None):
        """A send callable that raises a transport error."""
        error = exc if exc is not None else TimeoutError("simulated ONVIF timeout")

        async def send(_xml: str, _headers: dict[str, str]) -> tuple[int, str]:
            raise error

        return send

    def http_probe(self) -> _FakeHTTPProbe:
        """A fake probe object (``post``/``get``) backed by this simulator."""
        return _FakeHTTPProbe(self)
