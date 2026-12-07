"""Deterministic in-memory Hikvision ISAPI-like simulator.

Serves the ISAPI documents the KAMKATZ Hikvision adapter parses
(``deviceInfo``, ``status``, ``InputProxy/channels``, ``Streaming/channels``)
through the adapter's ``HttpFetcher`` protocol, with several firmware branches,
Basic/Digest auth challenges and no legacy CGI tree.

The simulator never opens a socket and every document is bounded by
``MAX_BODY_BYTES``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlsplit

from kamkatz.recon.adapters.base import AdapterCredentials, AdapterHttpResponse, AuthScheme

MAX_BODY_BYTES = 64 * 1024
ISAPI_NS = "http://www.hikvision.com/ver20/XMLSchema"

DEVICE_INFO = "/ISAPI/System/deviceInfo"
STATUS = "/ISAPI/System/status"
INPUT_PROXY_CHANNELS = "/ISAPI/ContentMgmt/InputProxy/channels"
STREAMING_CHANNELS = "/ISAPI/Streaming/channels"

#: firmware branches the simulator can pretend to be
BRANCHES: tuple[str, ...] = ("modern", "nvr", "minimal", "legacy-cgi")


@dataclass
class ISAPISimulator:
    """One simulated ISAPI device."""

    host: str = "127.0.0.1"
    port: int = 80
    model: str = "DS-2CD2042WD-I"
    firmware: str = "V5.5.0 build 170725"
    serial: str = "DS-2CD2042WD-I20180101AAWR123456789"
    device_name: str = "Front Door"
    device_type: str = "IPCamera"
    mac: str = "aa:bb:cc:dd:ee:ff"
    branch: str = "modern"
    require_auth: bool = True
    auth_scheme: str = "digest"
    realm: str = "IP Camera"
    username: str = "admin"
    password: str = "admin"
    nonce: str = "6f1d3c2b9a8e7d6c5b4a39281706f5e4"
    max_body_bytes: int = MAX_BODY_BYTES
    channels: list[dict[str, str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not self.channels:
            self.channels = [
                {
                    "id": "1",
                    "name": "Front Door",
                    "online": "true",
                    "streaming": "true",
                    "protocol": "ONVIF",
                    "ip": "192.0.2.11",
                    "port": "80",
                },
                {
                    "id": "2",
                    "name": "Back Yard",
                    "online": "true",
                    "streaming": "false",
                    "protocol": "HIKVISION",
                    "ip": "192.0.2.12",
                    "port": "8000",
                },
            ]

    # ------------------------------------------------------------------ documents
    def _cap(self, text: str) -> str:
        return text[: self.max_body_bytes]

    def device_info_xml(self, branch: str | None = None) -> str:
        branch = branch or self.branch
        if branch == "minimal":
            return self._cap(
                f"<DeviceInfo><model>{self.model}</model>"
                f"<firmwareVersion>{self.firmware}</firmwareVersion></DeviceInfo>"
            )
        if branch == "truncated":
            full = self.device_info_xml("modern")
            return full[: len(full) // 2]
        namespace = "" if branch == "legacy-cgi" else f' xmlns="{ISAPI_NS}"'
        return self._cap(
            f"<DeviceInfo{namespace}>"
            f"<deviceName>{self.device_name}</deviceName>"
            f"<deviceID>{self.serial}</deviceID>"
            f"<model>{self.model}</model>"
            f"<serialNumber>{self.serial}</serialNumber>"
            f"<firmwareVersion>{self.firmware}</firmwareVersion>"
            "<firmwareReleasedDate>2018-01-01</firmwareReleasedDate>"
            "<hardwareVersion>1.0</hardwareVersion>"
            "<encoderVersion>V7.3</encoderVersion>"
            f"<deviceType>{self.device_type}</deviceType>"
            f"<macAddress>{self.mac}</macAddress>"
            "<username>admin</username>"
            "<password>never-read</password>"
            "</DeviceInfo>"
        )

    def status_xml(self) -> str:
        return self._cap(
            f"<DeviceStatus xmlns=\"{ISAPI_NS}\">"
            "<currentDeviceTime>2025-01-01T00:00:00Z</currentDeviceTime>"
            "<deviceUpTime>123456</deviceUpTime>"
            "<PTZ><supported>true</supported></PTZ>"
            "</DeviceStatus>"
        )

    def input_channels_xml(self) -> str:
        entries = "".join(
            "<InputProxyChannel>"
            f"<id>{channel['id']}</id>"
            f"<name>{channel['name']}</name>"
            f"<online>{channel['online']}</online>"
            f"<streaming>{channel['streaming']}</streaming>"
            "<sourceInputPortDescriptor>"
            f"<proxyProtocol>{channel['protocol']}</proxyProtocol>"
            f"<ipAddress>{channel['ip']}</ipAddress>"
            f"<managePortNo>{channel['port']}</managePortNo>"
            "</sourceInputPortDescriptor>"
            "</InputProxyChannel>"
            for channel in self.channels
        )
        return self._cap(
            f"<InputProxyChannelList xmlns=\"{ISAPI_NS}\">{entries}</InputProxyChannelList>"
        )

    def streaming_channels_xml(self) -> str:
        entries = "".join(
            "<StreamingChannel>"
            f"<id>{channel['id']}01</id>"
            f"<channelName>{channel['name']} Main</channelName>"
            "<enabled>true</enabled>"
            "<Video>"
            "<videoCodecType>H.264</videoCodecType>"
            "<videoResolutionWidth>1920</videoResolutionWidth>"
            "<videoResolutionHeight>1080</videoResolutionHeight>"
            "<maxFrameRate>25</maxFrameRate>"
            "<PTZ><PTZChannelID>1</PTZChannelID></PTZ>"
            "</Video>"
            "<Audio><audioCompressionType>G.711ulaw</audioCompressionType></Audio>"
            "</StreamingChannel>"
            for channel in self.channels
        )
        return self._cap(
            f"<StreamingChannelList xmlns=\"{ISAPI_NS}\">{entries}</StreamingChannelList>"
        )

    # ------------------------------------------------------------------ auth
    def challenge_header(self) -> str:
        if self.auth_scheme == "basic":
            return f'Basic realm="{self.realm}"'
        return (
            f'Digest qop="auth", realm="{self.realm}", nonce="{self.nonce}", '
            "stale=FALSE"
        )

    def unauthorized(self, path: str) -> tuple[int, dict[str, str], str]:
        return (
            401,
            {"WWW-Authenticate": self.challenge_header(), "Server": "App-webs/"},
            "<ResponseStatus><statusCode>4</statusCode>"
            "<statusString>Invalid Operation</statusString></ResponseStatus>",
        )

    # ------------------------------------------------------------------ routing
    def handle(
        self,
        path: str,
        *,
        auth_header: str = "",
        authorized: bool = False,
    ) -> tuple[int, dict[str, str], str]:
        """Return ``(status, headers, body)`` for one request path."""
        route = urlsplit(path).path if "://" in path else path.split("?", 1)[0]
        headers = {"Server": "App-webs/", "Content-Type": "application/xml"}
        # Old firmware served the legacy CGI tree; this branch has no ISAPI at all.
        if self.branch == "legacy-cgi" or route.startswith("/System/") or route.startswith("/cgi-bin/"):
            return 404, headers, ""
        if self.require_auth and not authorized:
            return self.unauthorized(path)
        if route == DEVICE_INFO:
            return 200, headers, self.device_info_xml()
        if route == STATUS:
            return 200, headers, self.status_xml()
        if route == INPUT_PROXY_CHANNELS:
            return 200, headers, self.input_channels_xml()
        if route == STREAMING_CHANNELS:
            return 200, headers, self.streaming_channels_xml()
        return 404, headers, ""

    async def fetch(
        self,
        url: str,
        *,
        credentials: AdapterCredentials | None = None,
        auth: AuthScheme = AuthScheme.NONE,
        headers: dict[str, str] | None = None,
    ) -> AdapterHttpResponse:
        """``HttpFetcher`` implementation used by the real ISAPI adapter."""
        authorized = (
            credentials is not None
            and credentials.username == self.username
            and credentials.password == self.password
        )
        auth_header = ""
        if credentials is not None and auth is not AuthScheme.NONE:
            auth_header = f"{auth.value} credentials-present"
        status, response_headers, body = self.handle(
            url, auth_header=auth_header, authorized=authorized
        )
        return AdapterHttpResponse(
            status_code=status,
            headers=dict(response_headers),
            body=body,
            url=url,
        )
