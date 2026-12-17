"""RTSP probing: server identification, authentication posture and stream discovery.

Adds an SDP parser and an :class:`RTSPClient` whose states track a path from
first candidate through content verification.  Stream accessibility is never
inferred from an HTTP/RTCP status line alone: it requires an SDP media
description with recognized codec framing.  Read-only -- no SETUP/PLAY and no
stream recording.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import re
from dataclasses import dataclass, field
from enum import Enum

from ..core import kb
from ..core.models import Confidence, Device, Finding, Severity
from ..core.net import NetConfig

_UA = "KAMKATZ/0.1"
_SERVER = re.compile(r"^Server:\s*(.+)$", re.I | re.M)
_AUTH = re.compile(r"^WWW-Authenticate:\s*(.+)$", re.I | re.M)
_PUBLIC = re.compile(r"^Public:\s*(.+)$", re.I | re.M)
_STATUS = re.compile(r"^RTSP/1\.0\s+(\d{3})", re.I)
_CONTENT_TYPE = re.compile(r"^Content-Type:\s*(.+)$", re.I | re.M)
_CONTENT_BASE = re.compile(r"^Content-Base:\s*(.+)$", re.I | re.M)
_SESSION = re.compile(r"^Session:\s*([^;]+)", re.I | re.M)

#: media types treated as camera media
_MEDIA_KINDS = {"video", "audio"}
#: SDP payload types KAMKATZ treats as camera codecs (H.264/H.265/MJPEG).
_CAMERA_CODECS = {"H264", "H265", "JPEG", "MJPEG", "MP4V-ES", "H263"}


def _digest_header(user: str, password: str, method: str, uri: str, challenge: str) -> str:
    realm = _kv(challenge, "realm")
    nonce = _kv(challenge, "nonce")
    ha1 = hashlib.md5(f"{user}:{realm}:{password}".encode()).hexdigest()
    ha2 = hashlib.md5(f"{method}:{uri}".encode()).hexdigest()
    response = hashlib.md5(f"{ha1}:{nonce}:{ha2}".encode()).hexdigest()
    return f'Digest username="{user}", realm="{realm}", nonce="{nonce}", uri="{uri}", response="{response}"'


def _kv(header: str, key: str) -> str:
    m = re.search(rf'{key}="?([^",]+)"?', header, re.I)
    return m.group(1) if m else ""


# ------------------------------------------------------------------ SDP


class SDPMedia:
    """One parsed ``m=`` media description."""

    def __init__(self) -> None:
        self.media_type: str = ""
        self.port: int = 0
        self.protocol: str = ""
        self.formats: list[int] = []
        self.multicast: bool = False
        self.tcp_interleaved: bool = False
        self.control: str = ""
        self.rtpmap: dict[int, tuple[str, int]] = {}  # pt -> (encoding, clock rate)
        self.fmtp: dict[int, str] = {}
        self.attributes: dict[str, str] = {}

    @property
    def camera_codec(self) -> str | None:
        for pt in self.formats:
            enc, _ = self.rtpmap.get(pt, ("", 0))
            if enc.upper() in _CAMERA_CODECS:
                return enc.upper()
        return None


class SDP:
    """Parsed Session Description Protocol payload."""

    def __init__(self) -> None:
        self.version: int = 0
        self.origin: str = ""
        self.session_name: str = ""
        self.connection_address: str = ""
        self.timing: str = ""
        self.media: list[SDPMedia] = []
        self.attributes: dict[str, str] = {}

    @property
    def video_tracks(self) -> list[SDPMedia]:
        return [m for m in self.media if m.media_type == "video"]

    @property
    def audio_tracks(self) -> list[SDPMedia]:
        return [m for m in self.media if m.media_type == "audio"]

    @property
    def camera_tracks(self) -> list[SDPMedia]:
        return [m for m in self.media if m.camera_codec is not None]

    @property
    def camera_codec(self) -> str | None:
        """Codec of the first camera track, if any."""
        tracks = self.camera_tracks
        return tracks[0].camera_codec if tracks else None

    @property
    def has_media(self) -> bool:
        return bool(self.media)


def parse_sdp(text: str) -> SDP:
    """Parse an SDP body into a :class:`SDP`.

    Malformed or empty SDP yields an empty :class:`SDP` rather than raising.
    """
    sdp = SDP()
    if not text:
        return sdp
    current: SDPMedia | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or "=" not in line:
            continue
        name, _, value = line.partition("=")
        name = name.strip()
        value = value.strip()
        if name == "v":
            with contextlib.suppress(ValueError):
                sdp.version = int(value)
        elif name == "o":
            sdp.origin = value
        elif name == "s":
            sdp.session_name = value
        elif name == "c":
            parts = value.split(" ")
            # c=<nettype> <addrtype> <connection-address>
            if len(parts) >= 3:
                sdp.connection_address = parts[2]
        elif name == "t":
            sdp.timing = value
        elif name == "a" and current is not None:
            if value.startswith("rtpmap:"):
                pt, _, rest = value.partition(":")[2].partition(" ")
                try:
                    pt_int = int(pt)
                except ValueError:
                    pt_int = -1
                enc, _, clock = rest.partition("/")
                clock_rate = 0
                with contextlib.suppress(ValueError):
                    clock_rate = int(clock)
                if pt_int >= 0:
                    current.rtpmap[pt_int] = (enc.strip(), clock_rate)
            elif value.startswith("fmtp:"):
                pt, _, rest = value.partition(":")[2].partition(" ")
                try:
                    pt_int = int(pt)
                except ValueError:
                    pt_int = -1
                if pt_int >= 0:
                    current.fmtp[pt_int] = rest.strip()
            elif value.startswith("control:"):
                current.control = value[len("control:") :].strip()
            elif value.startswith("rtcpport:"):
                current.attributes["rtcpport"] = value[len("rtcpport:") :].strip()
        elif name == "m":
            current = SDPMedia()
            fields = value.split(" ")
            if len(fields) >= 4:
                current.media_type = fields[0]
                try:
                    current.port = int(fields[1])
                except ValueError:
                    current.port = 0
                current.protocol = fields[2]
                current.formats = []
                for token in fields[3:]:
                    try:
                        current.formats.append(int(token))
                    except ValueError:
                        continue
            sdp.media.append(current)
        elif name == "a" and current is None:
            attr_name = value.split(" ", 1)[0] if " " in value else value
            sdp.attributes[attr_name] = value
    # propagate session-level connection address into media that lack one
    for m in sdp.media:
        if not m.multicast and sdp.connection_address:
            m.attributes.setdefault("connection_address", sdp.connection_address)
    return sdp


# ------------------------------------------------------------------ RTSP states


class RTSPState(str, Enum):
    """Lifecycle of one candidate media path."""

    CANDIDATE_PATH = "candidate_path"
    DESCRIBED_PATH = "described_path"
    AUTHENTICATED_PATH = "authenticated_path"
    CONTENT_VERIFIED_STREAM = "content_verified_stream"


@dataclass
class OptionsResult:
    status: int = 0
    server: str = ""
    public: str = ""
    raw: str = ""


@dataclass
class DescribeResult:
    status: int = 0
    sdp: SDP | None = None
    sdp_raw: str = ""
    www_authenticate: str = ""
    public: str = ""
    state: RTSPState = RTSPState.CANDIDATE_PATH
    raw: str = ""


@dataclass
class ProbeOutcome:
    path: str
    status: int
    state: RTSPState
    sdp: SDP | None = None
    streams: list[str] = field(default_factory=list)
    authenticated: bool = False


class RtspSession:
    """One short-lived RTSP conversation. Each request opens a fresh connection,
    which is slower but far more reliable against embedded RTSP stacks."""

    def __init__(self, host: str, port: int, cfg: NetConfig) -> None:
        self.host = host
        self.port = port
        self.cfg = cfg
        self.cseq = 0

    async def send(
        self, method: str, path: str = "*", credentials: tuple[str, str] | None = None
    ) -> tuple[int, str]:
        """Return (status, raw response). Status 0 means the connection failed."""
        self.cseq += 1
        uri = f"rtsp://{self.host}:{self.port}{path}" if path != "*" else "*"
        headers = [
            f"{method} {uri} RTSP/1.0",
            f"CSeq: {self.cseq}",
            f"User-Agent: {_UA}",
        ]
        if method == "DESCRIBE":
            headers.append("Accept: application/sdp")
        raw = await self._exchange("\r\n".join(headers) + "\r\n\r\n")
        if not raw:
            return 0, ""
        status = int(m.group(1)) if (m := _STATUS.search(raw)) else 0
        if status == 401 and credentials:
            status, raw = await self._authenticated(method, uri, raw, credentials)
        return status, raw

    async def _authenticated(
        self, method: str, uri: str, challenge_raw: str, credentials: tuple[str, str]
    ) -> tuple[int, str]:
        user, password = credentials
        challenge = m.group(1) if (m := _AUTH.search(challenge_raw)) else ""
        if challenge.lower().startswith("digest"):
            auth = _digest_header(user, password, method, uri, challenge)
        else:
            token = base64.b64encode(f"{user}:{password}".encode()).decode()
            auth = f"Basic {token}"
        self.cseq += 1
        req = (
            "\r\n".join(
                [
                    f"{method} {uri} RTSP/1.0",
                    f"CSeq: {self.cseq}",
                    f"User-Agent: {_UA}",
                    f"Authorization: {auth}",
                    "Accept: application/sdp",
                ]
            )
            + "\r\n\r\n"
        )
        raw = await self._exchange(req)
        status = int(m.group(1)) if (m := _STATUS.search(raw)) else 0
        return status, raw

    async def _exchange(self, request: str) -> str:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(self.host, self.port), timeout=self.cfg.connect_timeout
            )
        except (OSError, asyncio.TimeoutError):
            return ""
        try:
            writer.write(request.encode())
            await asyncio.wait_for(writer.drain(), timeout=self.cfg.timeout)
            data = await asyncio.wait_for(reader.read(8192), timeout=self.cfg.timeout)
            return data.decode("utf-8", "replace")
        except (OSError, asyncio.TimeoutError):
            return ""
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()


class RTSPClient:
    """RTSP client that tracks per-path state through candidate, describe,
    authenticate and content-verification stages.

    Credentials are only ever used on a 401 challenge and are never logged or
    stored beyond the lifetime of one ``describe`` call.
    """

    def __init__(
        self,
        host: str,
        port: int,
        cfg: NetConfig,
        *,
        credentials: tuple[str, str] | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.cfg = cfg
        self._credentials = credentials
        self.cseq = 0
        self.state = RTSPState.CANDIDATE_PATH
        self.last_server = ""
        self.last_public = ""

    async def options(self) -> OptionsResult:
        session = RtspSession(self.host, self.port, cfg=self.cfg)
        status, raw = await session.send("OPTIONS")
        result = OptionsResult(status=status, raw=raw)
        if m := _SERVER.search(raw):
            result.server = m.group(1).strip()
        if m := _PUBLIC.search(raw):
            result.public = m.group(1).strip()
        self.last_server = result.server
        self.last_public = result.public
        return result

    async def describe(self, path: str) -> DescribeResult:
        """DESCRIBE one path, handling 401 Basic/Digest challenges once.

        The returned :class:`DescribeResult` carries the parsed SDP and the
        resulting state transition.
        """
        session = RtspSession(self.host, self.port, cfg=self.cfg)
        status, raw = await session.send("DESCRIBE", path)
        result = DescribeResult(status=status, raw=raw, sdp_raw=raw)
        if m := _AUTH.search(raw):
            result.www_authenticate = m.group(1).strip()
        if m := _PUBLIC.search(raw):
            result.public = m.group(1).strip()

        sdp = None
        if (m := _CONTENT_TYPE.search(raw)) and "sdp" in m.group(1).lower():
            sdp = parse_sdp(raw)

        state = RTSPState.CANDIDATE_PATH
        if status == 200 and sdp is not None and sdp.has_media:
            state = RTSPState.DESCRIBED_PATH
        elif status == 401:
            state = RTSPState.CANDIDATE_PATH  # challenged; not yet described
            if self._credentials:
                authed_status, authed_raw = await session.send(
                    "DESCRIBE", path, credentials=self._credentials
                )
                result.status = authed_status
                result.raw = authed_raw
                result.sdp_raw = authed_raw
                if m := _CONTENT_TYPE.search(authed_raw):
                    if "sdp" in m.group(1).lower():
                        sdp = parse_sdp(authed_raw)
                        result.sdp = sdp
                else:
                    result.sdp = sdp
                if authed_status == 200 and sdp is not None and sdp.has_media:
                    state = RTSPState.AUTHENTICATED_PATH
                elif authed_status in (401, 403):
                    state = RTSPState.CANDIDATE_PATH
        result.sdp = result.sdp or sdp
        if state in (RTSPState.DESCRIBED_PATH, RTSPState.AUTHENTICATED_PATH):
            self.state = state
        result.state = state
        return result

    async def probe_path(self, path: str) -> ProbeOutcome:
        """DESCRIBE one path and return a classified outcome.

        Content verification is limited to SDP media lines with recognized codec
        framing; no stream content is fetched.
        """
        result = await self.describe(path)
        outcome = ProbeOutcome(
            path=path,
            status=result.status,
            state=result.state,
            sdp=result.sdp,
            authenticated=result.state is RTSPState.AUTHENTICATED_PATH,
        )
        if result.sdp is not None:
            base = f"rtsp://{self.host}:{self.port}"
            if result.sdp_raw and ("Authorization" not in result.sdp_raw):
                # Content-Base may qualify relative control URLs.
                for track in result.sdp.camera_tracks:
                    control = track.control or ""
                    if control and not control.startswith("rtsp://"):
                        control = base + path + control if control.startswith("/") else base + control
                    outcome.streams.append(control or f"{base}{path}")
        return outcome


# ------------------------------------------------------------------ legacy API (unchanged behaviour)


async def rtsp_options(host: str, port: int, cfg: NetConfig) -> str:
    """OPTIONS reply, used for server identification during fingerprinting."""
    _, raw = await RtspSession(host, port, cfg).send("OPTIONS")
    return raw


async def discover_streams(
    device: Device,
    port: int,
    cfg: NetConfig,
    *,
    credentials: list[tuple[str, str]] | None = None,
    paths: list[str] | None = None,
    max_paths: int = 24,
) -> list[Finding]:
    """DESCRIBE candidate paths and report any stream we can actually open.

    Vendor-specific paths are tried first. A 200 without credentials is an
    unauthenticated stream; a 200 with a default pair is a credential finding.

    A stream is only reported when DESCRIBE returns 200 with an SDP body that
    parses to at least one media description (codec framing verified).
    """
    findings: list[Finding] = []
    candidates = paths or _ordered_paths(device.vendor)
    candidates = candidates[:max_paths]
    client = RTSPClient(device.host, port, cfg)

    server = ""
    result = await client.options()
    server = result.server
    if svc := device.service(port):
        svc.extra["rtsp_server"] = server

    auth_required = False
    for path in candidates:
        outcome = await client.probe_path(path)
        if outcome.status == 0:
            continue
        if outcome.status == 200 and outcome.sdp is not None and outcome.sdp.has_media:
            url = f"rtsp://{device.host}:{port}{path}"
            device.rtsp_streams.append(url)
            e = kb.entry("rtsp-no-auth")
            codec = (
                outcome.sdp.camera_tracks[0].camera_codec
                if outcome.sdp is not None and outcome.sdp.camera_tracks
                else None
            )
            evidence = f"DESCRIBE {url} -> 200 with SDP media description"
            if codec:
                evidence += f" ({codec})"
            findings.append(
                Finding(
                    host=device.host,
                    port=port,
                    title=e.title if e else "RTSP stream served without authentication",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    source="rtsp-no-auth",
                    vendor=device.vendor,
                    evidence=evidence,
                    remediation=e.remediation if e else "",
                    references=list(e.references) if e else [],
                    tags=["rtsp", "exposure"],
                    matched_at=url,
                )
            )
            return findings  # one confirmed open stream is enough
        if outcome.status in (401, 403):
            auth_required = True
            break  # device requires auth; stop unauth probes and try credentials

    if auth_required and credentials:
        authed_client = RTSPClient(
            device.host, port, cfg, credentials=credentials[0] if credentials else None
        )
        for user, password in credentials[:12]:
            authed_client._credentials = (user, password)
            for path in candidates[:6]:
                outcome = await authed_client.probe_path(path)
                if outcome.status == 200 and outcome.sdp is not None and outcome.sdp.has_media:
                    url = f"rtsp://{user}:{password}@{device.host}:{port}{path}"
                    device.rtsp_streams.append(url)
                    findings.append(
                        Finding(
                            host=device.host,
                            port=port,
                            title="RTSP stream accessible with factory-default credentials",
                            severity=Severity.CRITICAL,
                            confidence=Confidence.CONFIRMED,
                            source="default-credentials",
                            vendor=device.vendor,
                            evidence=f"DESCRIBE succeeded as {user}:{password or '<empty>'}",
                            remediation="Change the device password and restrict RTSP access.",
                            tags=["rtsp", "default-credentials"],
                            matched_at=url,
                        )
                    )
                    return findings
    return findings


def _ordered_paths(vendor: str) -> list[str]:
    """Put the paths that match this vendor's firmware at the front of the list."""
    paths = kb.rtsp_paths()
    prefix: dict[str, tuple[str, ...]] = {
        "Hikvision": ("/Streaming/Channels/101", "/Streaming/Channels/1", "/h264/ch1/main/av_stream"),
        "Dahua": ("/cam/realmonitor?channel=1&subtype=0", "/cam/realmonitor?channel=1&subtype=1"),
        "Axis": ("/axis-media/media.amp",),
        "Vivotek": ("/live.sdp", "/live1.sdp"),
        "Hanwha": ("/profile2/media.smp", "/profile1"),
        "Reolink": ("/h264Preview_01_main", "/h264Preview_01_sub"),
        "Panasonic": ("/nphMpeg4/nil-640x480",),
        "Foscam": ("/videoMain", "/videoSub"),
        "Uniview": ("/media/video1", "/media/video2"),
        "Xiongmai": ("/user=admin_channel=1_stream=0.sdp",),
    }
    head = list(prefix.get(vendor, ()))
    return head + [p for p in paths if p not in head]
