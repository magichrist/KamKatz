"""ONVIF Media1/Media2 service read-only client.

Exposes media profiles, stream URIs and snapshot URIs.  Nothing here opens a
stream or captures content: only metadata is read.  ``GetStreamUri`` and
``GetSnapshotUri`` require approved credentials when the device demands
authentication; the caller supplies them explicitly.

Transport-agnostic: takes a ``send`` callable ``(xml, headers) -> (status,
text)`` so unit tests feed canned SOAP replies without opening a socket.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

MEDIA1_NS = "http://www.onvif.org/ver10/media/wsdl"
MEDIA2_NS = "http://www.onvif.org/ver20/media/wsdl"
SCHEMA_NS = "http://www.onvif.org/ver10/schema"
SOAP_ENV_NS = "http://www.w3.org/2003/05/soap-envelope"

SendFn = Callable[[str, dict[str, str]], Any]


def _local(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _first_text(element: ET.Element | None, local: str) -> str:
    if element is None:
        return ""
    for child in element.iter():
        if _local(child.tag) == local and child.text:
            return child.text.strip()
    return ""


def _find(element: ET.Element | None, local: str) -> ET.Element | None:
    if element is None:
        return None
    for child in element.iter():
        if _local(child.tag) == local:
            return child
    return None


def _children(element: ET.Element | None, local: str) -> list[ET.Element]:
    if element is None:
        return []
    return [c for c in element if _local(c.tag) == local]


def _attr(element: ET.Element | None, name: str) -> str:
    if element is None:
        return ""
    return element.attrib.get(name, "")


@dataclass(slots=True)
class VideoSourceConfiguration:
    token: str = ""
    name: str = ""
    source_token: str = ""


@dataclass(slots=True)
class AudioSourceConfiguration:
    token: str = ""
    name: str = ""
    source_token: str = ""


@dataclass(slots=True)
class VideoEncoderConfiguration:
    token: str = ""
    name: str = ""
    encoding: str = ""
    resolution: str = ""
    bitrate: int | None = None


@dataclass(slots=True)
class AudioEncoderConfiguration:
    token: str = ""
    name: str = ""
    encoding: str = ""
    bitrate: int | None = None


@dataclass(slots=True)
class PTZConfiguration:
    token: str = ""
    name: str = ""
    ptz_node_token: str = ""


@dataclass(slots=True)
class MediaProfile:
    token: str = ""
    name: str = ""
    video_source: VideoSourceConfiguration = field(default_factory=VideoSourceConfiguration)
    audio_source: AudioSourceConfiguration = field(default_factory=AudioSourceConfiguration)
    video_encoder: VideoEncoderConfiguration = field(default_factory=VideoEncoderConfiguration)
    audio_encoder: AudioEncoderConfiguration = field(default_factory=AudioEncoderConfiguration)
    ptz: PTZConfiguration = field(default_factory=PTZConfiguration)


@dataclass(slots=True)
class GetProfilesResult:
    profiles: list[MediaProfile] = field(default_factory=list)
    fault: str | None = None


@dataclass(slots=True)
class StreamUriResult:
    uri: str = ""
    fault: str | None = None


def _soap_envelope(body: str, header: str = "", extra_ns: str = "") -> str:
    ns = extra_ns if extra_ns else f' xmlns:trt="{MEDIA1_NS}" xmlns:tt="{SCHEMA_NS}"'
    return (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<s:Envelope xmlns:s="{SOAP_ENV_NS}"{ns}>'
        f"{header}"
        f"<s:Body>{body}</s:Body>"
        f"</s:Envelope>"
    )


class MediaClient:
    """Read-only ONVIF Media1/Media2 client."""

    def __init__(
        self,
        url: str,
        send: SendFn,
        *,
        media2: bool = False,
        timeout: float = 10.0,
    ) -> None:
        self.url = url
        self.send = send
        self.media2 = media2
        self.timeout = timeout

    @property
    def ns(self) -> str:
        return MEDIA2_NS if self.media2 else MEDIA1_NS

    async def _request(self, action: str, body: str, header: str = "") -> tuple[int, str]:
        envelope = _soap_envelope(
            f"<{action} xmlns=\"{self.ns}\">{body}</{action}>", header
        )
        headers = {"Content-Type": "application/soap+xml; charset=utf-8"}
        return await self.send(envelope, headers)

    async def get_profiles(
        self, credentials: tuple[str, str] | None = None
    ) -> GetProfilesResult:
        """List media profiles and their encoder/source configurations."""
        from .onvif_device_mgmt import ws_username_token

        header = ws_username_token(*credentials) if credentials else ""
        status, text = await self._request("GetProfiles", "", header)
        if status == 0:
            return GetProfilesResult()
        result = GetProfilesResult()
        body_xml = self._extract_body(text)
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        for profile in root.iter():
            if _local(profile.tag) == "Profile":
                result.profiles.append(self._parse_profile(profile))
        return result

    async def get_stream_uri(
        self,
        profile_token: str,
        stream: str = "RTP-Unicast",
        protocol: str = "RTSP",
        credentials: tuple[str, str] | None = None,
    ) -> StreamUriResult:
        from .onvif_device_mgmt import ws_username_token

        header = ws_username_token(*credentials) if credentials else ""
        body = (
            "<trt:StreamSetup>"
            f"<tt:Stream>{stream}</tt:Stream>"
            f"<tt:Transport><tt:Protocol>{protocol}</tt:Protocol></tt:Transport>"
            "</trt:StreamSetup>"
            f"<trt:ProfileToken>{profile_token}</trt:ProfileToken>"
        )
        status, text = await self._request("GetStreamUri", body, header)
        result = StreamUriResult()
        if status == 0:
            return result
        body_xml = self._extract_body(text)
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        media_uri = _find(root, "MediaUri")
        if media_uri is not None:
            result.uri = _first_text(media_uri, "Uri")
        return result

    async def get_snapshot_uri(
        self,
        profile_token: str,
        credentials: tuple[str, str] | None = None,
    ) -> StreamUriResult:
        from .onvif_device_mgmt import ws_username_token

        header = ws_username_token(*credentials) if credentials else ""
        body = f"<trt:ProfileToken>{profile_token}</trt:ProfileToken>"
        status, text = await self._request("GetSnapshotUri", body, header)
        result = StreamUriResult()
        if status == 0:
            return result
        body_xml = self._extract_body(text)
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        media_uri = _find(root, "MediaUri")
        if media_uri is not None:
            result.uri = _first_text(media_uri, "Uri")
        return result

    # ------------------------------------------------------------------ helpers

    def _extract_body(self, text: str) -> str | None:
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            return None
        for child in root:
            if _local(child.tag) == "Body":
                return ET.tostring(child, encoding="unicode")
        return None

    def _parse_profile(self, profile: ET.Element) -> MediaProfile:
        out = MediaProfile(
            token=_attr(profile, "token"),
            name=_attr(profile, "name"),
        )
        for child in profile:
            local = _local(child.tag)
            if local == "VideoSourceConfiguration":
                out.video_source = VideoSourceConfiguration(
                    token=_attr(child, "token"),
                    name=_attr(child, "name"),
                    source_token=_attr(_find(child, "Source"), "token"),
                )
            elif local == "AudioSourceConfiguration":
                out.audio_source = AudioSourceConfiguration(
                    token=_attr(child, "token"),
                    name=_attr(child, "name"),
                    source_token=_attr(_find(child, "Source"), "token"),
                )
            elif local == "VideoEncoderConfiguration":
                enc = child
                out.video_encoder = VideoEncoderConfiguration(
                    token=_attr(enc, "token"),
                    name=_attr(enc, "name"),
                    encoding=_first_text(enc, "Encoding"),
                    resolution=self._resolution(enc),
                    bitrate=self._bitrate(enc),
                )
            elif local == "AudioEncoderConfiguration":
                enc = child
                out.audio_encoder = AudioEncoderConfiguration(
                    token=_attr(enc, "token"),
                    name=_attr(enc, "name"),
                    encoding=_first_text(enc, "Encoding"),
                    bitrate=self._bitrate(enc),
                )
            elif local == "PTZConfiguration":
                out.ptz = PTZConfiguration(
                    token=_attr(child, "token"),
                    name=_attr(child, "name"),
                    ptz_node_token=_attr(_find(child, "PTZNode"), "token"),
                )
        return out

    @staticmethod
    def _resolution(encoder: ET.Element) -> str:
        size = _find(encoder, "Resolution")
        if size is None:
            return ""
        width = _first_text(size, "Width")
        height = _first_text(size, "Height")
        if width and height:
            return f"{width}x{height}"
        return ""

    @staticmethod
    def _bitrate(encoder: ET.Element) -> int | None:
        bitrate = _first_text(encoder, "Bitrate")
        if bitrate:
            try:
                return int(bitrate)
            except ValueError:
                return None
        return None
