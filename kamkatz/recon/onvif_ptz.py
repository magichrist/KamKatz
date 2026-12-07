"""Read-only ONVIF auxiliary service clients.

Covers PTZ, Imaging, Events, Analytics, Recording, Replay and DeviceIO.
Every operation is read-only metadata: no PTZ movement, no imaging writes, no
event triggers, no recording export, no I/O toggling.  Safe mode is the only
mode.

Transport-agnostic: each client takes a ``send`` callable
``(xml, headers) -> (status, text)`` so unit tests feed canned SOAP replies
without opening a socket.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

SOAP_ENV_NS = "http://www.w3.org/2003/05/soap-envelope"

PTZ_NS = "http://www.onvif.org/ver20/ptz/wsdl"
IMAGING_NS = "http://www.onvif.org/ver20/imaging/wsdl"
EVENTS_NS = "http://www.onvif.org/ver10/events/wsdl"
ANALYTICS_NS = "http://www.onvif.org/ver20/analytics/wsdl"
RECORDING_NS = "http://www.onvif.org/ver10/recording/wsdl"
REPLAY_NS = "http://www.onvif.org/ver10/replay/wsdl"
DEVICEIO_NS = "http://www.onvif.org/ver10/deviceio/wsdl"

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


def _soap_envelope(ns: str, action: str, body: str, header: str = "") -> str:
    return (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<s:Envelope xmlns:s="{SOAP_ENV_NS}" xmlns:t="{ns}">'
        f"{header}"
        f"<s:Body><t:{action}>{body}</t:{action}></s:Body>"
        f"</s:Envelope>"
    )


def _extract_body(text: str) -> str | None:
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    for child in root:
        if _local(child.tag) == "Body":
            return ET.tostring(child, encoding="unicode")
    return None


# ------------------------------------------------------------------ PTZ

@dataclass(slots=True)
class PTZSpace:
    uri: str = ""
    x_range: str = ""
    y_range: str = ""


@dataclass(slots=True)
class PTZNode:
    token: str = ""
    name: str = ""
    supported_ptz_spaces: list[PTZSpace] = field(default_factory=list)


@dataclass(slots=True)
class PTZStatus:
    position: dict[str, str] = field(default_factory=dict)
    move_status: str = ""
    fault: str | None = None


@dataclass(slots=True)
class PTZResult:
    nodes: list[PTZNode] = field(default_factory=list)
    status: PTZStatus = field(default_factory=PTZStatus)
    capabilities: dict[str, str] = field(default_factory=dict)
    fault: str | None = None


class PTZClient:
    """Read-only PTZ metadata: nodes, supported spaces, status.

    Never issues Move/ContinuousMove/RelativeMove/AbsoluteMove/GotoPreset.
    """

    def __init__(self, url: str, send: SendFn, *, timeout: float = 10.0) -> None:
        self.url = url
        self.send = send
        self.timeout = timeout

    async def _request(self, action: str, body: str, header: str = "") -> tuple[int, str]:
        envelope = _soap_envelope(PTZ_NS, action, body, header)
        headers = {"Content-Type": "application/soap+xml; charset=utf-8"}
        return await self.send(envelope, headers)

    async def get_service_capabilities(
        self, credentials: tuple[str, str] | None = None
    ) -> PTZResult:
        from .onvif_device_mgmt import ws_username_token

        header = ws_username_token(*credentials) if credentials else ""
        status, text = await self._request("GetServiceCapabilities", "", header)
        result = PTZResult()
        if status == 0:
            return result
        body_xml = _extract_body(text)
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        caps = _find(root, "Capabilities")
        if caps is not None:
            result.capabilities = dict(caps.attrib)
            for child in caps:
                if child.text and child.text.strip():
                    result.capabilities[_local(child.tag)] = child.text.strip()
        return result

    async def get_nodes(
        self, credentials: tuple[str, str] | None = None
    ) -> PTZResult:
        from .onvif_device_mgmt import ws_username_token

        header = ws_username_token(*credentials) if credentials else ""
        status, text = await self._request("GetNodes", "", header)
        result = PTZResult()
        if status == 0:
            return result
        body_xml = _extract_body(text)
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        for node in _children(root, "PTZNode"):
            ptz_node = PTZNode(token=_attr(node, "token"), name=_attr(node, "name"))
            for spaces in _children(node, "SupportedPTZSpaces"):
                for space in spaces:
                    ptz_node.supported_ptz_spaces.append(
                        PTZSpace(
                            uri=_first_text(space, "URI"),
                            x_range=_first_text(space, "XRange"),
                            y_range=_first_text(space, "YRange"),
                        )
                    )
            result.nodes.append(ptz_node)
        return result

    async def get_status(
        self, profile_token: str, credentials: tuple[str, str] | None = None
    ) -> PTZStatus:
        from .onvif_device_mgmt import ws_username_token

        header = ws_username_token(*credentials) if credentials else ""
        body = f"<t:ProfileToken>{profile_token}</t:ProfileToken>"
        status, text = await self._request("GetStatus", body, header)
        result = PTZStatus()
        if status == 0:
            return result
        body_xml = _extract_body(text)
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        position = _find(root, "Position")
        if position is not None:
            for child in position:
                if child.text and child.text.strip():
                    result.position[_local(child.tag)] = child.text.strip()
        result.move_status = _first_text(root, "MoveStatus")
        return result


# ------------------------------------------------------------------ Imaging

@dataclass(slots=True)
class ImagingResult:
    capabilities: dict[str, str] = field(default_factory=dict)
    settings: dict[str, str] = field(default_factory=dict)
    options: dict[str, str] = field(default_factory=dict)
    fault: str | None = None


class ImagingClient:
    """Read-only imaging options and current settings.  Never changes settings."""

    def __init__(self, url: str, send: SendFn, *, timeout: float = 10.0) -> None:
        self.url = url
        self.send = send
        self.timeout = timeout

    async def _request(self, action: str, body: str, header: str = "") -> tuple[int, str]:
        envelope = _soap_envelope(IMAGING_NS, action, body, header)
        headers = {"Content-Type": "application/soap+xml; charset=utf-8"}
        return await self.send(envelope, headers)

    async def get_service_capabilities(
        self, credentials: tuple[str, str] | None = None
    ) -> ImagingResult:
        from .onvif_device_mgmt import ws_username_token

        header = ws_username_token(*credentials) if credentials else ""
        status, text = await self._request("GetServiceCapabilities", "", header)
        result = ImagingResult()
        if status == 0:
            return result
        body_xml = _extract_body(text)
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        caps = _find(root, "Capabilities")
        if caps is not None:
            result.capabilities = dict(caps.attrib)
            for child in caps:
                if child.text and child.text.strip():
                    result.capabilities[_local(child.tag)] = child.text.strip()
        return result

    async def get_options(
        self, source_token: str, credentials: tuple[str, str] | None = None
    ) -> ImagingResult:
        from .onvif_device_mgmt import ws_username_token

        header = ws_username_token(*credentials) if credentials else ""
        body = f"<t:VideoSourceToken>{source_token}</t:VideoSourceToken>"
        status, text = await self._request("GetOptions", body, header)
        result = ImagingResult()
        if status == 0:
            return result
        body_xml = _extract_body(text)
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        for child in root:
            result.options[_local(child.tag)] = child.text.strip() if child.text else ""
        return result


# ------------------------------------------------------------------ Events

@dataclass(slots=True)
class EventsResult:
    capabilities: dict[str, str] = field(default_factory=dict)
    topics: list[str] = field(default_factory=list)
    fault: str | None = None


class EventsClient:
    """Read-only event service presence, topics and capabilities.

    Never creates subscriptions or pulls events (no alarm triggering).
    """

    def __init__(self, url: str, send: SendFn, *, timeout: float = 10.0) -> None:
        self.url = url
        self.send = send
        self.timeout = timeout

    async def _request(self, action: str, body: str, header: str = "") -> tuple[int, str]:
        envelope = _soap_envelope(EVENTS_NS, action, body, header)
        headers = {"Content-Type": "application/soap+xml; charset=utf-8"}
        return await self.send(envelope, headers)

    async def get_event_properties(
        self, credentials: tuple[str, str] | None = None
    ) -> EventsResult:
        from .onvif_device_mgmt import ws_username_token

        header = ws_username_token(*credentials) if credentials else ""
        status, text = await self._request("GetEventProperties", "", header)
        result = EventsResult()
        if status == 0:
            return result
        body_xml = _extract_body(text)
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        topic_set = _find(root, "TopicSet")
        if topic_set is not None:
            for topic in _children(topic_set, "Topic"):
                t = _first_text(topic, "Name") or _attr(topic, "Name")
                if t:
                    result.topics.append(t)
        return result

    async def get_service_capabilities(
        self, credentials: tuple[str, str] | None = None
    ) -> EventsResult:
        from .onvif_device_mgmt import ws_username_token

        header = ws_username_token(*credentials) if credentials else ""
        status, text = await self._request("GetServiceCapabilities", "", header)
        result = EventsResult()
        if status == 0:
            return result
        body_xml = _extract_body(text)
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        caps = _find(root, "Capabilities")
        if caps is not None:
            result.capabilities = dict(caps.attrib)
        return result


# ------------------------------------------------------------------ Analytics

@dataclass(slots=True)
class AnalyticsResult:
    capabilities: dict[str, str] = field(default_factory=dict)
    modules: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)
    fault: str | None = None


class AnalyticsClient:
    """Read-only analytics module and rule metadata."""

    def __init__(self, url: str, send: SendFn, *, timeout: float = 10.0) -> None:
        self.url = url
        self.send = send
        self.timeout = timeout

    async def _request(self, action: str, body: str, header: str = "") -> tuple[int, str]:
        envelope = _soap_envelope(ANALYTICS_NS, action, body, header)
        headers = {"Content-Type": "application/soap+xml; charset=utf-8"}
        return await self.send(envelope, headers)

    async def get_service_capabilities(
        self, credentials: tuple[str, str] | None = None
    ) -> AnalyticsResult:
        from .onvif_device_mgmt import ws_username_token

        header = ws_username_token(*credentials) if credentials else ""
        status, text = await self._request("GetServiceCapabilities", "", header)
        result = AnalyticsResult()
        if status == 0:
            return result
        body_xml = _extract_body(text)
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        caps = _find(root, "Capabilities")
        if caps is not None:
            result.capabilities = dict(caps.attrib)
        return result

    async def get_supported_analytics_modules(
        self, credentials: tuple[str, str] | None = None
    ) -> AnalyticsResult:
        from .onvif_device_mgmt import ws_username_token

        header = ws_username_token(*credentials) if credentials else ""
        status, text = await self._request("GetSupportedAnalyticsModules", "", header)
        result = AnalyticsResult()
        if status == 0:
            return result
        body_xml = _extract_body(text)
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        for mod in _children(root, "AnalyticsModule"):
            name = _first_text(mod, "Name") or _attr(mod, "Name")
            if name:
                result.modules.append(name)
        return result


# ------------------------------------------------------------------ Recording / Replay

@dataclass(slots=True)
class RecordingResult:
    capabilities: dict[str, str] = field(default_factory=dict)
    recordings: list[dict[str, str]] = field(default_factory=list)
    fault: str | None = None


class RecordingClient:
    """Read-only recording service presence and metadata.  Never exports content."""

    def __init__(self, url: str, send: SendFn, *, timeout: float = 10.0) -> None:
        self.url = url
        self.send = send
        self.timeout = timeout

    async def _request(self, action: str, body: str, header: str = "") -> tuple[int, str]:
        envelope = _soap_envelope(RECORDING_NS, action, body, header)
        headers = {"Content-Type": "application/soap+xml; charset=utf-8"}
        return await self.send(envelope, headers)

    async def get_service_capabilities(
        self, credentials: tuple[str, str] | None = None
    ) -> RecordingResult:
        from .onvif_device_mgmt import ws_username_token

        header = ws_username_token(*credentials) if credentials else ""
        status, text = await self._request("GetServiceCapabilities", "", header)
        result = RecordingResult()
        if status == 0:
            return result
        body_xml = _extract_body(text)
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        caps = _find(root, "Capabilities")
        if caps is not None:
            result.capabilities = dict(caps.attrib)
        return result


@dataclass(slots=True)
class ReplayResult:
    capabilities: dict[str, str] = field(default_factory=dict)
    fault: str | None = None


class ReplayClient:
    """Read-only replay service presence and metadata."""

    def __init__(self, url: str, send: SendFn, *, timeout: float = 10.0) -> None:
        self.url = url
        self.send = send
        self.timeout = timeout

    async def _request(self, action: str, body: str, header: str = "") -> tuple[int, str]:
        envelope = _soap_envelope(REPLAY_NS, action, body, header)
        headers = {"Content-Type": "application/soap+xml; charset=utf-8"}
        return await self.send(envelope, headers)

    async def get_service_capabilities(
        self, credentials: tuple[str, str] | None = None
    ) -> ReplayResult:
        from .onvif_device_mgmt import ws_username_token

        header = ws_username_token(*credentials) if credentials else ""
        status, text = await self._request("GetServiceCapabilities", "", header)
        result = ReplayResult()
        if status == 0:
            return result
        body_xml = _extract_body(text)
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        caps = _find(root, "Capabilities")
        if caps is not None:
            result.capabilities = dict(caps.attrib)
        return result


# ------------------------------------------------------------------ DeviceIO

@dataclass(slots=True)
class DigitalIO:
    inputs: list[dict[str, str]] = field(default_factory=list)
    outputs: list[dict[str, str]] = field(default_factory=list)
    relays: list[dict[str, str]] = field(default_factory=list)


@dataclass(slots=True)
class DeviceIOResult:
    capabilities: dict[str, str] = field(default_factory=dict)
    io: DigitalIO = field(default_factory=DigitalIO)
    fault: str | None = None


class DeviceIOClient:
    """Read-only digital input/output and relay capability metadata.

    NEVER toggles relays or outputs in safe mode.
    """

    def __init__(self, url: str, send: SendFn, *, timeout: float = 10.0) -> None:
        self.url = url
        self.send = send
        self.timeout = timeout

    async def _request(self, action: str, body: str, header: str = "") -> tuple[int, str]:
        envelope = _soap_envelope(DEVICEIO_NS, action, body, header)
        headers = {"Content-Type": "application/soap+xml; charset=utf-8"}
        return await self.send(envelope, headers)

    async def get_service_capabilities(
        self, credentials: tuple[str, str] | None = None
    ) -> DeviceIOResult:
        from .onvif_device_mgmt import ws_username_token

        header = ws_username_token(*credentials) if credentials else ""
        status, text = await self._request("GetServiceCapabilities", "", header)
        result = DeviceIOResult()
        if status == 0:
            return result
        body_xml = _extract_body(text)
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        caps = _find(root, "Capabilities")
        if caps is not None:
            result.capabilities = dict(caps.attrib)
        return result

    async def get_digital_inputs(
        self, credentials: tuple[str, str] | None = None
    ) -> DeviceIOResult:
        from .onvif_device_mgmt import ws_username_token

        header = ws_username_token(*credentials) if credentials else ""
        status, text = await self._request("GetDigitalInputs", "", header)
        result = DeviceIOResult()
        if status == 0:
            return result
        body_xml = _extract_body(text)
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        for inp in _children(root, "DigitalInput"):
            result.io.inputs.append({_local(c.tag): (c.text or "").strip() for c in inp})
        return result

    async def get_digital_outputs(
        self, credentials: tuple[str, str] | None = None
    ) -> DeviceIOResult:
        from .onvif_device_mgmt import ws_username_token

        header = ws_username_token(*credentials) if credentials else ""
        status, text = await self._request("GetDigitalOutputs", "", header)
        result = DeviceIOResult()
        if status == 0:
            return result
        body_xml = _extract_body(text)
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        for outp in _children(root, "DigitalOutput"):
            result.io.outputs.append({_local(c.tag): (c.text or "").strip() for c in outp})
        return result

    async def get_relays(
        self, credentials: tuple[str, str] | None = None
    ) -> DeviceIOResult:
        from .onvif_device_mgmt import ws_username_token

        header = ws_username_token(*credentials) if credentials else ""
        status, text = await self._request("GetRelayOutputs", "", header)
        result = DeviceIOResult()
        if status == 0:
            return result
        body_xml = _extract_body(text)
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        for relay in _children(root, "RelayOutput"):
            result.io.relays.append({_local(c.tag): (c.text or "").strip() for c in relay})
        return result
