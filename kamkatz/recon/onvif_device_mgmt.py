"""ONVIF Device Management service (device.wsdl) SOAP client.

Read-only device management: manufacturer/model/firmware/serial, the full
service list, capabilities, scopes, network interfaces and system date/time.
Every operation is a safe GET-style SOAP request; nothing here changes device
state.  Optional WS-Security UsernameToken (PasswordDigest) authentication is
supported for devices that require credentials.

The client is transport-agnostic: it takes a ``send`` callable
``(xml, headers) -> (status, text)`` so unit tests can feed canned SOAP
replies without opening a socket.  Production wraps :class:`kamkatz.core.net.HttpProbe`.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import os
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

DEVICE_NS = "http://www.onvif.org/ver10/device/wsdl"
SOAP_ENV_NS = "http://www.w3.org/2003/05/soap-envelope"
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


def ws_username_token(user: str, password: str) -> str:
    """Build a WS-Security UsernameToken header (PasswordDigest profile).

    Mirrors the digest construction in :mod:`kamkatz.recon.onvif` so the two
    ONVIF entry points stay interoperable.
    """
    nonce_bytes = os.urandom(16)
    nonce_b64 = base64.b64encode(nonce_bytes).decode()
    created = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    digest = base64.b64encode(
        hashlib.sha1(nonce_bytes + created.encode() + password.encode()).digest()
    ).decode()
    return (
        '<s:Header>'
        f'<Security s:mustUnderstand="1" xmlns="{WSSEC_NS}">'
        "<UsernameToken>"
        f"<Username>{user}</Username>"
        f'<Password Type="{PASSWORD_DIGEST_TYPE}">{digest}</Password>'
        f'<Nonce EncodingType="{NONCE_ENCODING}">{nonce_b64}</Nonce>'
        f'<Created xmlns="{WSSEC_UTIL_NS}">{created}</Created>'
        "</UsernameToken>"
        "</Security>"
        "</s:Header>"
    )


@dataclass(slots=True)
class SOAPFault:
    """A parsed SOAP 1.2 fault."""

    code: str = ""
    subcode: str = ""
    reason: str = ""
    detail: str = ""


def parse_soap_fault(xml: str) -> SOAPFault | None:
    """Return the SOAP fault in ``xml``, or ``None`` when there is none."""
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None
    fault = None
    for child in root:
        if _local(child.tag) == "Body":
            for grand in child:
                if _local(grand.tag) == "Fault":
                    fault = grand
                    break
            break
    if fault is None:
        return None
    code = ""
    subcode = ""
    reason = ""
    detail = ""
    for child in fault:
        local = _local(child.tag)
        if local == "Code":
            for sub in child:
                if _local(sub.tag) == "Value":
                    code = (sub.text or "").strip()
                if _local(sub.tag) == "Subcode":
                    for deep in sub:
                        if _local(deep.tag) == "Value":
                            subcode = (deep.text or "").strip()
        elif local == "Reason":
            for text in child:
                if _local(text.tag) == "Text":
                    reason = (text.text or "").strip()
        elif local == "Detail":
            detail = ET.tostring(child, encoding="unicode")
    return SOAPFault(code=code, subcode=subcode, reason=reason, detail=detail)


def _soap_envelope(body: str, header: str = "") -> str:
    return (
        f'<?xml version="1.0" encoding="UTF-8"?>'
        f'<s:Envelope xmlns:s="{SOAP_ENV_NS}">'
        f"{header}"
        f"<s:Body>{body}</s:Body>"
        f"</s:Envelope>"
    )


@dataclass(slots=True)
class DeviceInfo:
    manufacturer: str = ""
    model: str = ""
    firmware: str = ""
    serial: str = ""
    hardware_id: str = ""
    fault: SOAPFault | None = None


@dataclass(slots=True)
class OnvifService:
    namespace: str = ""
    xaddr: str = ""
    version_major: int | None = None
    version_minor: int | None = None


@dataclass(slots=True)
class GetServicesResult:
    services: list[OnvifService] = field(default_factory=list)
    fault: SOAPFault | None = None


class Capabilities:
    """ONVIF device capability categories, populated only when observed."""

    def __init__(self) -> None:
        self.network: dict[str, str] = {}
        self.io: dict[str, str] = {}
        self.imaging: dict[str, str] = {}
        self.events: dict[str, str] = {}
        self.ptz: dict[str, str] = {}
        self.media: dict[str, str] = {}
        self.extensions: dict[str, str] = {}
        self.xaddrs: dict[str, str] = {}
        self.fault: SOAPFault | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "network": dict(self.network),
            "io": dict(self.io),
            "imaging": dict(self.imaging),
            "events": dict(self.events),
            "ptz": dict(self.ptz),
            "media": dict(self.media),
            "extensions": dict(self.extensions),
            "xaddrs": dict(self.xaddrs),
            "fault": None if self.fault is None else {
                "code": self.fault.code,
                "subcode": self.fault.subcode,
                "reason": self.fault.reason,
            },
        }


@dataclass(slots=True)
class GetCapabilitiesResult:
    capabilities: Capabilities = field(default_factory=Capabilities)
    fault: SOAPFault | None = None


@dataclass(slots=True)
class GetScopesResult:
    scopes: list[str] = field(default_factory=list)
    fault: SOAPFault | None = None


@dataclass(slots=True)
class NetworkInterface:
    token: str = ""
    enabled: bool | None = None
    ipv4_enabled: bool | None = None
    ipv6_enabled: bool | None = None
    fault: SOAPFault | None = None


@dataclass(slots=True)
class GetNetworkInterfacesResult:
    interfaces: list[NetworkInterface] = field(default_factory=list)
    fault: SOAPFault | None = None


@dataclass(slots=True)
class SystemDateTime:
    date_time_type: str = ""
    day: int | None = None
    month: int | None = None
    year: int | None = None
    hour: int | None = None
    minute: int | None = None
    second: int | None = None
    timezone: str = ""
    utc_offset: str = ""
    fault: SOAPFault | None = None


class DeviceManagementClient:
    """Read-only ONVIF Device Management SOAP client."""

    def __init__(
        self,
        url: str,
        send: SendFn,
        *,
        timeout: float = 10.0,
    ) -> None:
        self.url = url
        self.send = send
        self.timeout = timeout

    # ------------------------------------------------------------------ transport

    async def _request(
        self, action: str, body: str, credentials: tuple[str, str] | None = None
    ) -> tuple[int, str]:
        header = ws_username_token(*credentials) if credentials else ""
        envelope = _soap_envelope(f"<{action} xmlns=\"{DEVICE_NS}\">{body}</{action}>", header)
        headers = {"Content-Type": "application/soap+xml; charset=utf-8"}
        return await self.send(envelope, headers)

    def _parse_envelope(self, text: str) -> tuple[str | None, str]:
        """Return ``(response_xml, fault_xml)`` from a SOAP response.

        The SOAP ``Body`` wraps a single response element; that element is
        returned so callers can read its direct children.
        """
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            return None, text
        body = None
        for child in root:
            if _local(child.tag) == "Body":
                body = child
                break
        if body is None:
            return None, text
        inner = [c for c in body if isinstance(c.tag, str)]
        if inner:
            return ET.tostring(inner[0], encoding="unicode"), text
        return ET.tostring(body, encoding="unicode"), text

    # ------------------------------------------------------------------ operations

    async def get_device_information(
        self, credentials: tuple[str, str] | None = None
    ) -> DeviceInfo:
        """Anonymous (or authenticated) GetDeviceInformation."""
        status, text = await self._request("GetDeviceInformation", "", credentials)
        if status == 0:
            return DeviceInfo()
        fault = parse_soap_fault(text)
        if fault is not None:
            return DeviceInfo(fault=fault)
        body_xml, _ = self._parse_envelope(text)
        info = DeviceInfo()
        if body_xml is None:
            return info
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return info
        info.manufacturer = _first_text(root, "Manufacturer")
        info.model = _first_text(root, "Model")
        info.firmware = _first_text(root, "FirmwareVersion")
        info.serial = _first_text(root, "SerialNumber")
        info.hardware_id = _first_text(root, "HardwareId")
        return info

    async def get_services(
        self, credentials: tuple[str, str] | None = None
    ) -> GetServicesResult:
        status, text = await self._request("GetServices", "", credentials)
        if status == 0:
            return GetServicesResult()
        fault = parse_soap_fault(text)
        if fault is not None:
            return GetServicesResult(fault=fault)
        body_xml, _ = self._parse_envelope(text)
        result = GetServicesResult()
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        for svc in _children(root, "Service"):
            version = _find(svc, "Version")
            major = minor = None
            if version is not None:
                for sub in version:
                    if _local(sub.tag) == "Major" and sub.text:
                        with contextlib.suppress(ValueError):
                            major = int(sub.text.strip())
                    if _local(sub.tag) == "Minor" and sub.text:
                        with contextlib.suppress(ValueError):
                            minor = int(sub.text.strip())
            result.services.append(
                OnvifService(
                    namespace=_first_text(svc, "Namespace"),
                    xaddr=_first_text(svc, "XAddr"),
                    version_major=major,
                    version_minor=minor,
                )
            )
        return result

    async def get_capabilities(
        self, category: str = "All", credentials: tuple[str, str] | None = None
    ) -> GetCapabilitiesResult:
        body = f"<Category>{category}</Category>"
        status, text = await self._request("GetCapabilities", body, credentials)
        if status == 0:
            return GetCapabilitiesResult()
        fault = parse_soap_fault(text)
        if fault is not None:
            caps = Capabilities()
            caps.fault = fault
            return GetCapabilitiesResult(capabilities=caps, fault=fault)
        body_xml, _ = self._parse_envelope(text)
        result = GetCapabilitiesResult()
        caps = result.capabilities
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        caps_element = _find(root, "Capabilities")
        if caps_element is None:
            return result
        # Each capability child (Network, IO, Imaging, Events, PTZ, Media, ...)
        # carries attributes such as XAddr plus category-specific flags.
        for cap in caps_element:
            name = _local(cap.tag)
            data: dict[str, str] = dict(cap.attrib)
            # Flatten simple boolean/string grandchildren into the category dict.
            for child in cap:
                if child.text and child.text.strip():
                    data[_local(child.tag)] = child.text.strip()
            if name == "Network":
                caps.network = data
            elif name == "IO":
                caps.io = data
            elif name == "Imaging":
                caps.imaging = data
            elif name == "Events":
                caps.events = data
            elif name == "PTZ":
                caps.ptz = data
            elif name == "Media":
                caps.media = data
            else:
                caps.extensions[name] = data
            xaddr = cap.attrib.get("XAddr")
            if xaddr:
                caps.xaddrs[name] = xaddr
        return result

    async def get_scopes(
        self, credentials: tuple[str, str] | None = None
    ) -> GetScopesResult:
        status, text = await self._request("GetScopes", "", credentials)
        if status == 0:
            return GetScopesResult()
        fault = parse_soap_fault(text)
        if fault is not None:
            return GetScopesResult(fault=fault)
        body_xml, _ = self._parse_envelope(text)
        result = GetScopesResult()
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        scopes = _first_text(root, "Scopes")
        result.scopes = [s for s in scopes.split() if s]
        return result

    async def get_network_interfaces(
        self, credentials: tuple[str, str] | None = None
    ) -> GetNetworkInterfacesResult:
        status, text = await self._request("GetNetworkInterfaces", "", credentials)
        if status == 0:
            return GetNetworkInterfacesResult()
        fault = parse_soap_fault(text)
        if fault is not None:
            return GetNetworkInterfacesResult(fault=fault)
        body_xml, _ = self._parse_envelope(text)
        result = GetNetworkInterfacesResult()
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        net_ifaces = _find(root, "NetworkInterfaces")
        if net_ifaces is None:
            return result
        for iface in _children(net_ifaces, "NetworkInterface"):
            enabled = _first_text(iface, "Enabled")
            ipv4 = _find(iface, "IPv4")
            ipv6 = _find(iface, "IPv6")
            result.interfaces.append(
                NetworkInterface(
                    token=_attr(iface, "token"),
                    enabled=_bool(enabled),
                    ipv4_enabled=_bool(_first_text(ipv4, "Enabled")) if ipv4 is not None else None,
                    ipv6_enabled=_bool(_first_text(ipv6, "Enabled")) if ipv6 is not None else None,
                )
            )
        return result

    async def get_system_date_and_time(
        self, credentials: tuple[str, str] | None = None
    ) -> SystemDateTime:
        status, text = await self._request("GetSystemDateAndTime", "", credentials)
        if status == 0:
            return SystemDateTime()
        fault = parse_soap_fault(text)
        if fault is not None:
            return SystemDateTime(fault=fault)
        body_xml, _ = self._parse_envelope(text)
        result = SystemDateTime()
        if body_xml is None:
            return result
        try:
            root = ET.fromstring(body_xml)
        except ET.ParseError:
            return result
        sdt = _find(root, "SystemDateAndTime")
        if sdt is None:
            return result
        result.date_time_type = _first_text(sdt, "DateTimeType")
        result.timezone = _first_text(sdt, "Timezone")
        result.utc_offset = _first_text(sdt, "UTCOffset")
        for field_name in ("Day", "Month", "Year", "Hour", "Minute", "Second"):
            value = _first_text(sdt, field_name)
            if value:
                with contextlib.suppress(ValueError):
                    setattr(result, field_name.lower(), int(value))
        return result


def _bool(text: str) -> bool | None:
    if text is None or text == "":
        return None
    return text.strip().lower() in ("true", "1", "yes")
