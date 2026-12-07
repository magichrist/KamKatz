"""ONVIF WS-Discovery and SOAP metadata parser.

SOAP envelopes are parsed with :mod:`xml.etree.ElementTree` after *defusing*
entities: any ``<!DOCTYPE`` or ``<!ENTITY`` declaration rejects the payload, so
entity-expansion attacks never reach the parser.  Input size is bounded and
only metadata is extracted (action, XAddr, scopes, device hints) - never
credentials or serial numbers.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

from kamkatz.evidence.redaction import Redactor

from ..analysis.models import Confidence
from ._common import decode_text, make_observation
from .registry import ParseContext

__all__ = ["OnvifParser"]

_REDACTOR = Redactor()
_MAX_XML_BYTES = 262_144
_MAX_XADDRS = 8
_MAX_SCOPES = 16

_ACTIONS = (
    "Probe",
    "ProbeMatches",
    "Hello",
    "Bye",
    "GetSystemDateAndTime",
    "GetCapabilities",
    "GetDeviceInformation",
    "GetProfiles",
    "GetStreamUri",
    "GetSnapshotUri",
    "GetServices",
    "GetVideoEncoderConfigurations",
    "ContinuousMove",
    "Stop",
    "GetStatus",
    "GetPresets",
    "Fault",
)
_DISCOVERY_ACTIONS = frozenset({"Probe", "ProbeMatches", "Hello", "Bye"})
_DEVICE_HINTS = ("Manufacturer", "Model", "FirmwareVersion", "HardwareId")


def _local(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _clean_text(value: str, limit: int = 256) -> str:
    return _REDACTOR.redact_url(value.strip())[:limit]


class OnvifParser:
    """Parse ONVIF WS-Discovery and SOAP XML metadata."""

    id = "onvif"
    versions = ("ONVIF 2.x", "SOAP 1.2")
    safe_for_auto_parse = True

    def parse(self, context: ParseContext):
        payload = context.payload
        if len(payload) > _MAX_XML_BYTES:
            context.reject("onvif: XML payload exceeds the size limit")
            return None
        start = payload.find(b"<")
        if start < 0:
            context.reject("onvif: no XML content")
            return None
        raw = payload[start:]
        upper = raw.upper()
        if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
            context.reject("onvif: XML entity declarations are refused")
            return None
        try:
            root = ET.fromstring(raw)
        except ET.ParseError as exc:
            context.reject(f"onvif: malformed XML ({exc})")
            return None
        body = None
        for element in root.iter():
            if _local(element.tag) == "Body":
                body = element
                break
        if body is None:
            context.reject("onvif: SOAP body missing")
            return None
        action = ""
        action_element = None
        for child in body:
            action = _local(child.tag)
            action_element = child
            break
        if not action:
            context.reject("onvif: empty SOAP body")
            return None
        details: dict[str, object] = {"action": action, "soap": True}
        xaddrs: list[str] = []
        scopes: list[str] = []
        hints: dict[str, str] = {}
        for element in action_element.iter() if action_element is not None else []:
            local = _local(element.tag)
            text = decode_text(element.text.encode()) if element.text else ""
            if local == "XAddrs":
                xaddrs.extend(_clean_text(item) for item in text.split()[: _MAX_XADDRS - len(xaddrs)])
            elif local == "Scopes":
                scopes.extend(_clean_text(item) for item in text.split()[: _MAX_SCOPES - len(scopes)])
            elif local in _DEVICE_HINTS:
                hints[local] = _clean_text(text, 128)
            elif local == "Types":
                details["types"] = _clean_text(text)
            elif local == "Address":
                details["endpoint_reference"] = _clean_text(text, 128)
            elif local == "Reason":
                details["fault_reason"] = _clean_text(" ".join(element.itertext()))
        if xaddrs:
            details["xaddrs"] = xaddrs
        if scopes:
            details["scopes"] = scopes
        if hints:
            details["device"] = hints
        discovery = action in _DISCOVERY_ACTIONS or context.destination_port == 3702
        protocol = "onvif-ws-discovery" if discovery else "onvif-soap"
        details["discovery"] = discovery
        summary = f"ONVIF {action}"
        if xaddrs:
            summary += f" {xaddrs[0]}"
        confidence = Confidence.HIGH if action in _ACTIONS else Confidence.MEDIUM
        return make_observation(
            context,
            parser_id=self.id,
            parser_version=self.versions[0],
            protocol=protocol,
            confidence=confidence,
            summary=summary,
            details=details,
        )
