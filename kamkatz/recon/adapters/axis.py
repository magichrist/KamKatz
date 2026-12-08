"""Axis Communications VAPIX vendor adapter.

Documented read-only VAPIX surfaces only:

* ``GET /axis-cgi/basicdeviceinfo.cgi``
* ``GET /axis-cgi/param.cgi?action=list&group=Properties.System``
* ``GET /axis-cgi/streamstatus.cgi``

Authentication is HTTP Basic or Digest.  No PTZ movement, no parameter write
(``action=update``), no stream start/stop and no I/O toggle is ever issued.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET

from .registry import (
    AdapterHttpResponse,
    AdapterResult,
    Endpoint,
    FingerprintMarker,
    HttpVendorAdapter,
    extract_fields,
    merge_device_fields,
    parse_key_values,
    parse_xml,
    response_text,
)

PROTOCOL_ID = "axis_vapix"

BASIC_DEVICE_INFO_PATH = "/axis-cgi/basicdeviceinfo.cgi"
SYSTEM_PARAMS_PATH = "/axis-cgi/param.cgi?action=list&group=Properties.System"
STREAM_STATUS_PATH = "/axis-cgi/streamstatus.cgi"

#: VAPIX parameter last-segments mapped onto normalized identity fields.
AXIS_PARAM_HINTS: dict[str, tuple[str, ...]] = {
    "model": ("prodnbr", "productnumber", "model"),
    "firmware": ("version", "firmwareversion"),
    "serial": ("serialnumber", "serial"),
    "device_type": ("prodtype", "producttype"),
    "hardware_id": ("hardwareid", "hardware"),
    "device_name": ("servername", "hostname", "name"),
}

#: Declared for planning only; never enabled.
DISABLED_INTRUSIVE_OPERATIONS = (
    "ptz-move",
    "parameter-write",
    "stream-start-stop",
    "io-toggle",
    "event-triggering",
    "firmware-update",
)


def _stream_names(root: ET.Element) -> list[str]:
    """Stream/profile names from a streamstatus document (attributes or text)."""
    names: list[str] = []
    for element in root.iter():
        tag = element.tag.split("}")[-1].lower()
        if tag == "streamstatus" or "stream" not in tag:
            continue
        name = (
            element.get("name")
            or element.get("Name")
            or element.get("streamprofile")
            or (element.text or "").strip()
        )
        if name and name not in names:
            names.append(name[:64])
    return names[:10]


class AxisVAPIXAdapter(HttpVendorAdapter):
    """Read-only Axis VAPIX adapter."""

    protocol_id = PROTOCOL_ID
    schema_version = 1
    oem_family = "axis"
    vendors = ("Axis", "Axis Communications")
    device_roles = ("camera", "ptz", "encoder", "nvr", "vms")
    transport_requirements = ("http", "https")
    documented_auth = "basic-or-digest"
    endpoints = (
        Endpoint(BASIC_DEVICE_INFO_PATH, "device-info", documented=True, auth="basic-or-digest"),
        Endpoint(SYSTEM_PARAMS_PATH, "device-parameters", documented=True, auth="basic-or-digest"),
        Endpoint(STREAM_STATUS_PATH, "stream-status", documented=True, auth="basic-or-digest"),
    )
    fingerprint_markers = (
        FingerprintMarker("header", "axis", 0.9),
        FingerprintMarker("path", "/axis-cgi/", 0.8),
        FingerprintMarker("body", "axis", 0.25),
    )
    known_unknowns = (
        "AXIS OS versions gate which VAPIX parameters exist; individual parameters may be absent.",
        "Stream status document shape varies between AXIS OS releases.",
        "Basic may be answered with a Digest challenge; the adapter never retries blindly.",
    )
    DECLARED_INTRUSIVE_OPERATIONS = DISABLED_INTRUSIVE_OPERATIONS
    UNSUPPORTED_OPERATIONS = (
        "reboot-device",
        "factory-reset",
        "user-create",
        "firmware-rollback",
    )
    fixture_ids = ("axis_basicdeviceinfo", "axis_param_system", "axis_streamstatus")
    notes = (
        "Only read-only VAPIX calls: basic device info, parameter listing and stream status.",
        "No PTZ movement and no parameter writes (action=update) are declared or performed.",
        "Authentication is HTTP Basic or Digest, using operator credentials only.",
    )

    def parse_endpoint(
        self, endpoint: Endpoint, response: AdapterHttpResponse, result: AdapterResult
    ) -> None:
        if endpoint.purpose == "stream-status":
            self._parse_stream_status(response, result)
            return
        pairs = parse_key_values(response_text(response))
        merge_device_fields(result, extract_fields(pairs, AXIS_PARAM_HINTS))

    def _parse_stream_status(self, response: AdapterHttpResponse, result: AdapterResult) -> None:
        if not response.ok:
            result.capabilities.setdefault("stream-status", "unknown")
            return
        root = parse_xml(response)
        names = _stream_names(root) if root is not None else []
        if names:
            result.capabilities["stream-status"] = "observed"
            result.capabilities["stream-profiles"] = names
        elif response_text(response).strip():
            result.capabilities["stream-status"] = "observed"
        else:
            result.capabilities["stream-status"] = "unknown"

    def capability_defaults(self) -> dict[str, str]:
        return {
            "vapix": "unknown",
            "onvif": "unknown",
            "rtsp": "unknown",
        }


#: Adapter classes declared by this module; the registry loads them lazily.
ADAPTERS = (AxisVAPIXAdapter,)
