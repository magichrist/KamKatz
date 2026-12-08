"""Uniview / UNV vendor adapter.

Uniview's Network Device SDK (NetDEVSDK) is a private network-device protocol
family distributed as an SDK; its wire format is not publicly documented, so
this adapter does not implement it.  What it does implement is the documented
HTTP surface: the LAPI device-info endpoint, read-only, plus header/body/path
fingerprinting so a Uniview device is identified as Uniview - never as a
generic Dahua or Hikvision box.
"""

from __future__ import annotations

from .registry import (
    AdapterHttpResponse,
    AdapterResult,
    Endpoint,
    FingerprintMarker,
    HttpVendorAdapter,
    extract_fields,
    flatten_response,
    merge_device_fields,
    response_text,
)

PROTOCOL_ID = "uniview_netdevsdk"

#: Documented LAPI (Lightweight API) device-info surface.
DEVICE_INFO_PATH = "/LAPI/V1.0/System/DeviceInfo"

#: Uniview is its own manufacturer/OEM family; these are explicitly *not* aliases.
NOT_GENERIC_ALIASES = ("dahua", "hikvision")


class UniviewAdapter(HttpVendorAdapter):
    """Read-only Uniview adapter (LAPI over HTTP; NetDEVSDK wire left unknown)."""

    protocol_id = PROTOCOL_ID
    schema_version = 1
    oem_family = "uniview"
    vendors = ("Uniview", "UNV", "Zhejiang Uniview Technologies")
    device_roles = ("camera", "ptz", "dvr", "nvr", "vms")
    transport_requirements = ("http", "https", "netdevsdk-tcp")
    documented_auth = "unknown"
    endpoints = (
        Endpoint(
            DEVICE_INFO_PATH,
            "device-info",
            documented=True,
            auth="unknown",
            note="Uniview LAPI HTTP surface; availability is firmware dependent.",
        ),
    )
    fingerprint_markers = (
        FingerprintMarker("header", "uniview", 0.9),
        FingerprintMarker("header", "unv", 0.4),
        FingerprintMarker("path", "/lapi/", 0.7),
        FingerprintMarker("body", "uniview", 0.6),
        FingerprintMarker("body", "lapi", 0.3),
    )
    known_unknowns = (
        "NetDEVSDK wire protocol is private and SDK-only; no wire format is implemented.",
        "LAPI path and field names vary by firmware generation.",
        "LAPI authentication scheme is firmware dependent and is not asserted.",
    )
    DECLARED_INTRUSIVE_OPERATIONS = ("ptz-move", "config-write", "stream-start")
    UNSUPPORTED_OPERATIONS = ("firmware-update", "reboot-device", "user-create")
    fixture_ids = ("uniview_lapi_deviceinfo",)
    notes = (
        "Uniview is its own manufacturer/OEM family; it is not a generic Dahua or Hikvision device.",
        "NetDEVSDK is a private SDK protocol; only the documented LAPI HTTP surface is touched.",
        "ONVIF and RTSP support is model and firmware dependent and is left unknown here.",
    )

    def parse_endpoint(
        self, endpoint: Endpoint, response: AdapterHttpResponse, result: AdapterResult
    ) -> None:
        text = response_text(response)
        merge_device_fields(result, extract_fields(flatten_response(response)))
        if response.ok or "lapi" in text.lower():
            result.capabilities.setdefault("lapi", "observed")
        else:
            result.capabilities.setdefault("lapi", "unknown")

    def capability_defaults(self) -> dict[str, str]:
        return {
            "netdevsdk": "unknown",
            "onvif": "unknown",
            "rtsp": "unknown",
        }


#: Adapter classes declared by this module; the registry loads them lazily.
ADAPTERS = (UniviewAdapter,)
