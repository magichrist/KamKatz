"""TVT Digital vendor adapter.

TVT is maintained as its own OEM/ODM product family: rebadged TVT hardware
must never be collapsed into Xiongmai (or the other way around) without model,
firmware and protocol evidence.  The adapter touches only the documented
NVMS-style read-only device-info paths and fingerprints TVT/NVMS markers.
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
)

PROTOCOL_ID = "tvt_api"

#: NVMS-style read-only device-info surfaces.
DEVICE_INFO_PATHS = ("/queryDevInfo", "/devInfo")

#: TVT is its own family; Xiongmai is a different OEM/ODM platform.
SEPARATE_FAMILY_FROM = ("xiongmai", "sofia")


class TVTAdapter(HttpVendorAdapter):
    """Read-only TVT/NVMS adapter."""

    protocol_id = PROTOCOL_ID
    schema_version = 1
    oem_family = "tvt"
    vendors = ("TVT", "TVT Digital", "TVT Digital Technology")
    device_roles = ("camera", "dvr", "nvr", "vms")
    transport_requirements = ("http", "https")
    documented_auth = "unknown"
    endpoints = tuple(
        Endpoint(path, "device-info", documented=True, auth="unknown")
        for path in DEVICE_INFO_PATHS
    )
    fingerprint_markers = (
        FingerprintMarker("header", "tvt", 0.9),
        FingerprintMarker("header", "nvms", 0.6),
        FingerprintMarker("path", "/querydevinfo", 0.6),
        FingerprintMarker("path", "/devinfo", 0.5),
        FingerprintMarker("body", "tvt", 0.5),
        FingerprintMarker("body", "nvms", 0.3),
    )
    known_unknowns = (
        "TVT/NVMS response schemas vary by firmware and NVMS version.",
        "TVT authentication scheme is not publicly documented for every firmware branch.",
        "TVT remains a separate OEM/ODM family; rebadging alone proves nothing.",
    )
    DECLARED_INTRUSIVE_OPERATIONS = ("ptz-move", "config-write", "recording-control")
    UNSUPPORTED_OPERATIONS = ("firmware-update", "reboot-device", "user-create")
    fixture_ids = ("tvt_query_devinfo",)
    notes = (
        "Maintain TVT as an independent OEM/ODM/product family; do not merge it with Xiongmai.",
        "NVMS is the management ecosystem name, not proof of a specific protocol.",
    )

    def parse_endpoint(
        self, endpoint: Endpoint, response: AdapterHttpResponse, result: AdapterResult
    ) -> None:
        merge_device_fields(result, extract_fields(flatten_response(response)))

    def capability_defaults(self) -> dict[str, str]:
        return {
            "nvms-api": "unknown",
            "onvif": "unknown",
            "rtsp": "unknown",
        }


#: Adapter classes declared by this module; the registry loads them lazily.
ADAPTERS = (TVTAdapter,)
