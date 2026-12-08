"""i-PRO (formerly Panasonic) CGI vendor adapter.

The i-PRO CGI family is firmware-branch dependent.  This adapter only touches
the documented Panasonic-style basic CGI surface (``/cgi-bin/get_basic``) with
read-only ``GET`` requests, parses any identity fields it returns, and leaves
everything it cannot prove explicitly unknown.  Fingerprinting uses i-PRO /
Panasonic server headers and realm markers.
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

PROTOCOL_ID = "ipro_cgi"

#: Documented Panasonic-style CGI surface i-PRO cameras inherit.
BASIC_INFO_PATH = "/cgi-bin/get_basic"


class IPROAdapter(HttpVendorAdapter):
    """Read-only i-PRO CGI adapter."""

    protocol_id = PROTOCOL_ID
    schema_version = 1
    oem_family = "ipro"
    vendors = ("i-PRO", "iPRO", "Panasonic i-PRO", "Panasonic")
    device_roles = ("camera", "ptz", "nvr")
    transport_requirements = ("http", "https")
    documented_auth = "basic-or-digest"
    endpoints = (
        Endpoint(
            BASIC_INFO_PATH,
            "device-info",
            documented=True,
            auth="basic-or-digest",
            note="Panasonic-style basic CGI surface; response schema is firmware-branch dependent.",
        ),
    )
    fingerprint_markers = (
        FingerprintMarker("header", "ipro", 0.9),
        FingerprintMarker("header", "i-pro", 0.9),
        FingerprintMarker("header", "panasonic", 0.6),
        FingerprintMarker("realm", "i-pro", 0.8),
        FingerprintMarker("body", "i-pro", 0.5),
    )
    known_unknowns = (
        "i-PRO CGI device-info paths vary by firmware branch; only the documented "
        "basic CGI surface is touched.",
        "i-PRO CGI, ONVIF and RTSP availability is model and firmware dependent.",
        "Response schemas are not asserted beyond generic field extraction.",
    )
    DECLARED_INTRUSIVE_OPERATIONS = ("ptz-move", "config-write", "io-toggle", "firmware-update")
    UNSUPPORTED_OPERATIONS = ("reboot-device", "factory-reset", "user-create")
    fixture_ids = ("ipro_get_basic",)
    notes = (
        "i-PRO is related to Panasonic but is maintained as its own vendor profile.",
        "Only read-only GET requests; no PTZ, I/O or configuration operation is declared.",
    )

    def parse_endpoint(
        self, endpoint: Endpoint, response: AdapterHttpResponse, result: AdapterResult
    ) -> None:
        merge_device_fields(result, extract_fields(flatten_response(response)))

    def capability_defaults(self) -> dict[str, str]:
        return {
            "ipro-cgi": "unknown",
            "onvif": "unknown",
            "rtsp": "unknown",
        }


#: Adapter classes declared by this module; the registry loads them lazily.
ADAPTERS = (IPROAdapter,)
