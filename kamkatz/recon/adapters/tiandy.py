"""Tiandy vendor adapter.

Tiandy's SDK/API families differ between product generations and the HTTP
device-info surface is not publicly documented.  This adapter therefore only
touches the root HTTP surface for fingerprinting and explicitly marks the
device-info API as unknown instead of guessing paths.  Undocumented behavior
is never claimed as confirmed.
"""

from __future__ import annotations

from .registry import (
    AdapterHttpResponse,
    AdapterResult,
    Endpoint,
    FingerprintMarker,
    HttpVendorAdapter,
    response_status,
)

PROTOCOL_ID = "tiandy_sdk"

#: The only HTTP surface this adapter is willing to touch without documentation.
ROOT_PATH = "/"


class TiandyAdapter(HttpVendorAdapter):
    """Read-only Tiandy adapter limited to documented HTTP surfaces."""

    protocol_id = PROTOCOL_ID
    schema_version = 1
    oem_family = "tiandy"
    vendors = ("Tiandy", "Tiandy Technologies")
    device_roles = ("camera", "ptz", "dvr", "nvr")
    transport_requirements = ("http", "https", "tiandy-sdk")
    documented_auth = "unknown"
    endpoints = (
        Endpoint(
            ROOT_PATH,
            "fingerprint",
            documented=True,
            auth="unknown",
            note="Root web surface only; no Tiandy device-info path is publicly documented.",
        ),
    )
    fingerprint_markers = (
        FingerprintMarker("header", "tiandy", 0.9),
        FingerprintMarker("realm", "tiandy", 0.8),
        FingerprintMarker("body", "tiandy", 0.6),
        FingerprintMarker("body", "tdy", 0.3),
    )
    known_unknowns = (
        "Tiandy HTTP device-info paths are not publicly documented; none are probed or claimed.",
        "Tiandy SDK/API generations differ per product family; only the HTTP fingerprint is implemented.",
        "Tiandy authentication scheme is firmware dependent and is not asserted.",
    )
    DECLARED_INTRUSIVE_OPERATIONS = ("ptz-move", "config-write", "recording-control")
    UNSUPPORTED_OPERATIONS = ("firmware-update", "reboot-device", "user-create")
    fixture_ids = ("tiandy_root_surface",)
    notes = (
        "Build coverage from documented and tested model-specific interfaces only.",
        "Tiandy SDK/API families differ between product generations.",
    )

    def parse_endpoint(
        self, endpoint: Endpoint, response: AdapterHttpResponse, result: AdapterResult
    ) -> None:
        # No documented device-info payload to parse.  Record only that the
        # surface answered; identity fields stay empty rather than guessed.
        status = response_status(response)
        if status is not None and 200 <= status < 300:
            result.capabilities.setdefault("web-surface", "observed")

    def capability_defaults(self) -> dict[str, str]:
        return {
            "http-api": "unknown",
            "tiandy-sdk": "unknown",
            "onvif": "unknown",
            "rtsp": "unknown",
        }


#: Adapter classes declared by this module; the registry loads them lazily.
ADAPTERS = (TiandyAdapter,)
