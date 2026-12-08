"""Hanwha Vision / Wisenet SUNAPI vendor adapter.

Only the documented read-only SUNAPI surfaces are used:

* ``GET /stw-cgi/system.cgi?msubmenu=version``
* ``GET /stw-cgi/system.cgi?msubmenu=deviceinfo``
* ``GET /stw-cgi/media.cgi?msubmenu=profile``

No event, analytics, alarm-output, PTZ or configuration endpoint is ever
called.  SUNAPI supports HTTP Basic/Digest authentication.
"""

from __future__ import annotations

from typing import Any

from .registry import (
    AdapterHttpResponse,
    AdapterResult,
    Endpoint,
    FingerprintMarker,
    HttpVendorAdapter,
    extract_fields,
    flatten_response,
    merge_device_fields,
    parse_json,
)

PROTOCOL_ID = "hanwha_sunapi"

#: Documented read-only SUNAPI endpoints (exact paths, no extras).
VERSION_PATH = "/stw-cgi/system.cgi?msubmenu=version"
DEVICE_INFO_PATH = "/stw-cgi/system.cgi?msubmenu=deviceinfo"
MEDIA_PROFILE_PATH = "/stw-cgi/media.cgi?msubmenu=profile"

#: Declared but never enabled: these change device state or solicit events.
DISABLED_INTRUSIVE_OPERATIONS = (
    "event-triggering",
    "analytics-configuration",
    "ptz-movement",
    "config-write",
    "io-toggle",
)


def _count_entries(value: Any, needle: str) -> int:
    """Count list/dict entries whose key mentions ``needle`` (media profiles)."""
    if isinstance(value, dict):
        total = 0
        for key, item in value.items():
            if needle in str(key).lower():
                total += len(item) if isinstance(item, list) else 1
            else:
                total += _count_entries(item, needle)
        return total
    if isinstance(value, list):
        return sum(_count_entries(item, needle) for item in value)
    return 0


class HanwhaSUNAPIAdapter(HttpVendorAdapter):
    """Read-only Hanwha SUNAPI adapter."""

    protocol_id = PROTOCOL_ID
    schema_version = 1
    oem_family = "hanwha"
    vendors = ("Hanwha", "Wisenet", "Hanwha Vision", "Hanwha Techwin", "Samsung")
    device_roles = ("camera", "ptz", "nvr", "vms")
    transport_requirements = ("http", "https")
    documented_auth = "basic-or-digest"
    endpoints = (
        Endpoint(VERSION_PATH, "version", documented=True, auth="basic-or-digest"),
        Endpoint(DEVICE_INFO_PATH, "device-info", documented=True, auth="basic-or-digest"),
        Endpoint(MEDIA_PROFILE_PATH, "media-profile", documented=True, auth="basic-or-digest"),
    )
    fingerprint_markers = (
        FingerprintMarker("header", "wisenet", 0.9),
        FingerprintMarker("header", "hanwha", 0.9),
        FingerprintMarker("path", "/stw-cgi/", 0.8),
        FingerprintMarker("body", "wisenet", 0.5),
        FingerprintMarker("body", "hanwha", 0.4),
    )
    known_unknowns = (
        "SUNAPI response schemas differ between firmware generations.",
        "SUNAPI availability and supported msubmenus are model dependent.",
        "Event, analytics and PTZ surfaces are never triggered by this adapter.",
    )
    DECLARED_INTRUSIVE_OPERATIONS = DISABLED_INTRUSIVE_OPERATIONS
    UNSUPPORTED_OPERATIONS = (
        "reboot-device",
        "firmware-upgrade",
        "user-create",
        "factory-reset",
    )
    fixture_ids = ("hanwha_sunapi_version", "hanwha_sunapi_deviceinfo", "hanwha_sunapi_profile")
    notes = (
        "SUNAPI supports HTTP Basic/Digest; the strongest offered scheme is used "
        "only with operator credentials.",
        "No event/analytics endpoint is ever called by this adapter.",
    )

    def parse_endpoint(
        self, endpoint: Endpoint, response: AdapterHttpResponse, result: AdapterResult
    ) -> None:
        merge_device_fields(result, extract_fields(flatten_response(response)))
        if endpoint.purpose != "media-profile":
            return
        payload = parse_json(response)
        count = _count_entries(payload, "profile") if payload is not None else 0
        if count:
            result.capabilities["media-profiles"] = str(count)
        elif response.ok:
            result.capabilities["media-profiles"] = "observed"
        else:
            result.capabilities["media-profiles"] = "unknown"

    def capability_defaults(self) -> dict[str, str]:
        return {
            "onvif": "unknown",
            "rtsp": "unknown",
            "sunapi": "unknown",
        }


#: Adapter classes declared by this module; the registry loads them lazily.
ADAPTERS = (HanwhaSUNAPIAdapter,)
