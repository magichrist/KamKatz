"""Vivotek vendor adapter.

Read-only surface: ``GET /cgi-bin/admin/getparam.cgi``.  The parameter tree is
parsed as ``key='value'`` pairs and only non-secret identity fields are kept.
Fingerprinting uses the ``VIVOTEK`` server header (strong) and the generic
``Webs`` embedded server (weak, it appears on many devices).
"""

from __future__ import annotations

from .registry import (
    AdapterHttpResponse,
    AdapterResult,
    Endpoint,
    FingerprintMarker,
    HttpVendorAdapter,
    is_secret_key,
    merge_device_fields,
    parse_key_values,
    response_text,
)

PROTOCOL_ID = "vivotek_cgi"

GETPARAM_PATH = "/cgi-bin/admin/getparam.cgi"

#: Vivotek parameter last-segments mapped onto normalized identity fields.
VIVOTEK_PARAM_HINTS: dict[str, tuple[str, ...]] = {
    "model": ("modelname", "model"),
    "firmware": ("firmwareversion", "firmware"),
    "serial": ("serialnumber", "serial"),
    "device_name": ("hostname", "devicename"),
    "mac": ("macaddress", "mac"),
    "hardware_id": ("hardwareid", "hardwareversion"),
}


def _safe_pairs(text: str) -> dict[str, str]:
    """Parameter pairs with credential-like keys removed."""
    return {
        key: value
        for key, value in parse_key_values(text).items()
        if not is_secret_key(key)
    }


class VivotekAdapter(HttpVendorAdapter):
    """Read-only Vivotek CGI adapter."""

    protocol_id = PROTOCOL_ID
    schema_version = 1
    oem_family = "vivotek"
    vendors = ("Vivotek", "VIVOTEK", "VVTK")
    device_roles = ("camera", "ptz", "nvr")
    transport_requirements = ("http", "https")
    documented_auth = "basic-or-digest"
    endpoints = (
        Endpoint(GETPARAM_PATH, "device-info", documented=True, auth="basic-or-digest"),
    )
    fingerprint_markers = (
        FingerprintMarker("header", "vivotek", 0.9),
        FingerprintMarker("path", "/cgi-bin/admin/getparam.cgi", 0.5),
        FingerprintMarker("body", "vivotek", 0.5),
        FingerprintMarker("header", "webs", 0.2),
    )
    known_unknowns = (
        "Vivotek parameter names vary between firmware generations.",
        "The generic 'Webs' server header appears on many embedded devices and is weak evidence alone.",
        "Vendor API and ONVIF/RTSP availability is model dependent.",
    )
    DECLARED_INTRUSIVE_OPERATIONS = ("ptz-move", "config-write", "io-toggle")
    UNSUPPORTED_OPERATIONS = ("firmware-update", "reboot-device", "factory-reset")
    fixture_ids = ("vivotek_getparam",)
    notes = (
        "Only getparam.cgi is requested; no parameter is ever written.",
        "Authentication is HTTP Basic or Digest using operator credentials only.",
    )

    def parse_endpoint(
        self, endpoint: Endpoint, response: AdapterHttpResponse, result: AdapterResult
    ) -> None:
        pairs = _safe_pairs(response_text(response))
        merge_device_fields(result, _extract(pairs, VIVOTEK_PARAM_HINTS))
        if pairs:
            result.capabilities.setdefault("param-tree", "observed")

    def capability_defaults(self) -> dict[str, str]:
        return {
            "vendor-api": "unknown",
            "onvif": "unknown",
            "rtsp": "unknown",
        }


def _extract(pairs: dict[str, str], hints: dict[str, tuple[str, ...]]) -> dict[str, str]:
    """Map parameter last-segments onto identity fields (exact match first)."""
    out: dict[str, str] = {}
    for target, suffixes in hints.items():
        for exact in (True, False):
            for key, value in pairs.items():
                last = key.rsplit(".", 1)[-1].lower()
                if exact and last not in suffixes:
                    continue
                if not exact and not any(last.endswith(suffix) for suffix in suffixes):
                    continue
                if value:
                    out[target] = value[:128]
                    break
            if target in out:
                break
    return out


#: Adapter classes declared by this module; the registry loads them lazily.
ADAPTERS = (VivotekAdapter,)
