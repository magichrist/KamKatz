"""Reolink vendor adapter.

Documented read-only CGI surfaces only:

* ``GET /cgi-bin/api.cgi?cmd=GetDevInfo``
* ``GET /cgi-bin/api.cgi?cmd=GetAbility``

Official ONVIF/RTSP/CGI compatibility is model- and product-type dependent,
so the adapter reports a *capability matrix* rather than assuming support:
every entry is ``unknown``/``model-dependent`` unless the support matrix
documents it.  Battery-powered models may require a hub or NVR for
interoperability services.

Credentials are never placed in the URL query string: Reolink's CGI login
creates a session token (a state change), which this read-only adapter does
not perform.
"""

from __future__ import annotations

from .registry import (
    AdapterHttpResponse,
    AdapterResult,
    Endpoint,
    FingerprintMarker,
    HttpVendorAdapter,
    extract_fields,
    flatten_value,
    is_secret_key,
    merge_device_fields,
    parse_json,
)

PROTOCOL_ID = "reolink_cgi"

DEVICE_INFO_PATH = "/cgi-bin/api.cgi?cmd=GetDevInfo"
ABILITY_PATH = "/cgi-bin/api.cgi?cmd=GetAbility"

#: Capability states are deliberately weak claims, keyed by model prefix.
MODEL_DEPENDENT = "model-dependent"
HUB_REQUIRED = "battery-model-may-require-hub-or-nvr"

CAPABILITY_MATRIX: dict[str, dict[str, str]] = {
    "RLC": {"onvif": MODEL_DEPENDENT, "rtsp": MODEL_DEPENDENT, "cgi": MODEL_DEPENDENT},
    "RLN": {"onvif": MODEL_DEPENDENT, "rtsp": MODEL_DEPENDENT, "cgi": MODEL_DEPENDENT},
    "E1": {"onvif": MODEL_DEPENDENT, "rtsp": MODEL_DEPENDENT, "cgi": MODEL_DEPENDENT},
    "DUO": {"onvif": MODEL_DEPENDENT, "rtsp": MODEL_DEPENDENT, "cgi": MODEL_DEPENDENT},
    "TRACKMIX": {"onvif": MODEL_DEPENDENT, "rtsp": MODEL_DEPENDENT, "cgi": MODEL_DEPENDENT},
    "DOORBELL": {"onvif": MODEL_DEPENDENT, "rtsp": MODEL_DEPENDENT, "cgi": MODEL_DEPENDENT},
    "ARGUS": {"onvif": HUB_REQUIRED, "rtsp": HUB_REQUIRED, "cgi": MODEL_DEPENDENT},
    "GO": {"onvif": HUB_REQUIRED, "rtsp": HUB_REQUIRED, "cgi": MODEL_DEPENDENT},
}

DEFAULT_CAPABILITIES: dict[str, str] = {
    "onvif": "unknown",
    "rtsp": "unknown",
    "cgi": "unknown",
}

#: Ability keys worth summarizing; everything else stays out of evidence.
_ABILITY_INTEREST: tuple[str, ...] = ("onvif", "rtsp", "http", "https", "cgi", "api")


def capabilities_for_model(model: str) -> dict[str, str]:
    """Conservative capability matrix lookup for one Reolink model string."""
    needle = (model or "").upper()
    for prefix, caps in CAPABILITY_MATRIX.items():
        if prefix in needle:
            return dict(caps)
    return dict(DEFAULT_CAPABILITIES)


def _dev_info(payload: object) -> dict[str, str]:
    """Pull the DevInfo block out of a Reolink JSON reply, canonicalized."""
    if not isinstance(payload, list):
        return {}
    fields: dict[str, str] = {}
    for entry in payload:
        if not isinstance(entry, dict):
            continue
        value = entry.get("value")
        if not isinstance(value, dict):
            continue
        info = value.get("DevInfo")
        if not isinstance(info, dict):
            continue
        for key, item in info.items():
            if isinstance(item, (str, int, float)) and str(key).lower() not in fields:
                fields[str(key).lower()] = str(item)
    canonical = extract_fields(fields)
    for key, item in fields.items():
        if not is_secret_key(key):
            canonical.setdefault(key, item)
    return canonical


class ReolinkAdapter(HttpVendorAdapter):
    """Read-only Reolink CGI adapter with a model-dependent capability matrix."""

    protocol_id = PROTOCOL_ID
    schema_version = 1
    oem_family = "reolink"
    vendors = ("Reolink", "Reolink Innovation")
    device_roles = ("camera", "ptz", "nvr")
    transport_requirements = ("http", "https")
    documented_auth = "token"
    #: Reolink's CGI login mints a session token (a state change), so a 401 is
    #: reported as required-not-supplied and credentials are never replayed.
    credential_retry = False
    endpoints = (
        Endpoint(DEVICE_INFO_PATH, "device-info", documented=True, auth="unknown"),
        Endpoint(ABILITY_PATH, "capabilities", documented=True, auth="unknown"),
    )
    fingerprint_markers = (
        FingerprintMarker("header", "reolink", 0.9),
        FingerprintMarker("path", "/cgi-bin/api.cgi", 0.5),
        FingerprintMarker("body", "reolink", 0.5),
    )
    known_unknowns = (
        "ONVIF/RTSP/CGI support varies by Reolink model and product type.",
        "Battery-powered models may require a hub or NVR for interoperability services.",
        "Token login is a state-changing session operation and is not performed; "
        "credentials are never put in URLs.",
    )
    DECLARED_INTRUSIVE_OPERATIONS = ("token-login", "ptz-move", "config-write", "recording-control")
    UNSUPPORTED_OPERATIONS = ("firmware-update", "reboot-device", "user-create")
    fixture_ids = ("reolink_get_devinfo", "reolink_get_ability")
    notes = (
        "Model-dependent compatibility: the capability matrix reports uncertainty, never assumed support.",
        "Credentials are never placed in a URL query string by this adapter.",
    )

    def parse_endpoint(
        self, endpoint: Endpoint, response: AdapterHttpResponse, result: AdapterResult
    ) -> None:
        payload = parse_json(response)
        if endpoint.purpose == "device-info":
            info = _dev_info(payload)
            merge_device_fields(result, info)
            for key in ("hardver", "cfgver", "buildday"):
                if info.get(key):
                    result.evidence.setdefault("identity", {}).setdefault(key, info[key])
            for name, state in capabilities_for_model(result.model).items():
                result.capabilities.setdefault(name, state)
        elif endpoint.purpose == "capabilities" and payload is not None:
            flat = flatten_value(payload)
            for key, value in flat.items():
                last = key.rsplit(".", 1)[-1].lower()
                if not any(interest in last for interest in _ABILITY_INTEREST):
                    continue
                if isinstance(value, bool):
                    result.capabilities.setdefault(last, "supported" if value else "unsupported")
                elif isinstance(value, (int, str)) and str(value).strip():
                    result.capabilities.setdefault(last, "observed")
            result.capabilities.setdefault("ability-subsystems", str(len(flat)))

    def capability_defaults(self) -> dict[str, str]:
        return dict(DEFAULT_CAPABILITIES)


#: Adapter classes declared by this module; the registry loads them lazily.
ADAPTERS = (ReolinkAdapter,)
