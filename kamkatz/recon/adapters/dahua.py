"""Dahua HTTP API vendor adapter.

Dahua's embedded web surface is a CGI tree plus a JSON RPC endpoint:

* ``/cgi-bin/magicBox.cgi?action=getSystemInfo`` - model, firmware, serial
* ``/cgi-bin/magicBox.cgi?action=getDeviceType`` - device type
* ``/cgi-bin/configManager.cgi?action=getConfig&name=<section>`` - read a
  config section (only allow-listed read-only section names are ever used)
* ``/cgi-bin/ptz.cgi?action=getStatus`` - PTZ status only, never movement

Authentication is HTTP Digest (the same challenge the ``/RPC2`` web login
uses).  This adapter only reads; it never creates an RPC2 session, never moves
the camera and never writes configuration.

Brand relationships are recorded honestly: Imou is a related consumer brand,
not a protocol equivalence; Amcrest/Lorex/Intelbras are model-specific OEM
families and are only assigned when exact model and firmware are verified.
The DHIP/NetSDK binary protocols are out of scope for this phase.
"""

from __future__ import annotations

import hashlib
import re
import secrets
from dataclasses import dataclass, field
from typing import Any, ClassVar

from .base import (
    AdapterCredentials,
    AdapterHttpResponse,
    AdapterResult,
    AdapterTarget,
    AuthScheme,
    HttpFetcher,
    VendorAdapter,
    describe_auth_challenge,
    preferred_auth_scheme,
    probe_fetcher,
    redact_mapping,
)

PROTOCOL_ID = "dahua_http_api"
SCHEMA_VERSION = 1

MAGICBOX_SYSTEM_INFO = "/cgi-bin/magicBox.cgi?action=getSystemInfo"
MAGICBOX_DEVICE_TYPE = "/cgi-bin/magicBox.cgi?action=getDeviceType"
CONFIG_MANAGER = "/cgi-bin/configManager.cgi?action=getConfig&name={name}"
PTZ_STATUS = "/cgi-bin/ptz.cgi?action=getStatus&channel={channel}"

RPC2 = "/RPC2"
RPC2_LOGIN = "/RPC2_Login"

#: Config sections this adapter may read.  Account/user/network-credential
#: sections are deliberately excluded.
READ_ONLY_CONFIG_NAMES: tuple[str, ...] = (
    "General",
    "Machine",
    "AVServer",
    "Encode",
    "VideoStandard",
)

#: Default sections inspected by :meth:`DahuaAdapter.inspect`.
DEFAULT_CONFIG_NAMES: tuple[str, ...] = ("General", "Machine", "AVServer")

#: PTZ actions that only read state.  Everything else (move, goto, start...)
#: is rejected by :func:`ptz_url` before a URL is ever built.
PTZ_READ_ONLY_ACTIONS: tuple[str, ...] = ("getStatus",)

#: Binary protocols documented as future work, not implemented here.
FUTURE_PROTOCOLS: tuple[str, ...] = ("dhip", "netsdk")

#: Brand relationship metadata - never a protocol claim.
RELATED_BRANDS: dict[str, str] = {
    "Imou": "related consumer brand of Dahua Technology",
    "Amcrest": "model-specific OEM family; verify exact model and firmware",
    "Lorex": "model-specific OEM family; verify exact model and firmware",
    "Intelbras": "model-specific OEM family; verify exact model and firmware",
}

_CONFIG_KEY_RE = re.compile(r"^[A-Za-z0-9_.\[\]-]+$")


# --------------------------------------------------------------------------- URL builders

def config_url(name: str) -> str:
    """URL for a read-only config section; reject anything outside the allow-list."""
    if name not in READ_ONLY_CONFIG_NAMES:
        raise ValueError(
            f"config section {name!r} is not read-only-allow-listed; "
            f"allowed: {', '.join(READ_ONLY_CONFIG_NAMES)}"
        )
    return CONFIG_MANAGER.format(name=name)


def ptz_url(action: str, channel: int = 1) -> str:
    """PTZ URL for a read-only action; state-changing actions raise."""
    if action not in PTZ_READ_ONLY_ACTIONS:
        raise ValueError(
            f"PTZ action {action!r} is state-changing; this adapter only reads status "
            f"({', '.join(PTZ_READ_ONLY_ACTIONS)})"
        )
    return PTZ_STATUS.format(channel=max(0, int(channel)))


# --------------------------------------------------------------------------- parsing

def parse_kv_lines(text: str, *, limit: int = 256) -> dict[str, str]:
    """Parse Dahua's ``key=value`` line format (values may contain ``=``)."""
    parsed: dict[str, str] = {}
    for line in (text or "").splitlines():
        line = line.strip("\r\n\t ")
        if not line or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if not key or not _CONFIG_KEY_RE.match(key):
            continue
        parsed[key] = value.strip()[:400]
        if len(parsed) >= limit:
            break
    return parsed


@dataclass(slots=True)
class DahuaSystemInfo:
    """Identity fields recovered from ``magicBox.cgi``."""

    model: str = ""
    firmware: str = ""
    serial: str = ""
    hardware_version: str = ""
    processor: str = ""
    update_serial: str = ""
    raw: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "model": self.model,
            "firmware": self.firmware,
            "serial": self.serial,
            "hardware_version": self.hardware_version,
            "processor": self.processor,
            "update_serial": self.update_serial,
            "raw": dict(self.raw),
        }


def parse_system_info(text: str) -> DahuaSystemInfo:
    """Parse ``getSystemInfo`` output into identity fields."""
    data = parse_kv_lines(text)
    return DahuaSystemInfo(
        model=data.get("deviceType", ""),
        firmware=data.get("version", ""),
        serial=data.get("serialNumber", ""),
        hardware_version=data.get("hardwareVersion", ""),
        processor=data.get("processor", ""),
        update_serial=data.get("updateSerial", ""),
        raw=data,
    )


def parse_device_type(text: str) -> str:
    """Parse ``getDeviceType`` (``type=...``) or return a bare value."""
    data = parse_kv_lines(text)
    if "type" in data:
        return data["type"]
    return (text or "").strip().splitlines()[0][:200] if (text or "").strip() else ""


# --------------------------------------------------------------------------- digest

@dataclass(frozen=True, slots=True)
class DigestChallenge:
    """Parsed HTTP Digest challenge (RFC 7616/2617)."""

    realm: str
    nonce: str
    qop: tuple[str, ...] = ()
    opaque: str = ""
    algorithm: str = "MD5"
    stale: bool = False

    def to_public_dict(self) -> dict[str, Any]:
        """Non-secret summary for evidence (nonce/opaque are never recorded)."""
        return {
            "realm": self.realm,
            "qop": list(self.qop),
            "algorithm": self.algorithm,
            "stale": self.stale,
            "nonce_present": bool(self.nonce),
            "opaque_present": bool(self.opaque),
        }


_DIGEST_SCHEME_RE = re.compile(r"(?:^|,)\s*Digest\s+", re.IGNORECASE)
_DIGEST_PARAM_RE = re.compile(r'([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]*)"|([^,\s]+))')
_NEXT_SCHEME_RE = re.compile(r",\s*(?:Basic|Bearer|Negotiate|NTLM)\s+", re.IGNORECASE)


def parse_digest_challenge(header: str) -> DigestChallenge | None:
    """Parse the Digest parameters out of a ``WWW-Authenticate`` header."""
    if not header:
        return None
    match = _DIGEST_SCHEME_RE.search(header)
    if match is None:
        return None
    rest = header[match.end():]
    following = _NEXT_SCHEME_RE.search(rest)
    if following is not None:
        rest = rest[: following.start()]
    params: dict[str, str] = {}
    for param in _DIGEST_PARAM_RE.finditer(rest):
        value = param.group(2) if param.group(2) is not None else param.group(3)
        params[param.group(1).lower()] = value
    if "realm" not in params or "nonce" not in params:
        return None
    qop = tuple(part.strip() for part in (params.get("qop") or "").split(",") if part.strip())
    return DigestChallenge(
        realm=params["realm"],
        nonce=params["nonce"],
        qop=qop,
        opaque=params.get("opaque", ""),
        algorithm=params.get("algorithm", "MD5"),
        stale=params.get("stale", "").casefold() == "true",
    )


def _md5(value: str) -> str:
    return hashlib.md5(value.encode("utf-8")).hexdigest()


def digest_authorization(
    challenge: DigestChallenge,
    credentials: AdapterCredentials,
    *,
    method: str = "GET",
    uri: str = "/",
    nc: int = 1,
    cnonce: str | None = None,
) -> str:
    """Build a Digest ``Authorization`` header value for one request."""
    cnonce = cnonce or secrets.token_hex(8)
    algorithm = (challenge.algorithm or "MD5").upper()
    ha1 = _md5(f"{credentials.username}:{challenge.realm}:{credentials.password}")
    if algorithm == "MD5-SESS":
        ha1 = _md5(f"{ha1}:{challenge.nonce}:{cnonce}")
    ha2 = _md5(f"{method.upper()}:{uri}")
    qop = "auth" if "auth" in challenge.qop else ""
    if qop:
        response = _md5(
            f"{ha1}:{challenge.nonce}:{nc:08x}:{cnonce}:{qop}:{ha2}"
        )
    else:
        response = _md5(f"{ha1}:{challenge.nonce}:{ha2}")
    parts = [
        f'username="{credentials.username}"',
        f'realm="{challenge.realm}"',
        f'nonce="{challenge.nonce}"',
        f'uri="{uri}"',
        f"algorithm={challenge.algorithm or 'MD5'}",
        f'response="{response}"',
    ]
    if qop:
        parts.extend([f"qop={qop}", f"nc={nc:08x}", f'cnonce="{cnonce}"'])
    if challenge.opaque:
        parts.append(f'opaque="{challenge.opaque}"')
    return "Digest " + ", ".join(parts)


# --------------------------------------------------------------------------- fingerprint

@dataclass(slots=True)
class DahuaFingerprint:
    """Explainable Dahua HTTP fingerprint evidence."""

    matched: bool = False
    confidence: float = 0.0
    vendor: str = "Dahua"
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "matched": self.matched,
            "confidence": round(self.confidence, 2),
            "vendor": self.vendor,
            "reasons": list(self.reasons),
        }


def fingerprint_response(path: str, headers: dict[str, str], body: str) -> DahuaFingerprint:
    """Score one HTTP response as Dahua HTTP API evidence."""
    reasons: list[str] = []
    score = 0.0
    lowered_path = (path or "").casefold()
    server = ""
    authenticate = ""
    for key, value in (headers or {}).items():
        if key.casefold() == "server":
            server = value
        elif key.casefold() == "www-authenticate":
            authenticate = value
    if "/rpc2" in lowered_path:
        score += 0.5
        reasons.append("RPC2 management endpoint present")
    if "digest" in authenticate.casefold() and "login to" in authenticate.casefold():
        score += 0.5
        reasons.append("Digest challenge realm follows the Dahua 'Login to ...' pattern")
    if "magicbox.cgi" in lowered_path:
        score += 0.4
        reasons.append("magicBox.cgi endpoint present")
    lowered_body = (body or "").casefold()
    if "appautostart=" in lowered_body or "devicetype=" in lowered_body:
        score += 0.6
        reasons.append("magicBox key=value system info schema")
    if lowered_body.startswith("type="):
        score += 0.3
        reasons.append("getDeviceType type= response")
    if "webs" in server.casefold() and "app-webs" not in server.casefold():
        score += 0.2
        reasons.append(f"Server header {server!r} is the Dahua embedded web server")
    return DahuaFingerprint(matched=score >= 0.4, confidence=min(score, 1.0), reasons=reasons)


def _redact_config(values: dict[str, str]) -> dict[str, str]:
    """Mask values whose key looks secret-bearing."""
    return redact_mapping(values)


# --------------------------------------------------------------------------- adapter

class DahuaAdapter(VendorAdapter):
    """Safe read-only Dahua HTTP/CGI adapter."""

    protocol_id = PROTOCOL_ID
    schema_version = SCHEMA_VERSION
    oem_family = "dahua"
    device_roles: ClassVar[tuple[str, ...]] = ("camera", "ptz", "nvr", "dvr", "encoder")
    transport_requirements: ClassVar[tuple[str, ...]] = ("http", "https")
    vendors: ClassVar[tuple[str, ...]] = ("Dahua",)
    model_families: ClassVar[tuple[str, ...]] = (
        "IPC-", "NVR", "XVR", "HCVR", "SD-", "DH-", "DHI-",
    )
    notes: ClassVar[tuple[str, ...]] = (
        "Imou is a related consumer brand, not proof of protocol equivalence.",
        "Amcrest/Lorex/Intelbras are model-specific OEM families; assign only when verified.",
        "DHIP/NetSDK binary protocols are out of scope for this phase (HTTP CGI only).",
        "RPC2 session login is not replayed by this adapter; Digest auth is applied to GETs only.",
        "PTZ status is read; PTZ movement is never performed.",
        "Only allow-listed read-only config sections are requested (no account/user sections).",
    )

    def __init__(self, fetch: HttpFetcher | None = None) -> None:
        self.fetch = fetch

    @classmethod
    def for_engine(cls, probe: Any | None = None) -> DahuaAdapter:
        return cls(fetch=probe_fetcher(probe) if probe is not None else None)

    # ------------------------------------------------------------------ contract
    @classmethod
    def discovery_operations(cls) -> list[str]:
        return [
            "get_magicbox_system_info",
            "get_magicbox_device_type",
            "get_config_section",
            "get_ptz_status",
        ]

    @classmethod
    def fingerprint_operations(cls) -> list[str]:
        return ["rpc2_endpoint_presence", "digest_realm_pattern", "magicbox_presence"]

    @classmethod
    def capability_extraction(cls) -> list[str]:
        return ["ptz_presence", "codec_inventory", "recorder_role", "model_family"]

    @classmethod
    def safe_read_only_operations(cls) -> list[str]:
        return [
            "get_system_info",
            "get_device_type",
            "get_config_section",
            "get_ptz_status",
        ]

    @classmethod
    def authenticated_operations(cls) -> list[str]:
        return [
            "get_system_info_authenticated",
            "get_config_section_authenticated",
            "get_ptz_status_authenticated",
        ]

    @classmethod
    def intrusive_operations(cls) -> list[str]:
        # Declared for completeness only; never implemented or enabled here.
        return ["ptz_move", "set_config_section"]

    @classmethod
    def unsupported_operations(cls) -> list[str]:
        # Explicit refusals: no silent fallback if a caller asks for these.
        return [
            "reboot_device",
            "firmware_upgrade",
            "io_toggle",
            "delete_user",
        ]

    @classmethod
    def auth_modes(cls) -> list[str]:
        # Anonymous first, then Digest/Basic on a 401; RPC2 session login is not replayed.
        return ["none", "basic", "digest"]

    @classmethod
    def capability_map(cls) -> dict[str, Any]:
        return {
            "system_info": MAGICBOX_SYSTEM_INFO,
            "device_type": MAGICBOX_DEVICE_TYPE,
            "config_section": CONFIG_MANAGER,
            "ptz_status": PTZ_STATUS,
            "fingerprint": "magicBox surface + Digest realm",
            "stream_uri": "unknown",
            "snapshot_uri": "unknown",
            "ptz_control": "unknown",
        }

    @classmethod
    def evidence_emitted(cls) -> list[str]:
        return [
            "paths",
            "fingerprint",
            "auth_challenge",
            "digest_challenge",
            "system_info",
            "device_type",
            "configs",
            "ptz_status",
            "capabilities",
        ]

    @classmethod
    def rate_timeout_requirements(cls) -> dict[str, Any]:
        return {
            "request_timeout_seconds": 4.0,
            "connect_timeout_seconds": 2.0,
            "max_requests_per_host": 10,
            "min_delay_between_requests": 0.0,
            "credential_lockout_aware": True,
            "retry_policy": "no blind retries; one request per endpoint",
        }

    @classmethod
    def result_evidence_schema(cls) -> dict[str, Any]:
        schema = dict(super().result_evidence_schema())
        properties = dict(schema.get("properties") or {})
        properties.update(
            {
                "fingerprint": {"type": "object"},
                "auth_challenge": {"type": "object"},
                "digest_challenge": {"type": "object"},
                "system_info": {"type": "object"},
                "device_type": {"type": "string"},
                "configs": {"type": "object"},
                "ptz_status": {"type": "object"},
                "paths": {"type": "array"},
            }
        )
        schema["properties"] = properties
        return schema

    @classmethod
    def fixtures(cls) -> list[str]:
        return [
            "dahua_system_info_text",
            "dahua_device_type_text",
            "dahua_config_general_text",
            "dahua_ptz_status_text",
            "dahua_digest_challenge",
            "dahua_rpc2_endpoint",
        ]

    @classmethod
    def unknowns(cls) -> list[str]:
        return [
            "DHIP/NetSDK binary protocol behaviour is out of scope for this adapter.",
            "RPC2 session login is not replayed; only Digest GETs are performed.",
            "Stream and snapshot URIs are not derived from the CGI surfaces here.",
        ]

    # ------------------------------------------------------------------ inspection
    async def inspect(
        self,
        target: AdapterTarget,
        credentials: AdapterCredentials | None = None,
        *,
        config_names: tuple[str, ...] | None = None,
        ptz_channel: int = 1,
    ) -> AdapterResult:
        result = AdapterResult(
            protocol_id=self.protocol_id, host=target.host, port=target.port
        )
        if self.fetch is None:
            result.errors.append("no HTTP fetcher configured")
            return result
        base = target.base_url.rstrip("/")
        paths: list[dict[str, Any]] = []
        active_credentials: AdapterCredentials | None = None
        auth = AuthScheme.NONE
        digest: DigestChallenge | None = None

        first = await self._get(base + MAGICBOX_SYSTEM_INFO)
        if first is None:
            result.errors.append("Dahua system information request got no response")
            result.evidence["paths"] = paths
            return result
        result.reachable = True
        result.evidence["fingerprint"] = fingerprint_response(
            MAGICBOX_SYSTEM_INFO, first.headers, first.body
        ).to_dict()
        result.evidence["auth_challenge"] = describe_auth_challenge(first.www_authenticate)

        if first.status_code == 401:
            digest = parse_digest_challenge(first.www_authenticate)
            if digest is not None:
                result.evidence["digest_challenge"] = digest.to_public_dict()
            auth = AuthScheme.DIGEST if digest is not None else preferred_auth_scheme(
                first.www_authenticate
            )
            if credentials is None:
                result.auth_state = "required-not-supplied"
            else:
                active_credentials = credentials
                retry = await self._get(base + MAGICBOX_SYSTEM_INFO, credentials, auth)
                if retry is None:
                    result.auth_state = "failed"
                    result.errors.append("authenticated Dahua request got no response")
                elif retry.ok:
                    result.authenticated = True
                    result.auth_state = auth.value
                    first = retry
                else:
                    result.auth_state = "failed"
                    result.evidence["auth_failure_status"] = retry.status_code
        elif first.ok:
            result.auth_state = "none"
        else:
            result.auth_state = "not-applicable"

        system_info = DahuaSystemInfo()
        if first.ok and first.body:
            system_info = parse_system_info(first.body)
            result.model = system_info.model
            result.firmware = system_info.firmware
            result.serial = system_info.serial
            result.evidence["system_info"] = system_info.to_dict()
        paths.append(
            {
                "path": MAGICBOX_SYSTEM_INFO,
                "status": first.status_code,
                "auth_required": first.status_code == 401,
                "parsed": bool(system_info.model or system_info.firmware),
            }
        )

        type_resp = await self._get(
            base + MAGICBOX_DEVICE_TYPE, active_credentials,
            auth if active_credentials else AuthScheme.NONE,
        )
        device_type = (
            parse_device_type(type_resp.body)
            if type_resp is not None and type_resp.ok
            else ""
        )
        if device_type:
            result.device_type = device_type
            result.evidence["device_type"] = device_type
            result.model = result.model or device_type
        paths.append(
            {
                "path": MAGICBOX_DEVICE_TYPE,
                "status": type_resp.status_code if type_resp is not None else None,
                "auth_required": bool(type_resp is not None and type_resp.status_code == 401),
                "parsed": bool(device_type),
            }
        )

        configs: dict[str, dict[str, str]] = {}
        configs_error: list[str] = []
        for name in config_names or DEFAULT_CONFIG_NAMES:
            try:
                url = config_url(name)
            except ValueError as exc:
                configs_error.append(str(exc))
                continue
            resp = await self._get(
                base + url, active_credentials,
                auth if active_credentials else AuthScheme.NONE,
            )
            if resp is None or not resp.ok:
                paths.append(
                    {
                        "path": url,
                        "status": resp.status_code if resp is not None else None,
                        "auth_required": bool(resp is not None and resp.status_code == 401),
                        "parsed": False,
                    }
                )
                continue
            values = _redact_config(parse_kv_lines(resp.body, limit=128))
            configs[name] = values
            paths.append(
                {
                    "path": url,
                    "status": resp.status_code,
                    "auth_required": False,
                    "parsed": bool(values),
                }
            )
        result.evidence["configs"] = configs
        if configs_error:
            result.errors.extend(configs_error)

        ptz_resp = await self._get(
            base + ptz_url("getStatus", ptz_channel), active_credentials,
            auth if active_credentials else AuthScheme.NONE,
        )
        ptz_status = (
            _redact_config(parse_kv_lines(ptz_resp.body, limit=64))
            if ptz_resp is not None and ptz_resp.ok
            else {}
        )
        if ptz_status:
            result.evidence["ptz_status"] = ptz_status
        paths.append(
            {
                "path": ptz_url("getStatus", ptz_channel),
                "status": ptz_resp.status_code if ptz_resp is not None else None,
                "auth_required": bool(ptz_resp is not None and ptz_resp.status_code == 401),
                "parsed": bool(ptz_status),
            }
        )
        result.evidence["paths"] = paths

        result.capabilities = _extract_capabilities(
            result.model, system_info, configs, ptz_status
        )

        if first.ok and result.auth_state == "none":
            result.observe(
                "Dahua HTTP API system information exposed anonymously",
                severity="medium",
                confidence="confirmed",
                evidence=(
                    f"GET {MAGICBOX_SYSTEM_INFO} returned 200 without credentials: "
                    f"model={system_info.model or '?'} firmware={system_info.firmware or '?'} "
                    f"serial={system_info.serial or '?'}"
                ),
                tags=["dahua", "http-api", "info-exposure"],
                matched_at=base + MAGICBOX_SYSTEM_INFO,
            )
        if result.model or result.capabilities.get("ptz", {}).get("present"):
            result.observe(
                "Dahua HTTP API adapter identified device",
                severity="info",
                confidence="confirmed",
                evidence=(
                    f"model={result.model or '?'} firmware={result.firmware or '?'} "
                    f"configs={','.join(sorted(configs)) or '-'} "
                    f"ptz={'yes' if result.capabilities.get('ptz', {}).get('present') else 'no'}"
                ),
                tags=["dahua", "http-api", "inventory"],
                extra={
                    "model": result.model,
                    "firmware": result.firmware,
                    "capabilities": result.capabilities,
                },
                matched_at=base + MAGICBOX_SYSTEM_INFO,
            )
        return result

    async def _get(
        self,
        url: str,
        credentials: AdapterCredentials | None = None,
        auth: AuthScheme = AuthScheme.NONE,
    ) -> AdapterHttpResponse | None:
        if self.fetch is None:
            return None
        return await self.fetch(
            url,
            credentials=credentials,
            auth=auth,
            headers={"Accept": "text/plain, application/json, */*"},
        )


def _extract_capabilities(
    model: str,
    system_info: DahuaSystemInfo,
    configs: dict[str, dict[str, str]],
    ptz_status: dict[str, str],
) -> dict[str, Any]:
    """Derive PTZ presence, codecs and recorder role from read-only evidence."""
    upper = (model or "").upper()
    ptz_reasons: list[str] = []
    if ptz_status:
        ptz_reasons.append("PTZ status endpoint answered")
    if upper.startswith("SD-") or "PTZ" in upper:
        ptz_reasons.append("model family indicates PTZ")
    codecs: set[str] = set()
    for key, value in (configs.get("Encode") or {}).items():
        if "compression" in key.casefold() or "codec" in key.casefold():
            codecs.add(value)
    recorder = upper.startswith(("NVR", "XVR", "HCVR"))
    roles: list[str] = ["nvr" if recorder else "camera"]
    if ptz_reasons:
        roles.append("ptz")
    return {
        "ptz": {"present": bool(ptz_reasons), "evidence": ptz_reasons},
        "codecs": sorted(codecs),
        "recorder": recorder,
        "device_roles": roles,
        "model_family": upper.split("-", 1)[0] if upper else "",
        "hardware_version": system_info.hardware_version,
        "processor": system_info.processor,
    }
