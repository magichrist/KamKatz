"""Management-plane posture checks: auth, media, TLS, API, storage and camera functions.

These checks turn recon observations into evidence-backed findings.  Every one of
them is read-only:

* only ``GET`` requests and non-changing API reads are sent;
* no PTZ movement, no stream capture, no configuration write, no I/O toggle;
* no footage is downloaded, exported or deleted - recording endpoints are only
  inspected for metadata exposure.

Findings carry a :class:`~kamkatz.checks.confidence.FindingProof` in ``extra`` so a
reviewer can see the proof criteria, what was observed and what was merely inferred.
Version and banner matches are never marked confirmed.
"""

from __future__ import annotations

import re
import ssl
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from ..core.models import Device, Finding, Severity
from ..core.net import HttpProbe
from .base import CheckContext, port_of, register
from .confidence import CHECK_VERSION, FindingProof, confidence_enum_from_proof

#: how much of any response body a posture check will inspect
_MAX_BODY = 8192
#: never let a camera with many web roots turn one check into a sweep
_MAX_BASES = 4
#: a media response has to look like real imagery, not an error page rendered as 200
_JPEG_MAGIC = b"\xff\xd8\xff"
_MIN_MEDIA_BYTES = 1024

_AUTH_SCHEMES = frozenset({"basic", "digest", "ntlm", "negotiate", "bearer", "form"})
_FORM_MARKERS = (
    'type="password"',
    "type='password'",
    'name="password"',
    "name='password'",
    "j_password",
    "login-form",
    "loginform",
)
_LOGIN_PAGE_HINTS = (
    "<title>login",
    "<title>sign in",
    "please login",
    "please sign in",
    "login page",
    "sign in to",
)

_AUTH_SAMPLE_PATHS = ("/", "/index.html", "/ISAPI/System/deviceInfo", "/cgi-bin/")

_HLS_PATHS = ("/hls/stream.m3u8", "/live/index.m3u8", "/stream.m3u8")
#: bounded, single-image snapshot paths.  Continuous MJPEG is assessed from the
#: stream endpoints discovery already recorded, never by opening an endless stream.
_SNAPSHOT_PATHS = (
    "/onvif-http/snapshot",
    "/snapshot.jpg",
    "/cgi-bin/snapshot.cgi",
    "/axis-cgi/jpg/image.cgi",
    "/tmpfs/auto.jpg",
)

_LEGACY_TLS = frozenset({"sslv2", "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1"})
_WEAK_CIPHER_MARKERS = ("rc4", "3des", "des-", "export", "null", "md5", "anon")
_SECURITY_HEADERS = ("x-content-type-options", "x-frame-options", "content-security-policy")

_API_DATA_PATHS: tuple[tuple[str, str], ...] = (
    ("/api/v1/device/info", '"model"'),
    ("/ISAPI/System/deviceInfo", "<deviceName>"),
    ("/LAPI/V1.0/System/DeviceBasicInfo", "<DeviceBasicInfo"),
    ("/cgi-bin/magicBox.cgi?action=getSystemInfo", "="),
)
_ROLE_BOUNDARY_PATHS: tuple[tuple[str, str], ...] = (
    ("/ISAPI/Security/users", "<userName>"),
    ("/api/v1/users", '"username"'),
    ("/cgi-bin/magicBox.cgi?action=getUserInfo", "users="),
)
_DEFAULT_SNMP_COMMUNITIES = frozenset({"public", "private", "camera"})

_ONVIF_GET_DEVICE_INFO = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <GetDeviceInformation xmlns="http://www.onvif.org/ver10/device/wsdl"/>
  </s:Body>
</s:Envelope>"""

#: metadata-only recording / replay endpoints.  None of these returns footage.
_RECORDING_METADATA_PATHS: tuple[tuple[str, str], ...] = (
    ("/ISAPI/ContentMgmt/record/tracks", "<track"),
    ("/ISAPI/ContentMgmt/record/overlaps", "<overlap"),
    ("/cgi-bin/recordFinder.cgi?action=find&name=RecordFinder", "found="),
    ("/api/recordings", "record"),
)
_EVENT_CONFIG_PATHS: tuple[tuple[str, str], ...] = (
    ("/ISAPI/Event/notification/httpHosts", "<httpHost"),
    ("/ISAPI/Event/triggers", "<EventTrigger"),
    ("/api/events", "event"),
)
_STORAGE_CONFIG_PATHS: tuple[tuple[str, str], ...] = (
    ("/ISAPI/System/HardDisk", "<hdd"),
    ("/ISAPI/System/Storage", "<storage"),
    ("/cgi-bin/storageDevice.cgi?action=getDeviceAllInfo", "storage"),
    ("/api/storage", "storage"),
)

_MEDIA_PROFILE_PATHS: tuple[tuple[str, str], ...] = (
    ("/ISAPI/Streaming/channels", "<StreamingChannel"),
    ("/api/media/profiles", "profile"),
)
#: configuration reads only - the PTZ head is never moved.
_PTZ_READ_PATHS: tuple[tuple[str, str], ...] = (
    ("/ISAPI/PTZCtrl/channels", "<PTZ"),
    ("/ISAPI/PTZCtrl/channels/1/capabilities", "<PTZCap"),
)
_AUDIO_PATHS: tuple[tuple[str, str], ...] = (
    ("/ISAPI/System/Audio/channels", "<AudioChannel"),
    ("/api/audio", "audio"),
)
_IO_PATHS: tuple[tuple[str, str], ...] = (
    ("/ISAPI/System/IO", "<IO"),
    ("/ISAPI/System/IO/outputs", "<IOOutput"),
    ("/api/io", "outputs"),
)
_CLOUD_PATHS: tuple[tuple[str, str], ...] = (
    ("/ISAPI/System/Network/EZVIZ", "ezviz"),
    ("/api/p2p", "p2p"),
    ("/cgi-bin/p2p.cgi", "p2p"),
)


# --------------------------------------------------------------- response helpers
def _status(resp: Any) -> int:
    try:
        return int(getattr(resp, "status_code", 0) or 0)
    except (TypeError, ValueError):
        return 0


def _headers(resp: Any) -> dict[str, str]:
    raw = getattr(resp, "headers", {}) or {}
    return {str(key).lower(): str(value) for key, value in raw.items()}


def _header_values(resp: Any, name: str) -> list[str]:
    """Every value of a header, including repeated ones (Set-Cookie)."""
    headers = getattr(resp, "headers", {}) or {}
    target = name.lower()
    if hasattr(headers, "get_list"):
        try:
            return [str(v) for v in headers.get_list(name)]
        except Exception:
            pass
    values: list[str] = []
    items = getattr(headers, "items", lambda: [])()
    for key, value in items:
        if str(key).lower() == target:
            values.append(str(value))
    return values


def _text(resp: Any) -> str:
    text = getattr(resp, "text", "")
    if text is None:
        text = _content(resp).decode("utf-8", "replace")
    return str(text)[:_MAX_BODY]


def _content(resp: Any) -> bytes:
    content = getattr(resp, "content", None)
    if content is None:
        content = _text(resp).encode("utf-8", "replace")
    return bytes(content)


async def _get(probe: HttpProbe, url: str) -> Any:
    return await probe.get(url)


async def _request(probe: HttpProbe, method: str, url: str, **kwargs: Any) -> Any:
    """Send a request through the probe, tolerating minimal probe doubles in tests."""
    fn = getattr(probe, "request", None)
    if fn is not None:
        return await fn(method, url, **kwargs)
    if method.upper() == "GET":
        return await probe.get(url, **kwargs)
    post = getattr(probe, "post", None)
    if method.upper() == "POST" and post is not None:
        return await post(url, **kwargs)
    return None


def _contains(text: str, marker: str) -> bool:
    return marker.lower() in text.lower()


# ------------------------------------------------------------------ finding helpers
def _bases(device: Device) -> list[str]:
    return [
        f"{'https' if svc.tls else 'http'}://{device.host}:{svc.port}"
        for svc in device.web_services()
    ][:_MAX_BASES]


def _proof(
    check_id: str,
    criteria: str,
    *,
    observed: str = "",
    inferred: str = "",
    version_only: bool = False,
) -> FindingProof:
    return FindingProof(
        check_id=check_id,
        check_version=CHECK_VERSION,
        proof_criteria=criteria,
        observed_evidence=observed,
        inferred_evidence=inferred,
        version_only=version_only,
    )


def _finding(
    device: Device,
    *,
    check_id: str,
    title: str,
    severity: Severity,
    proof: FindingProof,
    port: int | None = None,
    matched_at: str = "",
    evidence: str = "",
    remediation: str = "",
    tags: list[str] | None = None,
    extra: dict[str, Any] | None = None,
    source: str | None = None,
) -> Finding:
    return Finding(
        host=device.host,
        port=port,
        title=title,
        severity=severity,
        confidence=confidence_enum_from_proof(proof),
        source=source or check_id,
        vendor=device.vendor,
        evidence=(evidence or proof.observed_evidence or proof.inferred_evidence)[:2000],
        remediation=remediation,
        tags=["posture", *(tags or [])],
        matched_at=matched_at,
        extra={**proof.to_extra(), **(extra or {})},
    )


def _port_from_url(url: str) -> int | None:
    try:
        parts = urlsplit(url)
        if parts.port:
            return int(parts.port)
        if parts.scheme == "https":
            return 443
        if parts.scheme == "http":
            return 80
    except ValueError:
        pass
    return None


def _redact_url(url: str) -> str:
    """Drop userinfo, query and fragment - stream URLs can carry tokens."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return "<unparseable url>"
    if not parts.hostname:
        return "<unparseable url>"
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{parts.hostname}{port}{parts.path or '/'}"


def _aggregate(prefix: str, paths: list[str]) -> str:
    return f"{prefix}: " + ", ".join(paths[:8])


# ------------------------------------------------------------------ auth posture
@dataclass(slots=True)
class _AuthRecord:
    url: str
    path: str
    status: int
    scheme: str
    realm: str
    protected: bool


def _body_looks_like_login(text: str) -> bool:
    lowered = text.lower()
    if any(marker in lowered for marker in _FORM_MARKERS):
        return True
    return any(hint in lowered for hint in _LOGIN_PAGE_HINTS)


def _auth_scheme(resp: Any) -> tuple[str, str]:
    headers = _headers(resp)
    status = _status(resp)
    challenge = headers.get("www-authenticate", "")
    if challenge:
        parts = challenge.split()
        token = parts[0].lower() if parts else "unknown"
        realm = ""
        if m := re.search(r'realm="?([^",]+)', challenge, re.I):
            realm = m.group(1).strip()
        return token, realm
    if status in (401, 407):
        return "unknown", ""
    if _body_looks_like_login(_text(resp)):
        return "form", ""
    return "none", ""


def _is_protected(resp: Any) -> bool:
    status = _status(resp)
    if status in (401, 403, 407):
        return True
    if status in (301, 302, 303, 307, 308):
        location = _headers(resp).get("location", "").lower()
        if any(marker in location for marker in ("login", "signin", "auth")):
            return True
    scheme, _ = _auth_scheme(resp)
    return scheme in _AUTH_SCHEMES


async def check_auth_posture(device: Device, probe: HttpProbe) -> list[Finding]:
    """Classify authentication per management endpoint and flag inconsistencies."""
    findings: list[Finding] = []
    for base in _bases(device):
        records: list[_AuthRecord] = []
        for path in _AUTH_SAMPLE_PATHS:
            resp = await _get(probe, base + path)
            if resp is None:
                continue
            status = _status(resp)
            if status in (0, 400, 404, 405, 501):
                continue
            scheme, realm = _auth_scheme(resp)
            records.append(
                _AuthRecord(
                    url=base + path,
                    path=path,
                    status=status,
                    scheme=scheme,
                    realm=realm,
                    protected=_is_protected(resp),
                )
            )
        if records:
            findings.extend(_auth_findings(device, base, records))
    return findings


def _auth_findings(device: Device, base: str, records: list[_AuthRecord]) -> list[Finding]:
    out: list[Finding] = []
    port = port_of(base)
    anonymous = [r for r in records if not r.protected and r.status == 200]
    protected = [r for r in records if r.protected]

    if anonymous:
        sensitive = [r for r in anonymous if r.path != "/"]
        proof = _proof(
            "posture_auth",
            "a management endpoint answers 200 without an auth challenge or login form",
            observed="anonymous 200: " + ", ".join(r.path for r in anonymous),
        )
        out.append(
            _finding(
                device,
                check_id="posture_auth",
                title="Management endpoint served without authentication",
                severity=Severity.HIGH if sensitive else Severity.MEDIUM,
                proof=proof,
                port=port,
                matched_at=anonymous[0].url,
                evidence=(
                    f"{len(anonymous)} endpoint(s) answered anonymously: "
                    + ", ".join(f"{r.path} [{r.status}]" for r in anonymous[:6])
                ),
                remediation=(
                    "Enforce authentication on every management endpoint, including legacy "
                    "CGI trees and SDK paths, not just the main UI."
                ),
                tags=["authentication", "exposure"],
                extra={"anonymous_paths": [r.path for r in anonymous]},
            )
        )

    if protected and anonymous:
        proof = _proof(
            "posture_auth",
            "some management endpoints challenge for auth while others answer anonymously",
            observed=f"{len(protected)} protected, {len(anonymous)} anonymous",
        )
        out.append(
            _finding(
                device,
                check_id="posture_auth",
                title="Inconsistent authentication across management endpoints",
                severity=Severity.MEDIUM,
                proof=proof,
                port=port,
                matched_at=anonymous[0].url,
                evidence=(
                    "protected: " + ", ".join(r.path for r in protected[:4])
                    + " | anonymous: " + ", ".join(r.path for r in anonymous[:4])
                ),
                remediation="Apply one authentication policy to every web root on the device.",
                tags=["authentication", "access-control-consistency"],
            )
        )

    schemes = sorted(
        {r.scheme for r in protected if r.scheme not in ("none", "form", "unknown")}
    )
    if "basic" in schemes and not base.startswith("https://"):
        proof = _proof(
            "posture_auth",
            "WWW-Authenticate: Basic observed on a cleartext HTTP endpoint",
            observed="Basic challenge over plain HTTP",
        )
        out.append(
            _finding(
                device,
                check_id="posture_auth",
                title="HTTP Basic authentication over cleartext transport",
                severity=Severity.MEDIUM,
                proof=proof,
                port=port,
                matched_at=base + "/",
                evidence=(
                    "The device challenges with Basic auth over HTTP; "
                    "credentials are base64, not encrypted."
                ),
                remediation="Serve management over HTTPS and disable Basic auth on cleartext ports.",
                tags=["authentication", "cleartext"],
            )
        )

    if len(schemes) > 1:
        proof = _proof(
            "posture_auth",
            "more than one authentication scheme is offered across endpoints",
            observed=", ".join(schemes),
        )
        out.append(
            _finding(
                device,
                check_id="posture_auth",
                title="Mixed authentication schemes across endpoints",
                severity=Severity.LOW,
                proof=proof,
                port=port,
                matched_at=base + "/",
                evidence=f"schemes observed: {', '.join(schemes)}",
                remediation="Consolidate to one authentication scheme and one realm.",
                tags=["authentication", "role-boundary"],
            )
        )

    realms = sorted({r.realm for r in protected if r.realm})
    if len(realms) > 1:
        proof = _proof(
            "posture_auth",
            "distinct authentication realms are exposed by one device",
            observed=f"{len(realms)} realms",
        )
        out.append(
            _finding(
                device,
                check_id="posture_auth",
                title="Multiple authentication realms exposed",
                severity=Severity.INFO,
                proof=proof,
                port=port,
                matched_at=base + "/",
                evidence="realms: " + ", ".join(realms[:6]),
                remediation="Review whether each realm maps to a documented role boundary.",
                tags=["authentication", "role-boundary"],
            )
        )
    return out


# ----------------------------------------------------------------- media access
def _looks_like_image(resp: Any) -> bool:
    content = _content(resp)
    ctype = _headers(resp).get("content-type", "")
    return len(content) >= _MIN_MEDIA_BYTES and (
        content[:3] == _JPEG_MAGIC or ctype.startswith(("image/", "multipart/x-mixed"))
    )


def _looks_like_hls(resp: Any) -> bool:
    ctype = _headers(resp).get("content-type", "")
    return "#EXTM3U" in _text(resp) or "mpegurl" in ctype


async def check_media_access(device: Device, probe: HttpProbe) -> list[Finding]:
    """Anonymous snapshot/HLS/stream access and profile-level permission separation."""
    findings: list[Finding] = []

    anon_streams = [s for s in device.streams if s.verified and not s.authenticated]
    if anon_streams:
        protocols = sorted({s.protocol for s in anon_streams})
        proof = _proof(
            "posture_media",
            "a discovered media endpoint opened without credentials",
            observed=f"{len(anon_streams)} verified stream(s) without auth ({', '.join(protocols)})",
        )
        findings.append(
            _finding(
                device,
                check_id="posture_media",
                title="Media stream reachable without authentication",
                severity=Severity.HIGH,
                proof=proof,
                port=_port_from_url(anon_streams[0].url),
                matched_at=_redact_url(anon_streams[0].url),
                evidence=(
                    f"{len(anon_streams)} verified stream endpoint(s) required no credentials: "
                    + ", ".join(_redact_url(s.url) for s in anon_streams[:4])
                ),
                remediation="Require authentication on every media profile and transport.",
                tags=["media", "exposure"],
                extra={"protocols": protocols, "stream_count": len(anon_streams)},
            )
        )

    for base in _bases(device):
        anonymous: list[str] = []
        protected: list[str] = []
        for path in _HLS_PATHS:
            resp = await _get(probe, base + path)
            if resp is None:
                continue
            status = _status(resp)
            if status == 200 and _looks_like_hls(resp):
                anonymous.append(f"{path} (hls)")
            elif status in (401, 403):
                protected.append(path)
        for path in _SNAPSHOT_PATHS:
            resp = await _get(probe, base + path)
            if resp is None:
                continue
            status = _status(resp)
            if status == 200 and _looks_like_image(resp):
                anonymous.append(f"{path} (snapshot)")
            elif status in (401, 403):
                protected.append(path)

        if anonymous:
            proof = _proof(
                "posture_media",
                "a media endpoint returned real media content to an anonymous request",
                observed=_aggregate("anonymous media", anonymous),
            )
            findings.append(
                _finding(
                    device,
                    check_id="posture_media",
                    title="Media endpoint served without authentication",
                    severity=Severity.HIGH,
                    proof=proof,
                    port=port_of(base),
                    matched_at=base + anonymous[0].split(" ")[0],
                    evidence=_aggregate("anonymous media endpoints", anonymous),
                    remediation="Require authentication on snapshot, MJPEG and HLS endpoints.",
                    tags=["media", "exposure"],
                    extra={"anonymous_endpoints": [a.split(" ")[0] for a in anonymous]},
                )
            )
        if anonymous and protected:
            proof = _proof(
                "posture_media",
                "media endpoints disagree about requiring authentication",
                observed=f"{len(anonymous)} anonymous, {len(protected)} protected",
            )
            findings.append(
                _finding(
                    device,
                    check_id="posture_media",
                    title="Inconsistent media authorization across endpoints or profiles",
                    severity=Severity.MEDIUM,
                    proof=proof,
                    port=port_of(base),
                    matched_at=base + protected[0],
                    evidence=(
                        _aggregate("anonymous", [a.split(" ")[0] for a in anonymous])
                        + " | protected: " + ", ".join(protected[:4])
                    ),
                    remediation="Apply one authorization policy to every media profile.",
                    tags=["media", "access-control-consistency"],
                )
            )
    return findings


# -------------------------------------------------------------------- TLS posture
def _cert_expiry(cert_not_after: str) -> float | None:
    if not cert_not_after:
        return None
    try:
        return float(ssl.cert_time_to_seconds(cert_not_after))
    except (ValueError, OverflowError):
        return None


def _cert_common_name(subject: str) -> str:
    m = re.search(r"(?:commonName|CN)=([^/]+)", subject, re.I)
    return m.group(1).strip() if m else ""


def _host_matches_cert(cn: str, host: str) -> bool:
    cn = cn.lower().rstrip(".")
    host = host.lower().rstrip(".")
    if not cn or cn == host:
        return True
    return cn.startswith("*.") and host.endswith(cn[1:])


def _cookie_issues(resp: Any, *, secure_context: bool) -> list[str]:
    issues: list[str] = []
    for cookie in _header_values(resp, "set-cookie"):
        name = cookie.split("=", 1)[0].strip() or "cookie"
        attributes = [a.strip().lower() for a in cookie.split(";")[1:]]
        if "httponly" not in attributes:
            issues.append(f"{name}: missing HttpOnly")
        if not any(a.startswith("samesite") for a in attributes):
            issues.append(f"{name}: missing SameSite")
        if secure_context and "secure" not in attributes:
            issues.append(f"{name}: missing Secure on an HTTPS session")
    return issues[:8]


async def check_tls_posture(device: Device, probe: HttpProbe) -> list[Finding]:
    """TLS versions, ciphers, certificate health, cleartext management and session hygiene."""
    findings: list[Finding] = []
    for svc in device.web_services():
        base = f"{'https' if svc.tls else 'http'}://{device.host}:{svc.port}"
        tls = svc.extra.get("tls") or {}
        port = svc.port

        if svc.tls:
            protocol = str(tls.get("protocol") or "")
            if protocol and protocol.lower() in _LEGACY_TLS:
                severity = (
                    Severity.HIGH if protocol.lower() in ("sslv2", "sslv3") else Severity.MEDIUM
                )
                proof = _proof(
                    "posture_tls",
                    "the TLS handshake negotiated a deprecated protocol version",
                    observed=f"negotiated {protocol}",
                )
                findings.append(
                    _finding(
                        device,
                        check_id="posture_tls",
                        title=f"Legacy TLS protocol accepted ({protocol})",
                        severity=severity,
                        proof=proof,
                        port=port,
                        matched_at=base + "/",
                        evidence=f"The handshake on port {port} negotiated {protocol}.",
                        remediation="Disable SSLv3/TLS 1.0/TLS 1.1; require TLS 1.2 or newer.",
                        tags=["tls", "legacy-protocol"],
                    )
                )
            cipher = str(tls.get("cipher") or "")
            if cipher and any(marker in cipher.lower() for marker in _WEAK_CIPHER_MARKERS):
                proof = _proof(
                    "posture_tls",
                    "the negotiated cipher suite is weak or export-grade",
                    observed=f"negotiated cipher {cipher}",
                )
                findings.append(
                    _finding(
                        device,
                        check_id="posture_tls",
                        title="Weak TLS cipher suite negotiated",
                        severity=Severity.MEDIUM,
                        proof=proof,
                        port=port,
                        matched_at=base + "/",
                        evidence=f"Negotiated cipher: {cipher}",
                        remediation="Remove RC4/3DES/export/NULL suites from the server policy.",
                        tags=["tls", "weak-crypto"],
                    )
                )
            if str(tls.get("cert_self_signed", "")).lower() == "true":
                proof = _proof(
                    "posture_tls",
                    "the certificate subject equals its issuer",
                    observed="self-signed certificate presented",
                )
                findings.append(
                    _finding(
                        device,
                        check_id="posture_tls",
                        title="Self-signed TLS certificate",
                        severity=Severity.LOW,
                        proof=proof,
                        port=port,
                        matched_at=base + "/",
                        evidence="The management certificate is self-signed; clients cannot validate it.",
                        remediation="Install an operator-trusted certificate for the management UI.",
                        tags=["tls", "certificate"],
                    )
                )
            expiry = _cert_expiry(str(tls.get("cert_not_after") or ""))
            if expiry is not None:
                now = time.time()
                if expiry < now:
                    proof = _proof(
                        "posture_tls",
                        "the certificate notAfter timestamp is in the past",
                        observed=f"notAfter={tls.get('cert_not_after')}",
                    )
                    findings.append(
                        _finding(
                            device,
                            check_id="posture_tls",
                            title="TLS certificate expired",
                            severity=Severity.MEDIUM,
                            proof=proof,
                            port=port,
                            matched_at=base + "/",
                            evidence=f"Certificate expired: notAfter={tls.get('cert_not_after')}",
                            remediation="Renew the management certificate.",
                            tags=["tls", "certificate"],
                        )
                    )
                elif expiry < now + 30 * 86400:
                    proof = _proof(
                        "posture_tls",
                        "the certificate expires within 30 days",
                        observed=f"notAfter={tls.get('cert_not_after')}",
                    )
                    findings.append(
                        _finding(
                            device,
                            check_id="posture_tls",
                            title="TLS certificate expires soon",
                            severity=Severity.LOW,
                            proof=proof,
                            port=port,
                            matched_at=base + "/",
                            evidence=f"notAfter={tls.get('cert_not_after')}",
                            remediation="Renew the management certificate before it expires.",
                            tags=["tls", "certificate"],
                        )
                    )
            common_name = _cert_common_name(str(tls.get("cert_subject") or ""))
            if common_name and not _host_matches_cert(common_name, device.host):
                proof = _proof(
                    "posture_tls",
                    "the certificate commonName does not cover the management host",
                    observed=f"CN={common_name}, host={device.host}",
                )
                findings.append(
                    _finding(
                        device,
                        check_id="posture_tls",
                        title="TLS certificate name does not match the management host",
                        severity=Severity.LOW,
                        proof=proof,
                        port=port,
                        matched_at=base + "/",
                        evidence=f"Certificate CN={common_name}; accessed as {device.host}.",
                        remediation="Issue the certificate for the name operators actually use.",
                        tags=["tls", "certificate"],
                    )
                )
        else:
            proof = _proof(
                "posture_tls",
                "the management interface answers on plain HTTP",
                observed=f"http://{device.host}:{port} answered without TLS",
            )
            findings.append(
                _finding(
                    device,
                    check_id="posture_tls",
                    title="Management interface served over cleartext HTTP",
                    severity=Severity.LOW,
                    proof=proof,
                    port=port,
                    matched_at=base + "/",
                    evidence=f"Port {port} serves the management UI without TLS.",
                    remediation="Enable HTTPS for the management interface and redirect HTTP to it.",
                    tags=["tls", "cleartext"],
                )
            )

        resp = await _get(probe, base + "/")
        if resp is None or _status(resp) != 200:
            continue
        headers = _headers(resp)
        missing = [header for header in _SECURITY_HEADERS if header not in headers]
        if missing:
            proof = _proof(
                "posture_tls",
                "the management response omits standard security headers",
                observed="missing: " + ", ".join(missing),
            )
            findings.append(
                _finding(
                    device,
                    check_id="posture_tls",
                    title="HTTP security headers missing on the management interface",
                    severity=Severity.LOW,
                    proof=proof,
                    port=port,
                    matched_at=base + "/",
                    evidence="Missing: " + ", ".join(missing),
                    remediation="Add X-Content-Type-Options, X-Frame-Options and a CSP.",
                    tags=["http", "headers"],
                )
            )
        cookie_issues = _cookie_issues(resp, secure_context=svc.tls)
        if cookie_issues:
            proof = _proof(
                "posture_tls",
                "a session cookie was set without standard protective attributes",
                observed="; ".join(cookie_issues),
            )
            findings.append(
                _finding(
                    device,
                    check_id="posture_tls",
                    title="Session cookie missing security attributes",
                    severity=Severity.MEDIUM,
                    proof=proof,
                    port=port,
                    matched_at=base + "/",
                    evidence="; ".join(cookie_issues),
                    remediation="Set HttpOnly, SameSite and (on HTTPS) Secure on session cookies.",
                    tags=["http", "session"],
                )
            )
    return findings


# -------------------------------------------------------------- API authorization
async def _onvif_anonymous(probe: HttpProbe, base: str) -> str:
    """Return the ONVIF URL when GetDeviceInformation answers without WS-Security."""
    url = base + "/onvif/device_service"
    resp = await _request(
        probe,
        "POST",
        url,
        content=_ONVIF_GET_DEVICE_INFO.encode(),
        headers={"Content-Type": "application/soap+xml; charset=utf-8"},
    )
    if resp is None or _status(resp) != 200:
        return ""
    text = _text(resp)
    markers = ("GetDeviceInformationResponse", "<tds:Manufacturer", "<Manufacturer>")
    if any(marker in text for marker in markers):
        return url
    return ""


async def check_api_authorization(
    device: Device,
    probe: HttpProbe,
    *,
    snmp_communities: list[str] | None = None,
) -> list[Finding]:
    """Anonymous API data, role-boundary reads, ONVIF WS-Security and SNMP exposure."""
    findings: list[Finding] = []
    for base in _bases(device):
        port = port_of(base)

        data_hits: list[str] = []
        for path, marker in _API_DATA_PATHS:
            resp = await _get(probe, base + path)
            if resp is None or _status(resp) != 200:
                continue
            if _contains(_text(resp), marker):
                data_hits.append(path)
        if data_hits:
            proof = _proof(
                "posture_api_authz",
                "an API endpoint returned device data to an unauthenticated request",
                observed=_aggregate("anonymous API data", data_hits),
            )
            findings.append(
                _finding(
                    device,
                    check_id="posture_api_authz",
                    title="API endpoint returned device data without authentication",
                    severity=Severity.HIGH,
                    proof=proof,
                    port=port,
                    matched_at=base + data_hits[0],
                    evidence=_aggregate("anonymous API endpoints", data_hits),
                    remediation="Require authentication on every API namespace.",
                    tags=["api", "authorization", "info-leak"],
                    extra={"anonymous_api_paths": data_hits},
                )
            )

        role_hits: list[str] = []
        for path, marker in _ROLE_BOUNDARY_PATHS:
            resp = await _get(probe, base + path)
            if resp is None or _status(resp) != 200:
                continue
            if _contains(_text(resp), marker):
                role_hits.append(path)
        if role_hits:
            proof = _proof(
                "posture_api_authz",
                "a role/account management endpoint returned data anonymously",
                observed=_aggregate("anonymous role data", role_hits),
            )
            findings.append(
                _finding(
                    device,
                    check_id="posture_api_authz",
                    title="User and role configuration readable without authentication",
                    severity=Severity.CRITICAL,
                    proof=proof,
                    port=port,
                    matched_at=base + role_hits[0],
                    evidence=_aggregate("anonymous role-boundary endpoints", role_hits),
                    remediation="Require an administrator session for user/role endpoints.",
                    tags=["api", "authorization", "role-boundary"],
                )
            )

        onvif_url = await _onvif_anonymous(probe, base)
        if onvif_url:
            proof = _proof(
                "posture_api_authz",
                "ONVIF GetDeviceInformation answered without a WS-Security header",
                observed="anonymous SOAP GetDeviceInformation succeeded",
            )
            findings.append(
                _finding(
                    device,
                    check_id="posture_api_authz",
                    # deliberately the same source as the ONVIF enrichment stage so the
                    # report shows one ONVIF finding, corroborated, not two
                    source="onvif-anonymous",
                    title="ONVIF device information served without WS-Security",
                    severity=Severity.MEDIUM,
                    proof=proof,
                    port=port,
                    matched_at=onvif_url,
                    evidence="The ONVIF device service answered GetDeviceInformation without credentials.",
                    remediation="Enable WS-Security/authentication on the ONVIF device service.",
                    tags=["onvif", "api", "authorization"],
                )
            )

    if (
        device.extra.get("snmp_inventory")
        and snmp_communities
        and any(c.strip().lower() in _DEFAULT_SNMP_COMMUNITIES for c in snmp_communities)
    ):
        proof = _proof(
            "posture_api_authz",
            "SNMP answered a read-only inventory request on a factory-default community",
            observed="SNMP system inventory read succeeded",
        )
        findings.append(
            _finding(
                device,
                check_id="posture_api_authz",
                title="SNMP inventory readable with a factory-default community",
                severity=Severity.MEDIUM,
                proof=proof,
                port=None,
                matched_at=f"snmp://{device.host}",
                evidence="Read-only SNMP inventory succeeded using a well-known default community.",
                remediation="Replace default SNMP communities and restrict access to management hosts.",
                tags=["snmp", "authorization"],
                extra={"community_is_default": True},
            )
        )
    return findings


# ------------------------------------------------- storage, recording and events
async def _match_paths(
    probe: HttpProbe, base: str, paths: tuple[tuple[str, str], ...]
) -> list[str]:
    hits: list[str] = []
    for path, marker in paths:
        resp = await _get(probe, base + path)
        if resp is None or _status(resp) != 200:
            continue
        if _contains(_text(resp), marker):
            hits.append(path)
    return hits


async def check_storage_recording_events(device: Device, probe: HttpProbe) -> list[Finding]:
    """Recording/replay metadata, event configuration and storage exposure.

    Only metadata endpoints are read.  No footage is downloaded, exported or deleted
    and no event subscription is opened.
    """
    findings: list[Finding] = []
    for base in _bases(device):
        port = port_of(base)

        recording = await _match_paths(probe, base, _RECORDING_METADATA_PATHS)
        if recording:
            proof = _proof(
                "posture_storage_events",
                "a recording/replay metadata endpoint answered anonymously",
                observed=_aggregate("anonymous recording metadata", recording),
            )
            findings.append(
                _finding(
                    device,
                    check_id="posture_storage_events",
                    title="Recording and replay metadata exposed without authentication",
                    severity=Severity.MEDIUM,
                    proof=proof,
                    port=port,
                    matched_at=base + recording[0],
                    evidence=(
                        _aggregate("metadata endpoints", recording)
                        + " (metadata only; no footage was downloaded, exported or deleted)"
                    ),
                    remediation="Restrict recording and playback metadata to authenticated operators.",
                    tags=["recording", "metadata", "privacy"],
                    extra={"metadata_endpoints": recording, "footage_accessed": False},
                )
            )

        events = await _match_paths(probe, base, _EVENT_CONFIG_PATHS)
        if events:
            proof = _proof(
                "posture_storage_events",
                "an event notification configuration endpoint answered anonymously",
                observed=_aggregate("anonymous event config", events),
            )
            findings.append(
                _finding(
                    device,
                    check_id="posture_storage_events",
                    title="Event notification configuration exposed without authentication",
                    severity=Severity.HIGH,
                    proof=proof,
                    port=port,
                    matched_at=base + events[0],
                    evidence=_aggregate("event endpoints", events),
                    remediation=(
                        "Require authentication for event subscription and callback "
                        "configuration; callback entries can contain credentials."
                    ),
                    tags=["events", "configuration"],
                    extra={"event_endpoints": events},
                )
            )

        storage = await _match_paths(probe, base, _STORAGE_CONFIG_PATHS)
        if storage:
            proof = _proof(
                "posture_storage_events",
                "a storage configuration endpoint answered anonymously",
                observed=_aggregate("anonymous storage config", storage),
            )
            findings.append(
                _finding(
                    device,
                    check_id="posture_storage_events",
                    title="Storage configuration exposed without authentication",
                    severity=Severity.MEDIUM,
                    proof=proof,
                    port=port,
                    matched_at=base + storage[0],
                    evidence=_aggregate("storage endpoints", storage),
                    remediation="Restrict storage/disk configuration to authenticated administrators.",
                    tags=["storage", "configuration"],
                    extra={"storage_endpoints": storage},
                )
            )
    return findings


# --------------------------------------------------------------- camera functions
_CLOUD_SERVICE = re.compile(r"(ezviz|hik-?connect|p2p|imou|tuya|alexa|google)", re.I)


async def check_camera_functions(device: Device, probe: HttpProbe) -> list[Finding]:
    """Media profile, PTZ config, audio, I/O and cloud/P2P permissions - all reads."""
    findings: list[Finding] = []
    for base in _bases(device):
        port = port_of(base)

        profiles = await _match_paths(probe, base, _MEDIA_PROFILE_PATHS)
        if profiles:
            proof = _proof(
                "posture_camera_functions",
                "a media profile endpoint answered anonymously",
                observed=_aggregate("anonymous media profiles", profiles),
            )
            findings.append(
                _finding(
                    device,
                    check_id="posture_camera_functions",
                    title="Media profile configuration readable without authentication",
                    severity=Severity.MEDIUM,
                    proof=proof,
                    port=port,
                    matched_at=base + profiles[0],
                    evidence=_aggregate("media profile endpoints", profiles),
                    remediation="Restrict stream profile configuration to authenticated users.",
                    tags=["media", "permissions"],
                )
            )

        ptz = await _match_paths(probe, base, _PTZ_READ_PATHS)
        if ptz:
            proof = _proof(
                "posture_camera_functions",
                "a PTZ configuration endpoint answered anonymously",
                observed=_aggregate("anonymous PTZ config", ptz),
            )
            findings.append(
                _finding(
                    device,
                    check_id="posture_camera_functions",
                    title="PTZ configuration readable without authentication",
                    severity=Severity.MEDIUM,
                    proof=proof,
                    port=port,
                    matched_at=base + ptz[0],
                    evidence=(
                        _aggregate("PTZ config endpoints", ptz)
                        + " (configuration read only; the PTZ head was not moved)"
                    ),
                    remediation="Restrict PTZ configuration and control to authenticated operators.",
                    tags=["ptz", "permissions"],
                    extra={"ptz_moved": False},
                )
            )

        audio = await _match_paths(probe, base, _AUDIO_PATHS)
        if audio:
            proof = _proof(
                "posture_camera_functions",
                "an audio configuration endpoint answered anonymously",
                observed=_aggregate("anonymous audio config", audio),
            )
            findings.append(
                _finding(
                    device,
                    check_id="posture_camera_functions",
                    title="Audio configuration readable without authentication",
                    severity=Severity.MEDIUM,
                    proof=proof,
                    port=port,
                    matched_at=base + audio[0],
                    evidence=(
                        _aggregate("audio config endpoints", audio)
                        + " (configuration only; no audio was captured)"
                    ),
                    remediation="Restrict audio configuration and any audio stream to authenticated users.",
                    tags=["audio", "privacy"],
                    extra={"audio_captured": False},
                )
            )

        io_hits = await _match_paths(probe, base, _IO_PATHS)
        if io_hits:
            proof = _proof(
                "posture_camera_functions",
                "an I/O configuration endpoint answered anonymously",
                observed=_aggregate("anonymous I/O config", io_hits),
            )
            findings.append(
                _finding(
                    device,
                    check_id="posture_camera_functions",
                    title="I/O control configuration readable without authentication",
                    severity=Severity.LOW,
                    proof=proof,
                    port=port,
                    matched_at=base + io_hits[0],
                    evidence=(
                        _aggregate("I/O endpoints", io_hits)
                        + " (read-only probe; no output was toggled)"
                    ),
                    remediation="Restrict alarm I/O control to authenticated operators.",
                    tags=["io", "permissions"],
                    extra={"io_toggled": False},
                )
            )

        cloud_hits: list[str] = []
        cloud_body = ""
        for path, marker in _CLOUD_PATHS:
            resp = await _get(probe, base + path)
            if resp is None or _status(resp) != 200:
                continue
            text = _text(resp)
            if _contains(text, marker):
                cloud_hits.append(path)
                cloud_body += " " + text
        if cloud_hits:
            services = sorted({m.group(1).lower() for m in _CLOUD_SERVICE.finditer(cloud_body)})
            proof = _proof(
                "posture_camera_functions",
                "a cloud/P2P configuration endpoint answered anonymously",
                observed=_aggregate("anonymous cloud config", cloud_hits),
            )
            findings.append(
                _finding(
                    device,
                    check_id="posture_camera_functions",
                    title="Cloud/P2P configuration readable without authentication",
                    severity=Severity.MEDIUM,
                    proof=proof,
                    port=port,
                    matched_at=base + cloud_hits[0],
                    evidence=_aggregate("cloud/P2P endpoints", cloud_hits),
                    remediation=(
                        "Require authentication for cloud/P2P configuration and disable remote "
                        "access the deployment does not need."
                    ),
                    tags=["cloud", "p2p", "configuration"],
                    extra={"cloud_services": services},
                )
            )
    return findings


# --------------------------------------------------------------------- registered
@register("posture_auth", "Authentication posture across management endpoints")
async def posture_auth(ctx: CheckContext) -> list[Finding]:
    """Per-endpoint auth schemes, anonymous endpoints and access-control consistency."""
    return await check_auth_posture(ctx.device, ctx.probe)


@register("posture_media", "Media endpoint access-control posture")
async def posture_media(ctx: CheckContext) -> list[Finding]:
    """Anonymous snapshot/HLS/stream access and profile-level permission separation."""
    return await check_media_access(ctx.device, ctx.probe)


@register("posture_tls", "TLS and session posture of the management interface")
async def posture_tls(ctx: CheckContext) -> list[Finding]:
    """Protocol versions, ciphers, certificate health, cleartext exposure and cookies."""
    return await check_tls_posture(ctx.device, ctx.probe)


@register("posture_api_authz", "API, ONVIF and SNMP authorization posture")
async def posture_api_authz(ctx: CheckContext) -> list[Finding]:
    """Anonymous API data, role-boundary reads, ONVIF WS-Security and SNMP exposure."""
    return await check_api_authorization(
        ctx.device,
        ctx.probe,
        snmp_communities=list(ctx.options.get("snmp_communities") or []),
    )


@register("posture_storage_events", "Recording, event and storage endpoint exposure")
async def posture_storage_events(ctx: CheckContext) -> list[Finding]:
    """Recording/replay metadata, event configuration and storage exposure."""
    return await check_storage_recording_events(ctx.device, ctx.probe)


@register("posture_camera_functions", "Camera function permissions (media, PTZ, audio, I/O, cloud)")
async def posture_camera_functions(ctx: CheckContext) -> list[Finding]:
    """Media profile, PTZ config, audio, I/O and cloud/P2P permissions - read-only."""
    return await check_camera_functions(ctx.device, ctx.probe)
