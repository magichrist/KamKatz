"""Vendor fingerprinting.

Scores every vendor in the database against what the device actually says: HTTP headers,
auth realm, page title, body content, cookies, probe paths, RTSP banner and ONVIF reply.
The highest scorer above the database threshold wins, and the reasons that got it there
are kept so a report reader can audit the call.

The HTTP surface pass additionally characterizes redirects (re-authorized through the
Phase 2 policy gateway), embedded web servers, CGI/REST/SDK/API styles, TLS metadata and
login indicators.  Only hashes and short redacted snippets are exposed - never raw HTML
that could carry session tokens.
"""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from typing import Any
from urllib.parse import urljoin, urlsplit

from ..core import kb
from ..core.models import Device, Service
from ..core.net import HttpProbe, NetConfig
from ..scope import ScopePolicy

_TITLE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_REALM = re.compile(r'realm="?([^",]+)"?', re.I)
#: a needle that is one alphanumeric token (a brand or field name)
_WORDLIKE_NEEDLE = re.compile(r"[a-z0-9]+\Z")


def _contains(needle: str, haystack: str) -> bool:
    """Match brand words as whole tokens, phrases and paths as substrings.

    A plain substring test identifies almost any web page as "ACTi", because
    ``"acti"`` occurs inside "action", "active" and "authentication".
    """
    if not needle:
        return False
    if _WORDLIKE_NEEDLE.match(needle):
        return re.search(rf"(?<![a-z0-9]){re.escape(needle)}(?![a-z0-9])", haystack) is not None
    return needle in haystack


#: bodies on these devices are small; more than this is almost certainly not useful
_MAX_BODY = 200_000
#: snippet exposed in service extra (session tokens redacted, never full HTML)
_MAX_SNIPPET = 256

#: embedded web servers commonly found on camera / NVR / DVR firmware
_EMBEDDED_SERVERS = (
    "GoAhead",
    "Boa",
    "uc-httpd",
    "thttpd",
    "lighttpd",
    "mini_httpd",
    "nginx",
    "Apache",
)

#: hints that the surface is a login page (never a credential probe by itself)
_LOGIN_NEEDLES = (
    "login",
    "sign in",
    "signon",
    "password",
    "username",
    "user name",
    "passwort",
    "anmeldung",
    "log in",
    "logon",
)

#: maximum redirect hops followed during fingerprinting
_REDIRECT_MAX = 5

#: app-style signatures (needle -> style)
_APP_STYLES = (
    ("soap", "sdk"),
    ("onvif", "sdk"),
    ("isapi", "sdk"),
    ("sdk", "sdk"),
    ("/api/", "rest"),
    ("rest", "rest"),
    ("swagger", "rest"),
    ("openapi", "rest"),
    (".cgi", "cgi"),
    ("cgi-bin", "cgi"),
)


def _detect_server(server_header: str, body: str) -> str:
    """Identify the embedded web server from the Server header or body hints."""
    for candidate in _EMBEDDED_SERVERS:
        if candidate.lower() in server_header.lower():
            return candidate
    for candidate in _EMBEDDED_SERVERS:
        if candidate.lower() in body.lower():
            return candidate
    return ""


def _detect_app_style(body: str, paths: list[str]) -> str:
    """Classify the management surface as CGI, REST, SDK/API or unknown."""
    haystack = (body + " " + " ".join(paths)).lower()
    for needle, style in _APP_STYLES:
        if needle.lower() in haystack:
            return style
    return ""


def _login_indicators(body: str, headers: dict[str, str]) -> bool:
    """Heuristic: does this surface look like a login page?"""
    haystack = body.lower()
    if "www-authenticate" in {k.lower() for k in headers}:
        return True
    if any(needle in haystack for needle in _LOGIN_NEEDLES):
        return True
    return "<form" in haystack and ("password" in haystack or "type=password" in haystack)


def _favicon_sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _tls_metadata(resp: object) -> dict[str, str]:
    """Best-effort TLS details from an httpx response.

    httpx exposes the OpenSSL socket via ``response.extensions["ssl_response"]`` or
    ``security_details`` on TLS connections.  Everything is optional and absent on
    plain HTTP, so this never raises.
    """
    out: dict[str, str] = {}
    extensions = getattr(resp, "extensions", None) or {}
    ssl_response = extensions.get("ssl_response") or extensions.get("security_details")
    if ssl_response is None:
        return out
    try:
        version = getattr(ssl_response, "version", None)
        if callable(version):
            out["protocol"] = str(version()) or ""
        cipher = getattr(ssl_response, "cipher", None)
        if callable(cipher):
            cipher_info = cipher()
            if isinstance(cipher_info, tuple):
                out["cipher"] = str(cipher_info[0])
        cert = getattr(ssl_response, "getpeercert", None)
        if callable(cert):
            cert_dict = cert() or {}
            subject = cert_dict.get("subject", ())
            issuer = cert_dict.get("issuer", ())
            out["cert_subject"] = _cert_name(subject)
            out["cert_issuer"] = _cert_name(issuer)
            out["cert_not_after"] = str(cert_dict.get("notAfter", ""))
            out["cert_self_signed"] = str(_cert_name(subject) == _cert_name(issuer) and bool(subject))
    except Exception:
        pass
    return out


def _cert_name(name: Any) -> str:
    """Flatten an OpenSSL certificate name tuple into a readable string."""
    parts: list[str] = []
    try:
        for rdn in name:
            for key, value in rdn:
                parts.append(f"{key}={value}")
    except Exception:
        return ""
    return "/".join(parts)


DEVICE_TYPE_HINTS = {
    "nvr": ("nvr", "network video recorder", "nvms"),
    "dvr": ("dvr", "digital video recorder", "xvr", "hvr"),
    "camera": ("ipc", "ip camera", "network camera", "webcam", "ipcam", "camera"),
}

#: phrases that only appear on router / modem / gateway management surfaces.
#: Checked before the camera hints because ISP routers often ship GoAhead-style
#: login pages that look nothing like a camera but share its generic web stack.
_GATEWAY_HINTS = (
    "internetgatewaydevice",
    "wanipconnection",
    "wanpppconnection",
    "port forwarding",
    "virtual server",
    "dhcp server",
    "wireless settings",
    "wireless configuration",
    "mac filter",
    "wlan configuration",
    "router configuration",
    "modem configuration",
)


class Evidence:
    """Bag of observations collected from a device, scored against the vendor DB."""

    def __init__(self) -> None:
        self.server = ""
        self.realms: list[str] = []
        self.titles: list[str] = []
        self.bodies: list[str] = []
        self.headers: list[tuple[str, str]] = []
        self.cookies: list[str] = []
        self.paths: dict[str, tuple[int, str]] = {}  # path -> (status, body excerpt)
        self.ports: set[int] = set()
        self.rtsp = ""
        self.onvif = ""
        #: the web server answers every path with the same page, so path and body
        #: evidence cannot discriminate between vendors (captive portals and many
        #: consumer routers behave this way).
        self.catch_all = False
        self.catch_all_bodies: set[str] = set()

    def add_response(self, resp: object, body: str = "") -> None:
        headers = getattr(resp, "headers", {}) or {}
        if (srv := headers.get("server", "")) and not self.server:
            self.server = srv
        for k, v in dict(headers).items():
            self.headers.append((k.lower(), v))
        if wa := headers.get("www-authenticate", ""):
            if m := _REALM.search(wa):
                self.realms.append(m.group(1).strip())
            else:
                self.realms.append(wa.strip())
        if sc := headers.get("set-cookie", ""):
            self.cookies.append(sc)
        if body:
            body = body[:_MAX_BODY]
            self.bodies.append(body)
            if m := _TITLE.search(body):
                self.titles.append(" ".join(m.group(1).split())[:120])

    # ---------------------------------------------------------------- matching
    def _matches(self, rule: kb.Rule) -> bool:
        needle = rule.value.lower()
        if rule.kind == "server":
            return _contains(needle, self.server.lower())
        if rule.kind == "realm":
            return any(_contains(needle, r.lower()) for r in self.realms)
        if rule.kind == "title":
            return any(_contains(needle, t.lower()) for t in self.titles)
        if rule.kind == "body":
            return any(
                _contains(needle, b.lower())
                for b in self.bodies
                if hashlib.sha256(b.encode("utf-8", "replace")).hexdigest() not in self.catch_all_bodies
            )
        if rule.kind == "cookie":
            return any(_contains(needle, c.lower()) for c in self.cookies)
        if rule.kind == "header":
            if ":" not in rule.value:
                return any(_contains(needle, f"{k}: {v}".lower()) for k, v in self.headers)
            name, _, val = rule.value.partition(":")
            name, val = name.strip().lower(), val.strip().lower()
            return any(k == name and _contains(val, v.lower()) for k, v in self.headers)
        if rule.kind == "port":
            return int(rule.value) in self.ports if rule.value.isdigit() else False
        if rule.kind == "rtsp":
            return _contains(needle, self.rtsp.lower())
        if rule.kind == "onvif":
            return _contains(needle, self.onvif.lower())
        if rule.kind == "path":
            if self.catch_all:
                return False
            hit = self.paths.get(rule.value)
            if not hit:
                return False
            status, body = hit
            if rule.status and status not in rule.status:
                return False
            return all(_contains(c.lower(), body.lower()) for c in rule.contains)
        return False

    def score(self) -> tuple[str, float, list[str], list[str]]:
        """Return (vendor, score, reasons, stacks)."""
        db = kb.vendor_db()
        scores: dict[str, float] = defaultdict(float)
        reasons: dict[str, list[str]] = defaultdict(list)
        for vendor in db.vendors:
            for rule in vendor.rules:
                if self._matches(rule):
                    scores[vendor.name] += rule.weight
                    reasons[vendor.name].append(f"{rule.kind}={rule.value}")
        stacks = [s.name for s in db.stacks if s.value.lower() in self.server.lower()]
        if not scores:
            return "", 0.0, [], stacks
        best = max(scores, key=lambda k: scores[k])
        # weights accumulate, so cap the reported confidence at 1.0
        return best, min(scores[best], 1.0), reasons[best], stacks

    def guess_device_type(self) -> str:
        parts = self.titles + self.realms + [self.server, self.onvif]
        parts += [b[:2000] for b in self.bodies[:3]]
        parts += [body for _, body in list(self.paths.values())[:6]]
        haystack = " ".join(parts).lower()
        if any(hint in haystack for hint in _GATEWAY_HINTS):
            return "gateway"
        for dtype, needles in DEVICE_TYPE_HINTS.items():
            if any(n in haystack for n in needles):
                return dtype
        if 37777 in self.ports or 34567 in self.ports:
            return "dvr"
        if self.ports & {554, 8554}:
            return "camera"
        return "unknown"

    def extract_model_info(self) -> dict[str, str]:
        """Pull model / firmware / serial out of ONVIF or ISAPI style replies."""
        out: dict[str, str] = {}
        blob = self.onvif + "\n" + "\n".join(self.bodies[:3])
        patterns = {
            "model": r"<(?:tds:)?Model>([^<]+)</",
            "firmware": r"<(?:tds:)?FirmwareVersion>([^<]+)</",
            "serial": r"<(?:tds:)?SerialNumber>([^<]+)</",
        }
        for key, pat in patterns.items():
            if m := re.search(pat, blob, re.I):
                out[key] = m.group(1).strip()[:80]
        # ISAPI / Hikvision style
        isapi = {
            "model": r"<model>([^<]+)</model>",
            "firmware": r"<firmwareVersion>([^<]+)</firmwareVersion>",
            "serial": r"<serialNumber>([^<]+)</serialNumber>",
        }
        for key, pat in isapi.items():
            if key not in out and (m := re.search(pat, blob, re.I)):
                out[key] = m.group(1).strip()[:80]
        return out


async def _fetch_with_redirects(
    probe: HttpProbe, url: str, *, policy: ScopePolicy | None = None
) -> tuple[object | None, list[dict[str, object]]]:
    """GET ``url`` following only policy-approved redirects (bounded chain).

    Returns the final response plus a chain of ``{"url": ..., "status": ...}``
    entries.  Each hop is re-validated against the scope policy before it is
    followed; an out-of-scope redirect stops the chain instead of being followed.
    """
    chain: list[dict[str, object]] = []
    current = url
    for _ in range(_REDIRECT_MAX + 1):
        parts = urlsplit(current)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        if policy is not None:
            decision = policy.authorize(
                parts.hostname or "",
                "safe-read-only",
                protocol=parts.scheme,
                port=port,
            )
            if not decision.allowed:
                break
        resp = await probe.get(current)
        if resp is None:
            break
        chain.append({"url": current, "status": resp.status_code})
        if resp.status_code in (301, 302, 303, 307, 308):
            location = resp.headers.get("location")
            if not location:
                break
            current = urljoin(current, location)
            continue
        return resp, chain
    return None, chain


async def _collect_http(
    device: Device,
    svc: Service,
    probe: HttpProbe,
    ev: Evidence,
    deep: bool,
    policy: ScopePolicy | None = None,
) -> None:
    base = f"{'https' if svc.tls else 'http'}://{device.host}:{svc.port}"
    resp, chain = await _fetch_with_redirects(probe, base + "/", policy=policy)
    if resp is None:
        # some firmware only answers a specific page
        resp, chain = await _fetch_with_redirects(probe, base + "/index.html", policy=policy)
    if resp is None and not svc.tls:
        # plain HTTP got nothing; the port may be TLS on a non-standard number
        tls_base = f"https://{device.host}:{svc.port}"
        resp, chain = await _fetch_with_redirects(probe, tls_base + "/", policy=policy)
        if resp is not None:
            svc.tls = True
            base = tls_base
    if resp is None:
        if svc.extra.get("assumed_http"):
            svc.name = "unknown"
        return
    svc.http_status = resp.status_code
    svc.http_server = resp.headers.get("server", "")
    body = _text(resp)
    ev.add_response(resp, body)
    if m := _TITLE.search(body):
        svc.http_title = " ".join(m.group(1).split())[:120]
    wa = resp.headers.get("www-authenticate", "")
    if wa and (m := _REALM.search(wa)):
        svc.http_realm = m.group(1).strip()
    svc.name = "https" if svc.tls else "http"

    # Surface characterization exposed in svc.extra (hashes / short snippets only).
    extra = svc.extra
    extra["http_redirect_chain"] = chain
    extra["http_server_detected"] = _detect_server(svc.http_server, body)
    extra["http_app_style"] = _detect_app_style(body, list(ev.paths))
    extra["http_login_indicators"] = _login_indicators(body, dict(resp.headers))
    extra["http_content_type"] = (resp.headers.get("content-type") or "").strip()
    try:
        extra["http_content_length"] = int(resp.headers.get("content-length") or 0)
    except (TypeError, ValueError):
        extra["http_content_length"] = len(body)
    extra["http_body_sha256"] = hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()
    extra["http_title_sha256"] = hashlib.sha256((svc.http_title or "").encode()).hexdigest()
    extra["tls"] = _tls_metadata(resp)

    # Favicon hash (read-only, one bounded GET).
    try:
        fav_resp = await probe.get(base + "/favicon.ico")
        if fav_resp is not None and fav_resp.status_code == 200:
            extra["http_favicon_sha256"] = _favicon_sha256(fav_resp.content)
    except Exception:
        pass

    if not deep:
        return
    # probe only the paths belonging to vendors that already scored, plus cheap universals
    candidate, _, _, _ = ev.score()
    db = kb.vendor_db()
    rules: list[kb.Rule] = []
    if candidate and (vendor := db.by_name(candidate)):
        rules.extend(vendor.probe_paths())
    else:
        rules.extend(r for _, r in db.all_probe_paths())
    # Probe a path that cannot exist.  If the server answers it with the same page
    # it serves for real paths, its 200s carry no information (captive portals and
    # many consumer routers answer everything), so path/body evidence is dropped.
    catch_all_status: int | None = None
    catch_all_text = ""
    dummy = await probe.get(base + "/kamkatz-probe-nonexistent-page-9f3c1a")
    if dummy is not None and dummy.status_code == 200:
        catch_all_status = dummy.status_code
        catch_all_text = _text(dummy)
        dummy_hash = hashlib.sha256(catch_all_text.encode("utf-8", "replace")).hexdigest()
        if any(hashlib.sha256(b.encode("utf-8", "replace")).hexdigest() == dummy_hash for b in ev.bodies):
            # the page we fetched from a "real" URL is byte-identical to the page
            # served for a URL that cannot exist - it carries no vendor signal.
            ev.catch_all = True
            ev.catch_all_bodies.add(dummy_hash)
            extra["http_catch_all"] = True
    seen: set[str] = set()
    for rule in rules:
        if rule.value in seen or rule.value in ev.paths:
            continue
        seen.add(rule.value)
        r = await probe.get(base + rule.value)
        if r is None:
            continue
        text = _text(r)
        if catch_all_status is not None and r.status_code == catch_all_status and text == catch_all_text:
            ev.catch_all = True
            ev.catch_all_bodies.add(hashlib.sha256(text.encode("utf-8", "replace")).hexdigest())
            extra["http_catch_all"] = True
            continue
        ev.paths[rule.value] = (r.status_code, text[:4000])
        ev.add_response(r)


def _text(resp: object) -> str:
    try:
        return resp.text[:_MAX_BODY]  # type: ignore[attr-defined]
    except Exception:
        try:
            return resp.content[:_MAX_BODY].decode("utf-8", "replace")  # type: ignore[attr-defined]
        except Exception:
            return ""


async def fingerprint(
    device: Device,
    probe: HttpProbe,
    cfg: NetConfig,
    *,
    deep: bool = True,
    policy: ScopePolicy | None = None,
) -> Device:
    """Fill in vendor / model / firmware / device_type on a scanned Device."""
    from .onvif import onvif_device_info
    from .rtsp import rtsp_options

    ev = Evidence()
    ev.ports = set(device.open_ports)

    for svc in device.web_services():
        try:
            await _collect_http(device, svc, probe, ev, deep, policy=policy)
        except Exception as exc:  # a single port must not kill the host
            device.errors.append(f"fingerprint {svc.port}: {type(exc).__name__}: {exc}")

    for svc in device.services:
        if svc.name == "rtsp":
            ev.rtsp = svc.banner or await rtsp_options(device.host, svc.port, cfg)

    if any(s.name in ("http", "https") for s in device.services):
        ev.onvif = await onvif_device_info(device, probe, cfg)

    vendor, score, reasons, stacks = ev.score()
    db = kb.vendor_db()
    if score >= db.min_score:
        device.vendor = vendor
        device.vendor_confidence = score
        device.fingerprint_reasons = reasons[:12]
    elif vendor:
        device.fingerprint_reasons = [f"weak match {vendor} ({score:.2f})", *reasons[:6]]
    if stacks:
        device.fingerprint_reasons.extend(f"stack={s}" for s in stacks)
    info = ev.extract_model_info()
    device.model = device.model or info.get("model", "")
    device.firmware = device.firmware or info.get("firmware", "")
    device.serial = device.serial or info.get("serial", "")
    device.device_type = ev.guess_device_type()
    # stash evidence so the checks stage does not re-fetch everything
    _EVIDENCE[device.host] = ev
    return device


#: evidence cache, keyed by host, so the checks stage can reuse fingerprint responses
_EVIDENCE: dict[str, Evidence] = {}


def evidence_for(host: str) -> Evidence | None:
    return _EVIDENCE.get(host)


def stacks_for(host: str) -> list[str]:
    ev = _EVIDENCE.get(host)
    if not ev:
        return []
    return [s.name for s in kb.vendor_db().stacks if s.value.lower() in ev.server.lower()]


#: model-number families that give the device class away
_MODEL_HINTS: tuple[tuple[str, str], ...] = (
    ("ds-2cd", "camera"),
    ("ds-2de", "camera"),
    ("ipc", "camera"),
    ("ipcam", "camera"),
    ("cam", "camera"),
    ("snc-", "camera"),
    ("axis", "camera"),
    ("fd", "camera"),
    ("ds-7", "nvr"),
    ("ds-8", "nvr"),
    ("nvr", "nvr"),
    ("nvms", "nvr"),
    ("nvt", "nvr"),
    ("dvr", "dvr"),
    ("xvr", "dvr"),
    ("hvr", "dvr"),
)


def refine_device_type(device: Device) -> None:
    """Second pass once checks have filled in the model, which is often more telling
    than anything the login page said."""
    if device.device_type not in ("", "unknown"):
        return
    haystack = f"{device.model} {device.firmware} {device.serial}".lower()
    for needle, dtype in _MODEL_HINTS:
        if needle in haystack:
            device.device_type = dtype
            return
    if {34567, 37777, 8899} & set(device.open_ports):
        device.device_type = "dvr"
