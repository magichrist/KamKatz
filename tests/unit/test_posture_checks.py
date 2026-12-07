"""Unit tests for the Phase 7b posture checks.

Every probe is faked in memory: no socket is opened and no real device is touched.
The fake probe records every request so the read-only guarantees can be asserted.
"""

from __future__ import annotations

import asyncio

import pytest

from kamkatz.checks import base as checks_base
from kamkatz.checks.posture import (
    check_api_authorization,
    check_auth_posture,
    check_camera_functions,
    check_media_access,
    check_storage_recording_events,
    check_tls_posture,
)
from kamkatz.core.engine import POSTURE_CHECK_IDS, Engine, ScanOptions
from kamkatz.core.models import (
    Device,
    Service,
    Severity,
    StreamEndpoint,
)
from kamkatz.core.net import NetConfig
from kamkatz.core.runmeta import prepare

HOST = "10.0.0.5"
HTTP = f"http://{HOST}:80"
HTTPS = f"https://{HOST}:443"
_JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 2048


class _Resp:
    def __init__(
        self,
        status_code: int = 200,
        headers: dict[str, str] | None = None,
        text: str = "",
        content: bytes | None = None,
    ) -> None:
        self.status_code = status_code
        self.headers = dict(headers or {})
        self.text = text
        self.content = content if content is not None else text.encode()

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "")


class _Probe:
    """Minimal HttpProbe double: URL -> response, recording every call."""

    def __init__(self, replies: dict[str, _Resp] | None = None) -> None:
        self.replies = replies or {}
        self.calls: list[tuple[str, str, dict]] = []

    async def get(self, url: str, **kwargs: object) -> _Resp | None:
        self.calls.append(("GET", url, dict(kwargs)))
        return self.replies.get(url)

    async def post(self, url: str, **kwargs: object) -> _Resp | None:
        self.calls.append(("POST", url, dict(kwargs)))
        return self.replies.get(url)

    @property
    def urls(self) -> list[str]:
        return [url for _, url, _ in self.calls]


def _device(
    *,
    port: int = 80,
    tls: bool = False,
    extra: dict | None = None,
    streams: list[StreamEndpoint] | None = None,
) -> Device:
    service = Service(
        port=port,
        name="https" if tls else "http",
        tls=tls,
        http_status=200,
        extra=dict(extra or {}),
    )
    device = Device(host=HOST, vendor="Hikvision", services=[service])
    device.streams = list(streams or [])
    return device


def _titles(findings: list) -> list[str]:
    return [f.title for f in findings]


def _by_title(findings: list, needle: str):
    hits = [f for f in findings if needle.lower() in f.title.lower()]
    assert hits, f"no finding matching {needle!r}; got {_titles(findings)}"
    return hits[0]


# ------------------------------------------------------------------ auth posture
@pytest.mark.asyncio
async def test_auth_posture_flags_anonymous_management_endpoint() -> None:
    probe = _Probe(
        {
            HTTP + "/": _Resp(text="<html><title>IP Camera</title>welcome</html>"),
            HTTP + "/ISAPI/System/deviceInfo": _Resp(
                text="<DeviceInfo><deviceName>cam</deviceName></DeviceInfo>"
            ),
        }
    )
    findings = await check_auth_posture(_device(), probe)
    finding = _by_title(findings, "Management endpoint served without authentication")
    assert finding.severity is Severity.HIGH          # a non-root management path leaked
    assert finding.confidence.value == "confirmed"
    assert "/ISAPI/System/deviceInfo" in finding.extra["anonymous_paths"]
    assert finding.extra["check_id"] == "posture_auth"
    assert finding.extra["check_version"]


@pytest.mark.asyncio
async def test_auth_posture_recognizes_challenge_and_basic_over_http() -> None:
    challenge = {"www-authenticate": 'Basic realm="cam"'}
    probe = _Probe(
        {
            HTTP + "/": _Resp(401, challenge),
            HTTP + "/ISAPI/System/deviceInfo": _Resp(401, challenge),
        }
    )
    findings = await check_auth_posture(_device(), probe)
    assert not [f for f in findings if "without authentication" in f.title.lower()]
    basic = _by_title(findings, "HTTP Basic authentication over cleartext")
    assert basic.severity is Severity.MEDIUM


@pytest.mark.asyncio
async def test_auth_posture_digest_over_https_is_not_basic_over_cleartext() -> None:
    challenge = {"www-authenticate": 'Digest realm="cam", nonce="x"'}
    probe = _Probe(
        {
            HTTPS + "/": _Resp(401, challenge),
            HTTPS + "/ISAPI/System/deviceInfo": _Resp(401, challenge),
        }
    )
    findings = await check_auth_posture(_device(port=443, tls=True), probe)
    assert not [f for f in findings if "cleartext" in f.title.lower()]


@pytest.mark.asyncio
async def test_auth_posture_flags_inconsistent_access_control() -> None:
    probe = _Probe(
        {
            HTTP + "/": _Resp(text='<form><input type="password" name="p"></form>'),
            HTTP + "/ISAPI/System/deviceInfo": _Resp(
                text="<DeviceInfo><deviceName>cam</deviceName></DeviceInfo>"
            ),
        }
    )
    findings = await check_auth_posture(_device(), probe)
    inconsistent = _by_title(findings, "Inconsistent authentication")
    assert inconsistent.severity is Severity.MEDIUM
    assert "access-control-consistency" in inconsistent.tags


@pytest.mark.asyncio
async def test_auth_posture_flags_multiple_realms() -> None:
    probe = _Probe(
        {
            HTTP + "/": _Resp(401, {"www-authenticate": 'Basic realm="alpha"'}),
            HTTP + "/ISAPI/System/deviceInfo": _Resp(
                401, {"www-authenticate": 'Basic realm="beta"'}
            ),
        }
    )
    findings = await check_auth_posture(_device(), probe)
    realms = _by_title(findings, "Multiple authentication realms")
    assert realms.severity is Severity.INFO
    assert "role-boundary" in realms.tags


@pytest.mark.asyncio
async def test_auth_posture_ignores_unreachable_endpoints() -> None:
    findings = await check_auth_posture(_device(), _Probe({}))
    assert findings == []


# ----------------------------------------------------------------- media access
@pytest.mark.asyncio
async def test_media_access_reports_anonymous_discovered_stream() -> None:
    device = _device(
        streams=[
            StreamEndpoint(
                url="rtsp://10.0.0.5:554/Streaming/Channels/101?auth=secret",
                protocol="rtsp",
                authenticated=False,
                verified=True,
            )
        ]
    )
    findings = await check_media_access(device, _Probe({}))
    finding = _by_title(findings, "Media stream reachable without authentication")
    assert finding.severity is Severity.HIGH
    assert finding.port == 554
    assert "auth=secret" not in finding.matched_at       # query strings are redacted
    assert finding.matched_at.endswith("/Streaming/Channels/101")
    assert finding.extra["protocols"] == ["rtsp"]


@pytest.mark.asyncio
async def test_media_access_ignores_unverified_stream_suggestion() -> None:
    device = _device(
        streams=[
            StreamEndpoint(url="rtsp://10.0.0.5:554/live", protocol="rtsp", verified=False)
        ]
    )
    assert await check_media_access(device, _Probe({})) == []


@pytest.mark.asyncio
async def test_media_access_confirms_hls_playlist() -> None:
    probe = _Probe(
        {
            HTTP + "/hls/stream.m3u8": _Resp(
                headers={"content-type": "application/vnd.apple.mpegurl"},
                text="#EXTM3U\n#EXT-X-VERSION:3\n",
            )
        }
    )
    findings = await check_media_access(_device(), probe)
    finding = _by_title(findings, "Media endpoint served without authentication")
    assert finding.severity is Severity.HIGH
    assert "/hls/stream.m3u8" in finding.extra["anonymous_endpoints"]


@pytest.mark.asyncio
async def test_media_access_confirms_anonymous_snapshot() -> None:
    probe = _Probe(
        {HTTP + "/snapshot.jpg": _Resp(headers={"content-type": "image/jpeg"}, content=_JPEG)}
    )
    findings = await check_media_access(_device(), probe)
    assert _by_title(findings, "Media endpoint served without authentication")


@pytest.mark.asyncio
async def test_media_access_flags_profile_permission_separation() -> None:
    probe = _Probe(
        {
            HTTP + "/hls/stream.m3u8": _Resp(
                headers={"content-type": "application/vnd.apple.mpegurl"}, text="#EXTM3U\n"
            ),
            HTTP + "/snapshot.jpg": _Resp(401),
        }
    )
    findings = await check_media_access(_device(), probe)
    inconsistent = _by_title(findings, "Inconsistent media authorization")
    assert inconsistent.severity is Severity.MEDIUM


@pytest.mark.asyncio
async def test_media_access_ignores_error_page_rendered_as_200() -> None:
    probe = _Probe(
        {
            HTTP + "/snapshot.jpg": _Resp(
                headers={"content-type": "text/html"}, text="<html>camera error</html>"
            )
        }
    )
    assert await check_media_access(_device(), probe) == []


# -------------------------------------------------------------------- TLS posture
_GOOD_HEADERS = {
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "content-security-policy": "default-src 'self'",
}


def _tls_service(**tls: object) -> Device:
    return _device(port=443, tls=True, extra={"tls": dict(tls)})


@pytest.mark.asyncio
async def test_tls_posture_flags_legacy_protocol_weak_cipher_and_self_signed() -> None:
    device = _tls_service(
        protocol="TLSv1.0",
        cipher="RC4-SHA",
        cert_self_signed="True",
        cert_not_after="Jan  1 00:00:00 2035 GMT",
        cert_subject="commonName=10.0.0.5",
    )
    probe = _Probe({HTTPS + "/": _Resp(headers=_GOOD_HEADERS)})
    findings = await check_tls_posture(device, probe)
    assert _by_title(findings, "Legacy TLS protocol").severity is Severity.MEDIUM
    assert _by_title(findings, "Weak TLS cipher").severity is Severity.MEDIUM
    assert _by_title(findings, "Self-signed TLS certificate").severity is Severity.LOW


@pytest.mark.asyncio
async def test_tls_posture_flags_expired_certificate() -> None:
    device = _tls_service(
        protocol="TLSv1.2",
        cipher="ECDHE-RSA-AES256-GCM-SHA384",
        cert_self_signed="False",
        cert_not_after="Jan  1 00:00:00 2020 GMT",
        cert_subject="commonName=10.0.0.5",
    )
    findings = await check_tls_posture(device, _Probe({HTTPS + "/": _Resp(headers=_GOOD_HEADERS)}))
    expired = _by_title(findings, "TLS certificate expired")
    assert expired.severity is Severity.MEDIUM


@pytest.mark.asyncio
async def test_tls_posture_flags_certificate_name_mismatch() -> None:
    device = _tls_service(
        protocol="TLSv1.2",
        cipher="ECDHE-RSA-AES256-GCM-SHA384",
        cert_self_signed="False",
        cert_not_after="Jan  1 00:00:00 2035 GMT",
        cert_subject="commonName=cam.local",
    )
    findings = await check_tls_posture(device, _Probe({HTTPS + "/": _Resp(headers=_GOOD_HEADERS)}))
    mismatch = _by_title(findings, "certificate name does not match")
    assert mismatch.severity is Severity.LOW


@pytest.mark.asyncio
async def test_tls_posture_flags_cleartext_management() -> None:
    probe = _Probe({HTTP + "/": _Resp(headers=_GOOD_HEADERS)})
    findings = await check_tls_posture(_device(), probe)
    clear = _by_title(findings, "cleartext HTTP")
    assert clear.severity is Severity.LOW
    assert clear.confidence.value == "confirmed"


@pytest.mark.asyncio
async def test_tls_posture_flags_missing_headers_and_insecure_cookie() -> None:
    device = _tls_service(
        protocol="TLSv1.2",
        cipher="ECDHE-RSA-AES256-GCM-SHA384",
        cert_self_signed="False",
        cert_not_after="Jan  1 00:00:00 2035 GMT",
        cert_subject="commonName=10.0.0.5",
    )
    probe = _Probe({HTTPS + "/": _Resp(headers={"set-cookie": "sid=abc; Path=/"})})
    findings = await check_tls_posture(device, probe)
    headers = _by_title(findings, "HTTP security headers missing")
    assert {"x-content-type-options", "x-frame-options", "content-security-policy"} <= set(
        headers.evidence.lower().replace("missing: ", "").split(", ")
    )
    cookie = _by_title(findings, "Session cookie missing security attributes")
    assert "missing HttpOnly" in cookie.evidence
    assert "missing Secure" in cookie.evidence


@pytest.mark.asyncio
async def test_tls_posture_clean_https_service_has_no_findings() -> None:
    device = _tls_service(
        protocol="TLSv1.2",
        cipher="ECDHE-RSA-AES256-GCM-SHA384",
        cert_self_signed="False",
        cert_not_after="Jan  1 00:00:00 2035 GMT",
        cert_subject="commonName=10.0.0.5",
    )
    probe = _Probe(
        {
            HTTPS + "/": _Resp(
                headers={
                    **_GOOD_HEADERS,
                    "set-cookie": "sid=abc; Secure; HttpOnly; SameSite=Strict",
                }
            )
        }
    )
    assert await check_tls_posture(device, probe) == []


# -------------------------------------------------------------- API authorization
@pytest.mark.asyncio
async def test_api_authorization_flags_anonymous_device_info() -> None:
    probe = _Probe({HTTP + "/api/v1/device/info": _Resp(text='{"model": "DS-2CD"}')})
    findings = await check_api_authorization(_device(), probe)
    finding = _by_title(findings, "API endpoint returned device data")
    assert finding.severity is Severity.HIGH
    assert finding.extra["anonymous_api_paths"] == ["/api/v1/device/info"]


@pytest.mark.asyncio
async def test_api_authorization_flags_role_boundary_read() -> None:
    probe = _Probe(
        {
            HTTP + "/ISAPI/Security/users": _Resp(
                text="<UserList><userName>admin</userName></UserList>"
            )
        }
    )
    findings = await check_api_authorization(_device(), probe)
    finding = _by_title(findings, "User and role configuration")
    assert finding.severity is Severity.CRITICAL
    assert "role-boundary" in finding.tags


@pytest.mark.asyncio
async def test_api_authorization_flags_anonymous_onvif() -> None:
    probe = _Probe(
        {
            HTTP + "/onvif/device_service": _Resp(
                text=(
                    "<GetDeviceInformationResponse>"
                    "<Manufacturer>Hikvision</Manufacturer>"
                    "</GetDeviceInformationResponse>"
                )
            )
        }
    )
    findings = await check_api_authorization(_device(), probe)
    onvif = _by_title(findings, "ONVIF device information served without WS-Security")
    assert onvif.source == "onvif-anonymous"
    assert onvif.severity is Severity.MEDIUM
    assert ("POST", HTTP + "/onvif/device_service") in [(m, u) for m, u, _ in probe.calls]


@pytest.mark.asyncio
async def test_api_authorization_no_onvif_finding_when_challenged() -> None:
    probe = _Probe({HTTP + "/onvif/device_service": _Resp(401)})
    findings = await check_api_authorization(_device(), probe)
    assert not [f for f in findings if f.source == "onvif-anonymous"]


@pytest.mark.asyncio
async def test_api_authorization_snmp_default_community_exposed() -> None:
    device = _device()
    device.extra["snmp_inventory"] = [{"sys_descr": "camera"}]
    findings = await check_api_authorization(device, _Probe({}), snmp_communities=["public"])
    snmp = _by_title(findings, "SNMP inventory readable")
    assert snmp.severity is Severity.MEDIUM
    assert snmp.extra["community_is_default"] is True
    assert "public" not in snmp.evidence          # the community itself is never echoed


@pytest.mark.asyncio
async def test_api_authorization_snmp_non_default_community_not_flagged() -> None:
    device = _device()
    device.extra["snmp_inventory"] = [{"sys_descr": "camera"}]
    findings = await check_api_authorization(device, _Probe({}), snmp_communities=["s3cret"])
    assert not [f for f in findings if "SNMP" in f.title]


@pytest.mark.asyncio
async def test_api_authorization_all_clear() -> None:
    assert await check_api_authorization(_device(), _Probe({})) == []


# ------------------------------------------------- storage, recording and events
@pytest.mark.asyncio
async def test_storage_events_flags_recording_metadata() -> None:
    probe = _Probe(
        {
            HTTP + "/ISAPI/ContentMgmt/record/tracks": _Resp(
                text="<trackList><track>1</track></trackList>"
            )
        }
    )
    findings = await check_storage_recording_events(_device(), probe)
    finding = _by_title(findings, "Recording and replay metadata exposed")
    assert finding.severity is Severity.MEDIUM
    assert finding.extra["footage_accessed"] is False
    assert "no footage was downloaded" in finding.evidence


@pytest.mark.asyncio
async def test_storage_events_flags_event_notification_config() -> None:
    probe = _Probe(
        {
            HTTP + "/ISAPI/Event/notification/httpHosts": _Resp(
                text="<httpHostList><httpHost>1</httpHost></httpHostList>"
            )
        }
    )
    findings = await check_storage_recording_events(_device(), probe)
    finding = _by_title(findings, "Event notification configuration exposed")
    assert finding.severity is Severity.HIGH


@pytest.mark.asyncio
async def test_storage_events_flags_storage_configuration() -> None:
    probe = _Probe(
        {HTTP + "/ISAPI/System/HardDisk": _Resp(text="<hddList><hdd>1</hdd></hddList>")}
    )
    findings = await check_storage_recording_events(_device(), probe)
    assert _by_title(findings, "Storage configuration exposed").severity is Severity.MEDIUM


@pytest.mark.asyncio
async def test_storage_events_never_touches_footage_or_subscriptions() -> None:
    probe = _Probe({})
    await check_storage_recording_events(_device(), probe)
    assert probe.calls, "the check should have probed something"
    forbidden = ("alertStream", "playback", "download", "export", "delete", "subscribe")
    for method, url, _ in probe.calls:
        assert method == "GET"
        assert not any(token.lower() in url.lower() for token in forbidden), url


# ------------------------------------------------------------ camera functions
@pytest.mark.asyncio
async def test_camera_functions_flags_media_profiles() -> None:
    probe = _Probe(
        {
            HTTP + "/ISAPI/Streaming/channels": _Resp(
                text="<StreamingChannelList><StreamingChannel>1</StreamingChannel></StreamingChannelList>"
            )
        }
    )
    findings = await check_camera_functions(_device(), probe)
    assert _by_title(findings, "Media profile configuration").severity is Severity.MEDIUM


@pytest.mark.asyncio
async def test_camera_functions_ptz_read_is_config_only() -> None:
    probe = _Probe({HTTP + "/ISAPI/PTZCtrl/channels": _Resp(text="<PTZList><PTZ>1</PTZ></PTZList>")})
    findings = await check_camera_functions(_device(), probe)
    ptz = _by_title(findings, "PTZ configuration readable")
    assert ptz.extra["ptz_moved"] is False
    assert "PTZ head was not moved" in ptz.evidence
    for _, url, _ in probe.calls:
        assert "move" not in url.lower()
        assert "start" not in url.lower()
        assert "ptz.cgi" not in url.lower()


@pytest.mark.asyncio
async def test_camera_functions_flags_audio_and_io_reads() -> None:
    probe = _Probe(
        {
            HTTP + "/ISAPI/System/Audio/channels": _Resp(
                text="<AudioChannelList><AudioChannel>1</AudioChannel></AudioChannelList>"
            ),
            HTTP + "/ISAPI/System/IO": _Resp(text="<IOList><IO>1</IO></IOList>"),
        }
    )
    findings = await check_camera_functions(_device(), probe)
    audio = _by_title(findings, "Audio configuration readable")
    assert audio.extra["audio_captured"] is False
    io = _by_title(findings, "I/O control configuration readable")
    assert io.extra["io_toggled"] is False


@pytest.mark.asyncio
async def test_camera_functions_flags_cloud_p2p_configuration() -> None:
    probe = _Probe({HTTP + "/api/p2p": _Resp(text="EZVIZ p2p enabled")})
    findings = await check_camera_functions(_device(), probe)
    cloud = _by_title(findings, "Cloud/P2P configuration readable")
    assert cloud.severity is Severity.MEDIUM
    assert {"ezviz", "p2p"} <= set(cloud.extra["cloud_services"])


@pytest.mark.asyncio
async def test_camera_functions_issues_only_get_requests() -> None:
    probe = _Probe({})
    await check_camera_functions(_device(), probe)
    assert probe.calls
    assert {method for method, _, _ in probe.calls} == {"GET"}


# ------------------------------------------------------------------ registration
def test_posture_checks_are_registered_with_descriptions() -> None:
    checks_base.load_all()
    for check_id in POSTURE_CHECK_IDS:
        assert check_id in checks_base.REGISTRY
        assert checks_base.DESCRIPTIONS[check_id]


# ------------------------------------------------------------------ engine wiring
def _scan(mock_camera, tmp_path, **overrides):
    options = ScanOptions(
        ports=[mock_camera.port],
        run_templates=False,
        run_screenshots=False,
        outdir=tmp_path,
        cred_delay=0.0,
        **overrides,
    )
    meta, _ = prepare(["127.0.0.1"], label="P7B")
    engine = Engine(NetConfig(timeout=3.0, connect_timeout=1.0), options, meta)
    return asyncio.run(engine.run(["127.0.0.1"]))


def _sources(result) -> set[str]:
    return {f.source for f in result.findings}


def test_posture_checks_run_in_the_check_stage(mock_camera, tmp_path) -> None:
    result = _scan(mock_camera, tmp_path)
    assert "posture_auth" in _sources(result)


def test_posture_checks_respect_only(mock_camera, tmp_path) -> None:
    result = _scan(mock_camera, tmp_path, only=["posture_auth"])
    sources = _sources(result)
    assert "posture_auth" in sources
    assert "posture_media" not in sources
    assert "stack_banner_review" not in sources


def test_posture_checks_respect_skip(mock_camera, tmp_path) -> None:
    result = _scan(mock_camera, tmp_path, skip=["posture_auth"])
    assert "posture_auth" not in _sources(result)
