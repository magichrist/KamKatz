"""Unit tests for the Dahua HTTP API adapter.

Canned CGI responses are served by a fake fetcher; the digest math is checked
against the RFC 2617 example vector.
"""

from __future__ import annotations

import asyncio
import re
from urllib.parse import urlsplit

import pytest

from kamkatz.recon.adapters.base import (
    AdapterCredentials,
    AdapterHttpResponse,
    AdapterTarget,
    AuthScheme,
)
from kamkatz.recon.adapters.dahua import (
    DEFAULT_CONFIG_NAMES,
    FUTURE_PROTOCOLS,
    MAGICBOX_DEVICE_TYPE,
    MAGICBOX_SYSTEM_INFO,
    READ_ONLY_CONFIG_NAMES,
    RELATED_BRANDS,
    DahuaAdapter,
    DigestChallenge,
    config_url,
    digest_authorization,
    fingerprint_response,
    parse_device_type,
    parse_digest_challenge,
    parse_kv_lines,
    parse_system_info,
    ptz_url,
)

SYSTEM_INFO_TEXT = """appAutoStart=true
deviceType=IPC-HDW2831T-AS-S2
hardwareVersion=1.00
processor=S3LM
serialNumber=ABC123456789
updateSerial=IPC-HDW2831T-AS-S2
updateSerialCloudUpgrade=IPC-HDW2831T-AS-S2:01:02:03:04:05:06:0A0B0C
version=2.800.0000000.0.R
"""

DEVICE_TYPE_TEXT = "type=IPC-HDW2831T-AS-S2\n"

CONFIG_GENERAL_TEXT = """table.General.LocalNo=1
table.General.MachineName=FrontDoor
table.General.VideoStandard=PAL
"""

CONFIG_AVSERVER_TEXT = """table.AVServer.MaxConn=120
table.AVServer.Password=should-not-leak
"""

PTZ_STATUS_TEXT = """PostInterval=0
status=Idle
"""

DIGEST_CHALLENGE = (
    'Digest realm="Login to IPC-HDW2831T-AS-S2", qop="auth", '
    'nonce="4f1c2d3e4b5a6978", opaque="0123456789abcdef", algorithm=MD5'
)


class FakeFetcher:
    """Canned per-URL responses with a record of every request."""

    def __init__(self, routes: dict[str, list[AdapterHttpResponse]]):
        self.routes = {key: list(value) for key, value in routes.items()}
        self.calls: list[dict[str, object]] = []

    async def __call__(
        self,
        url: str,
        *,
        credentials: AdapterCredentials | None = None,
        auth: AuthScheme = AuthScheme.NONE,
        headers: dict[str, str] | None = None,
    ) -> AdapterHttpResponse | None:
        self.calls.append({"url": url, "auth": auth, "credentials": credentials})
        parts = urlsplit(url)
        queue = (
            self.routes.get(url)
            or self.routes.get(parts.path + (f"?{parts.query}" if parts.query else ""))
            or self.routes.get(parts.path)
        )
        if not queue:
            return None
        return queue.pop(0) if len(queue) > 1 else queue[0]

    def requested_urls(self) -> list[str]:
        return [str(call["url"]) for call in self.calls]


def _response(status: int, body: str = "", headers: dict[str, str] | None = None):
    return AdapterHttpResponse(status_code=status, headers=headers or {}, body=body)


def _challenge() -> AdapterHttpResponse:
    return _response(401, "", {"WWW-Authenticate": DIGEST_CHALLENGE})


# ------------------------------------------------------------------ parsing

def test_parse_kv_lines_values_may_contain_equals() -> None:
    parsed = parse_kv_lines("a=1\nb=x=y\nbroken\n=c\nkey with space=z\n")
    assert parsed["a"] == "1"
    assert parsed["b"] == "x=y"
    assert "broken" not in parsed
    assert "key with space" not in parsed


def test_parse_system_info_identity_fields() -> None:
    info = parse_system_info(SYSTEM_INFO_TEXT)
    assert info.model == "IPC-HDW2831T-AS-S2"
    assert info.firmware == "2.800.0000000.0.R"
    assert info.serial == "ABC123456789"
    assert info.hardware_version == "1.00"
    assert info.processor == "S3LM"
    assert info.raw["appAutoStart"] == "true"


def test_parse_device_type_accepts_key_value_or_bare_text() -> None:
    assert parse_device_type(DEVICE_TYPE_TEXT) == "IPC-HDW2831T-AS-S2"
    assert parse_device_type("NVR5216-16P-4KS2\n") == "NVR5216-16P-4KS2"
    assert parse_device_type("") == ""


# ------------------------------------------------------------------ URL builders / allow-lists

def test_config_url_only_allow_lists_read_only_sections() -> None:
    for name in READ_ONLY_CONFIG_NAMES:
        assert f"name={name}" in config_url(name)
    for name in ("Network", "User", "Account", "System", "DNS"):
        with pytest.raises(ValueError):
            config_url(name)


def test_ptz_url_rejects_state_changing_actions() -> None:
    assert "action=getStatus" in ptz_url("getStatus", channel=1)
    for action in ("move", "start", "gotoPreset", "setPreset", "reset"):
        with pytest.raises(ValueError):
            ptz_url(action)


# ------------------------------------------------------------------ digest

def test_parse_digest_challenge() -> None:
    challenge = parse_digest_challenge(DIGEST_CHALLENGE)
    assert challenge is not None
    assert challenge.realm == "Login to IPC-HDW2831T-AS-S2"
    assert challenge.nonce == "4f1c2d3e4b5a6978"
    assert challenge.qop == ("auth",)
    assert challenge.opaque == "0123456789abcdef"
    assert challenge.algorithm == "MD5"
    public = challenge.to_public_dict()
    assert public["nonce_present"] is True
    assert "4f1c2d3e4b5a6978" not in str(public)


def test_parse_digest_challenge_after_basic_segment() -> None:
    header = 'Basic realm="Cam", Digest realm="Login to IPC", nonce="abc", qop="auth"'
    challenge = parse_digest_challenge(header)
    assert challenge is not None
    assert challenge.realm == "Login to IPC"
    assert challenge.nonce == "abc"


def test_parse_digest_challenge_negative() -> None:
    assert parse_digest_challenge("") is None
    assert parse_digest_challenge('Basic realm="Cam"') is None
    assert parse_digest_challenge("Digest realm=\"only realm\"") is None


def test_digest_authorization_matches_rfc2617_vector() -> None:
    challenge = DigestChallenge(
        realm="testrealm@host.com",
        nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093",
        qop=("auth",),
        opaque="5ccc069c403ebaf9f0171e9517f40e41",
    )
    header = digest_authorization(
        challenge,
        AdapterCredentials("Mufasa", "Circle Of Life"),
        method="GET",
        uri="/dir/index.html",
        nc=1,
        cnonce="0a4f113b",
    )
    assert header.startswith("Digest ")
    match = re.search(r'response="([0-9a-f]{32})"', header)
    assert match is not None
    assert match.group(1) == "6629fae49393a05397450978507c4ef1"
    assert 'uri="/dir/index.html"' in header
    assert "qop=auth" in header
    assert "nc=00000001" in header
    assert 'cnonce="0a4f113b"' in header
    assert 'opaque="5ccc069c403ebaf9f0171e9517f40e41"' in header


def test_digest_authorization_without_qop() -> None:
    challenge = DigestChallenge(realm="r", nonce="n")
    header = digest_authorization(
        challenge, AdapterCredentials("u", "p"), method="GET", uri="/", cnonce="c"
    )
    assert "qop=" not in header
    assert "nc=" not in header


# ------------------------------------------------------------------ fingerprint

def test_fingerprint_rpc2_and_realm() -> None:
    fp = fingerprint_response("/RPC2", {"WWW-Authenticate": DIGEST_CHALLENGE}, "")
    assert fp.matched is True
    assert fp.confidence >= 0.5
    assert any("RPC2" in reason for reason in fp.reasons)
    assert any("Login to" in reason for reason in fp.reasons)


def test_fingerprint_magicbox_schema() -> None:
    fp = fingerprint_response(MAGICBOX_SYSTEM_INFO, {}, SYSTEM_INFO_TEXT)
    assert fp.matched is True
    assert any("magicBox" in reason for reason in fp.reasons)


def test_fingerprint_negative_for_generic_404() -> None:
    fp = fingerprint_response("/missing", {"Server": "nginx"}, "<html>404</html>")
    assert fp.matched is False


# ------------------------------------------------------------------ contract

def test_contract_declares_dahua_surfaces() -> None:
    contract = DahuaAdapter.contract()
    assert contract["protocol_id"] == "dahua_http_api"
    assert contract["schema_version"] == 1
    assert contract["intrusive_enabled"] is False
    assert "ptz_move" in contract["intrusive_operations"]
    assert "get_system_info" in contract["safe_read_only_operations"]
    assert contract["fixtures"]


def test_contract_brand_notes_are_honest() -> None:
    contract = DahuaAdapter.contract()
    notes = " ".join(contract["notes"])
    assert "Imou" in notes
    assert "not proof of protocol equivalence" in notes
    assert "Amcrest" in notes and "model-specific" in notes
    assert "DHIP/NetSDK" in notes
    # Imou is not a protocol-equivalent vendor alias
    assert contract["vendors"] == ["Dahua"]
    assert "Imou" in RELATED_BRANDS
    assert "dhip" in FUTURE_PROTOCOLS and "netsdk" in FUTURE_PROTOCOLS


# ------------------------------------------------------------------ inspection

def _inspect(routes, credentials=None, **kwargs):
    fetcher = FakeFetcher(routes)
    adapter = DahuaAdapter(fetch=fetcher)
    result = asyncio.run(
        adapter.inspect(AdapterTarget("10.0.0.20", 80, "http"), credentials, **kwargs)
    )
    return result, fetcher


def test_inspect_without_fetcher_records_an_error() -> None:
    result = asyncio.run(
        DahuaAdapter().inspect(AdapterTarget("10.0.0.20", 80, "http"))
    )
    assert result.errors
    assert result.reachable is False


def test_inspect_digest_challenge_without_credentials() -> None:
    result, fetcher = _inspect({MAGICBOX_SYSTEM_INFO: [_challenge()]})
    assert result.reachable is True
    assert result.auth_state == "required-not-supplied"
    assert result.evidence["digest_challenge"]["realm"].startswith("Login to")
    assert result.evidence["auth_challenge"]["schemes"] == ["digest"]
    assert fetcher.requested_urls()[0].endswith(MAGICBOX_SYSTEM_INFO)


def test_inspect_with_credentials_uses_digest_and_parses() -> None:
    routes = {
        MAGICBOX_SYSTEM_INFO: [_challenge(), _response(200, SYSTEM_INFO_TEXT)],
        MAGICBOX_DEVICE_TYPE: [_response(200, DEVICE_TYPE_TEXT)],
        "/cgi-bin/configManager.cgi?action=getConfig&name=General": [
            _response(200, CONFIG_GENERAL_TEXT)
        ],
        "/cgi-bin/configManager.cgi?action=getConfig&name=Machine": [
            _response(200, "table.Machine.Model=IPC-HDW2831T-AS-S2\n")
        ],
        "/cgi-bin/configManager.cgi?action=getConfig&name=AVServer": [
            _response(200, CONFIG_AVSERVER_TEXT)
        ],
        "/cgi-bin/ptz.cgi?action=getStatus&channel=1": [
            _response(200, PTZ_STATUS_TEXT)
        ],
    }
    result, fetcher = _inspect(routes, AdapterCredentials("admin", "secret"))
    assert result.authenticated is True
    assert result.auth_state == "digest"
    assert result.model == "IPC-HDW2831T-AS-S2"
    assert result.firmware == "2.800.0000000.0.R"
    assert result.evidence["ptz_status"]["status"] == "Idle"
    assert result.capabilities["ptz"]["present"] is True
    # the credential retry went out with Digest, not Basic
    retries = [call for call in fetcher.calls if call["credentials"] is not None]
    assert retries and retries[0]["auth"] is AuthScheme.DIGEST
    # secret config values are redacted in evidence
    assert result.evidence["configs"]["AVServer"]["table.AVServer.Password"] == "***"


def test_inspect_only_reads_allow_listed_configs_and_ptz_status() -> None:
    routes = {MAGICBOX_SYSTEM_INFO: [_challenge()]}
    result, fetcher = _inspect(routes, config_names=("General", "User"))
    urls = fetcher.requested_urls()
    assert any("name=General" in url for url in urls)
    assert not any("name=User" in url for url in urls)
    assert any("not read-only-allow-listed" in error for error in result.errors)
    for url in urls:
        assert "action=move" not in url
        assert "action=start" not in url
        assert "action=set" not in url


def test_inspect_default_config_sections() -> None:
    routes = {MAGICBOX_SYSTEM_INFO: [_challenge()]}
    _result, fetcher = _inspect(routes)
    urls = " ".join(fetcher.requested_urls())
    for name in DEFAULT_CONFIG_NAMES:
        assert f"name={name}" in urls


def test_inspect_anonymous_system_info_is_reported_as_exposure() -> None:
    routes = {MAGICBOX_SYSTEM_INFO: [_response(200, SYSTEM_INFO_TEXT)]}
    result, _fetcher = _inspect(routes)
    assert result.auth_state == "none"
    exposure = [o for o in result.observations if o.severity == "medium"]
    assert exposure and "exposed anonymously" in exposure[0].title
    assert exposure[0].confidence == "confirmed"


def test_inspect_paths_record_statuses() -> None:
    routes = {
        MAGICBOX_SYSTEM_INFO: [_challenge()],
        MAGICBOX_DEVICE_TYPE: [_response(404)],
    }
    result, _fetcher = _inspect(routes)
    statuses = {entry["path"]: entry["status"] for entry in result.evidence["paths"]}
    assert statuses[MAGICBOX_SYSTEM_INFO] == 401
    assert statuses[MAGICBOX_DEVICE_TYPE] == 404
