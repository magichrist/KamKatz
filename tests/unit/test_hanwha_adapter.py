"""Unit tests for the Hanwha SUNAPI adapter.

Mocked fetcher only.  The adapter may request exactly the three documented
read-only SUNAPI paths - never an event, analytics or PTZ endpoint - and
authentication is anonymous-first with one credentialed retry.
"""

from __future__ import annotations

from kamkatz.recon.adapters.base import (
    AdapterCredentials,
    AdapterHttpResponse,
    AdapterTarget,
    AuthScheme,
)
from kamkatz.recon.adapters.hanwha_sunapi import (
    ADAPTERS,
    DEVICE_INFO_PATH,
    MEDIA_PROFILE_PATH,
    PROTOCOL_ID,
    VERSION_PATH,
    HanwhaSUNAPIAdapter,
)

HOST = "10.0.0.13"
BASE = f"http://{HOST}:80"
TARGET = AdapterTarget(host=HOST, port=80)

DOCUMENTED_PATHS = {VERSION_PATH, DEVICE_INFO_PATH, MEDIA_PROFILE_PATH}


class FakeFetcher:
    def __init__(self, replies: dict[str, object]) -> None:
        self.replies = replies
        self.calls: list[dict[str, object]] = []

    async def __call__(
        self,
        url: str,
        *,
        credentials: AdapterCredentials | None = None,
        auth: AuthScheme = AuthScheme.NONE,
        headers: dict[str, str] | None = None,
    ) -> AdapterHttpResponse | None:
        self.calls.append({"url": url, "credentials": credentials, "auth": auth})
        reply = self.replies.get(url)
        if isinstance(reply, list):
            return reply.pop(0) if reply else None
        return reply  # type: ignore[return-value]


def _response(
    status: int = 200, body: str = "", headers: dict[str, str] | None = None
) -> AdapterHttpResponse:
    return AdapterHttpResponse(status_code=status, headers=headers or {}, body=body)


async def test_contract_declares_exactly_the_documented_endpoints() -> None:
    assert HanwhaSUNAPIAdapter.protocol_id == PROTOCOL_ID
    assert HanwhaSUNAPIAdapter.contract_errors() == []
    contract = HanwhaSUNAPIAdapter.contract()
    assert contract["intrusive_enabled"] is False
    assert set(contract["safe_read_only_operations"]) == {
        "get-version",
        "get-device-info",
        "get-media-profile",
    }
    assert {endpoint.path for endpoint in HanwhaSUNAPIAdapter.endpoints} == DOCUMENTED_PATHS


async def test_event_and_analytics_operations_are_declared_but_disabled() -> None:
    intrusive = HanwhaSUNAPIAdapter.intrusive_operations()
    assert "event-triggering" in intrusive
    assert "analytics-configuration" in intrusive
    assert "ptz-movement" in intrusive
    for operation in intrusive:
        assert operation not in HanwhaSUNAPIAdapter.safe_read_only_operations()
    assert HanwhaSUNAPIAdapter.contract()["intrusive_enabled"] is False


async def test_inspect_parses_device_info_and_profiles() -> None:
    deviceinfo = """{"Response": {"result": "OK", "Model": "XNV-8080R",
        "Version": "2.10.01", "SerialNumber": "SNHAN", "DeviceName": "cam-1"}}"""
    profiles = '{"Profiles": [{"name": "main"}, {"name": "sub"}]}'
    fetcher = FakeFetcher(
        {
            BASE + VERSION_PATH: _response(200, '{"Response": {"Version": "2.10.01"}}'),
            BASE + DEVICE_INFO_PATH: _response(200, deviceinfo, {"Server": "Wisenet"}),
            BASE + MEDIA_PROFILE_PATH: _response(200, profiles),
        }
    )
    result = await HanwhaSUNAPIAdapter(fetch=fetcher).inspect(TARGET)

    assert result.reachable is True
    assert result.model == "XNV-8080R"
    assert result.firmware == "2.10.01"
    assert result.serial == "SNHAN"
    assert result.capabilities["media-profiles"] == "2"
    assert result.evidence["identity"]["device_name"] == "cam-1"
    assert result.evidence["fingerprint"]["confidence"] == "high"
    assert [call["url"] for call in fetcher.calls] == [BASE + path for path in
                                                      (VERSION_PATH, DEVICE_INFO_PATH, MEDIA_PROFILE_PATH)]


async def test_digest_challenge_is_preferred_and_retried_once() -> None:
    challenge = {"WWW-Authenticate": 'Digest realm="Wisenet", nonce="n1"'}
    fetcher = FakeFetcher(
        {
            BASE + VERSION_PATH: [_response(401, "", challenge), _response(200, "")],
            BASE + DEVICE_INFO_PATH: _response(404, ""),
            BASE + MEDIA_PROFILE_PATH: _response(404, ""),
        }
    )
    credentials = AdapterCredentials("admin", "pw")
    result = await HanwhaSUNAPIAdapter(fetch=fetcher).inspect(TARGET, credentials)

    assert result.authenticated is True
    assert result.auth_state == AuthScheme.DIGEST.value
    assert fetcher.calls[1]["auth"] == AuthScheme.DIGEST
    assert fetcher.calls[1]["credentials"] == credentials
    assert result.evidence["auth_challenge"]["realm"] == "Wisenet"


async def test_inspect_without_credentials_never_sends_auth() -> None:
    challenge = {"WWW-Authenticate": 'Basic realm="Wisenet"'}
    fetcher = FakeFetcher(
        {BASE + path: _response(401, "", challenge) for path in DOCUMENTED_PATHS}
    )
    result = await HanwhaSUNAPIAdapter(fetch=fetcher).inspect(TARGET)

    assert result.auth_state == "required-not-supplied"
    assert len(fetcher.calls) == len(DOCUMENTED_PATHS)
    assert all(call["credentials"] is None for call in fetcher.calls)
    assert all(call["auth"] == AuthScheme.NONE for call in fetcher.calls)


async def test_module_declares_its_adapter() -> None:
    assert (HanwhaSUNAPIAdapter,) == ADAPTERS
