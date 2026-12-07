"""Unit tests for the Uniview NetDEVSDK/LAPI adapter.

All devices are mocked in memory: a scripted fetcher returns canned
``AdapterHttpResponse`` objects, so no socket is ever opened.  The tests pin
the read-only contract, the LAPI parsing, anonymous-first auth handling and
the rule that Uniview is never collapsed into generic Dahua/Hikvision.
"""

from __future__ import annotations

from kamkatz.recon.adapters.base import (
    AdapterCredentials,
    AdapterHttpResponse,
    AdapterTarget,
    AuthScheme,
)
from kamkatz.recon.adapters.registry import adapters_for_vendor
from kamkatz.recon.adapters.uniview import (
    ADAPTERS,
    DEVICE_INFO_PATH,
    NOT_GENERIC_ALIASES,
    PROTOCOL_ID,
    UniviewAdapter,
)

HOST = "10.0.0.10"
BASE = f"http://{HOST}:80"
TARGET = AdapterTarget(host=HOST, port=80)

LAPI_BODY = """{"ResponseData": {
    "Manufacturer": "Uniview",
    "Model": "IPC2324EBR-DPZ28",
    "FirmwareVersion": "B3210P23",
    "SerialNumber": "210235A1KMPA123456",
    "DeviceName": "front-door",
    "DeviceType": "IPC",
    "MacAddress": "48:ea:63:aa:bb:cc",
    "UserPassword": "must-not-be-kept"
}}"""


class FakeFetcher:
    """Scripted GET transport that records every call."""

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
        self.calls.append({"url": url, "credentials": credentials, "auth": auth, "headers": headers})
        reply = self.replies.get(url)
        if isinstance(reply, list):
            return reply.pop(0) if reply else None
        return reply  # type: ignore[return-value]


def _response(
    status: int = 200, body: str = "", headers: dict[str, str] | None = None
) -> AdapterHttpResponse:
    return AdapterHttpResponse(status_code=status, headers=headers or {}, body=body)


async def test_contract_is_valid_and_read_only() -> None:
    assert UniviewAdapter.protocol_id == PROTOCOL_ID
    assert UniviewAdapter.schema_version == 1
    assert UniviewAdapter.contract_errors() == []
    contract = UniviewAdapter.contract()
    assert contract["intrusive_enabled"] is False
    assert contract["safe_by_default"] is True
    assert contract["safe_read_only_operations"] == ["get-device-info"]
    for operation in UniviewAdapter.intrusive_operations():
        assert operation not in contract["safe_read_only_operations"]


async def test_family_is_not_dahua_or_hikvision() -> None:
    assert UniviewAdapter.oem_family == "uniview"
    assert set(NOT_GENERIC_ALIASES) == {"dahua", "hikvision"}
    assert UniviewAdapter in adapters_for_vendor("Uniview")
    assert UniviewAdapter in adapters_for_vendor("UNV")
    for other in NOT_GENERIC_ALIASES:
        assert UniviewAdapter not in adapters_for_vendor(other)


async def test_inspect_parses_lapi_device_info() -> None:
    fetcher = FakeFetcher(
        {BASE + DEVICE_INFO_PATH: _response(200, LAPI_BODY, {"Server": "Uniview-Web"})}
    )
    result = await UniviewAdapter(fetch=fetcher).inspect(TARGET)

    assert result.reachable is True
    assert result.auth_state == "none"
    assert result.model == "IPC2324EBR-DPZ28"
    assert result.firmware == "B3210P23"
    assert result.serial == "210235A1KMPA123456"
    assert result.device_type == "IPC"
    assert result.capabilities["lapi"] == "observed"
    assert result.capabilities["netdevsdk"] == "unknown"
    identity = result.evidence["identity"]
    assert identity["vendor"] == "Uniview"
    assert identity["device_name"] == "front-door"
    assert identity["mac"] == "48:ea:63:aa:bb:cc"
    assert "must-not-be-kept" not in str(result.to_dict())
    assert result.evidence["fingerprint"]["confidence"] == "high"
    assert [call["url"] for call in fetcher.calls] == [BASE + DEVICE_INFO_PATH]


async def test_inspect_marks_auth_required_without_credentials() -> None:
    challenge = {"WWW-Authenticate": 'Basic realm="Uniview"'}
    fetcher = FakeFetcher({BASE + DEVICE_INFO_PATH: _response(401, "", challenge)})
    result = await UniviewAdapter(fetch=fetcher).inspect(TARGET)

    assert result.auth_state == "required-not-supplied"
    assert result.authenticated is False
    assert result.evidence["auth_challenge"] == {"schemes": ["basic"], "realm": "Uniview"}
    assert len(fetcher.calls) == 1  # no credential retry without credentials


async def test_inspect_retries_once_with_operator_credentials() -> None:
    challenge = {"WWW-Authenticate": 'Digest realm="Uniview", nonce="abc"'}
    fetcher = FakeFetcher(
        {
            BASE + DEVICE_INFO_PATH: [
                _response(401, "", challenge),
                _response(200, LAPI_BODY),
            ]
        }
    )
    credentials = AdapterCredentials("operator", "secret")
    result = await UniviewAdapter(fetch=fetcher).inspect(TARGET, credentials)

    assert result.authenticated is True
    assert result.auth_state == AuthScheme.DIGEST.value
    assert len(fetcher.calls) == 2
    assert fetcher.calls[0]["credentials"] is None
    assert fetcher.calls[1]["credentials"] == credentials
    assert fetcher.calls[1]["auth"] == AuthScheme.DIGEST


async def test_inspect_records_transport_failure_without_raising() -> None:
    result = await UniviewAdapter(fetch=FakeFetcher({})).inspect(TARGET)
    assert result.reachable is False
    assert result.errors == [f"no-response:{DEVICE_INFO_PATH}"]


async def test_inspect_without_fetcher_is_skipped() -> None:
    result = await UniviewAdapter().inspect(TARGET)
    assert result.skipped == "no-transport"
    assert result.errors == ["no HTTP fetcher configured"]


async def test_module_declares_its_adapter() -> None:
    assert (UniviewAdapter,) == ADAPTERS
