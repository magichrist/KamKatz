"""Unit tests for the TVT/NVMS adapter.

Mocked fetcher only.  The tests pin the read-only contract, NVMS device-info
parsing, fingerprint markers and the rule that TVT stays a separate OEM/ODM
family from Xiongmai.
"""

from __future__ import annotations

from kamkatz.recon.adapters.base import (
    AdapterCredentials,
    AdapterHttpResponse,
    AdapterTarget,
    AuthScheme,
)
from kamkatz.recon.adapters.registry import adapters_for_vendor
from kamkatz.recon.adapters.tvt import (
    ADAPTERS,
    DEVICE_INFO_PATHS,
    PROTOCOL_ID,
    SEPARATE_FAMILY_FROM,
    TVTAdapter,
)

HOST = "10.0.0.11"
BASE = f"http://{HOST}:80"
TARGET = AdapterTarget(host=HOST, port=80)

QUERY_DEVINFO_BODY = """{"deviceInfo": {
    "deviceName": "lobby-nvr",
    "deviceModel": "TD-3316B1-H",
    "softwareVersion": "V2.3.1.0",
    "serialNumber": "TVT-0001",
    "deviceType": "NVR",
    "loginPassword": "must-not-be-kept"
}}"""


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


async def test_contract_is_valid_and_read_only() -> None:
    assert TVTAdapter.protocol_id == PROTOCOL_ID
    assert TVTAdapter.contract_errors() == []
    contract = TVTAdapter.contract()
    assert contract["intrusive_enabled"] is False
    assert contract["safe_read_only_operations"] == ["get-device-info"]
    assert TVTAdapter.schema_version == 1


async def test_tvt_is_a_separate_family_from_xiongmai() -> None:
    assert TVTAdapter.oem_family == "tvt"
    assert "xiongmai" in SEPARATE_FAMILY_FROM
    assert TVTAdapter in adapters_for_vendor("TVT")
    assert TVTAdapter in adapters_for_vendor("TVT Digital Technology")
    assert TVTAdapter not in adapters_for_vendor("Xiongmai")


async def test_inspect_parses_nvms_device_info() -> None:
    fetcher = FakeFetcher(
        {
            BASE + "/queryDevInfo": _response(200, QUERY_DEVINFO_BODY, {"Server": "TVT-NVMS"}),
            BASE + "/devInfo": _response(404, ""),
        }
    )
    result = await TVTAdapter(fetch=fetcher).inspect(TARGET)

    assert result.reachable is True
    assert result.model == "TD-3316B1-H"
    assert result.firmware == "V2.3.1.0"
    assert result.serial == "TVT-0001"
    assert result.device_type == "NVR"
    assert result.evidence["identity"]["device_name"] == "lobby-nvr"
    assert "must-not-be-kept" not in str(result.to_dict())
    assert result.capabilities["nvms-api"] == "unknown"
    assert result.evidence["fingerprint"]["confidence"] == "high"
    assert [call["url"] for call in fetcher.calls] == [BASE + path for path in DEVICE_INFO_PATHS]


async def test_first_endpoint_wins_when_fields_conflict() -> None:
    fetcher = FakeFetcher(
        {
            BASE + "/queryDevInfo": _response(200, '{"model": "TD-1"}'),
            BASE + "/devInfo": _response(200, '{"model": "TD-2", "version": "V9"}'),
        }
    )
    result = await TVTAdapter(fetch=fetcher).inspect(TARGET)
    assert result.model == "TD-1"
    assert result.firmware == "V9"


async def test_inspect_handles_401_and_credential_retry() -> None:
    challenge = {"WWW-Authenticate": 'Basic realm="TVT"'}
    fetcher = FakeFetcher(
        {
            BASE + "/queryDevInfo": [_response(401, "", challenge), _response(200, '{"model": "TD-9"}')],
            BASE + "/devInfo": [_response(401, "", challenge), _response(200, '{"serial": "SN9"}')],
        }
    )
    credentials = AdapterCredentials("admin", "pw")
    result = await TVTAdapter(fetch=fetcher).inspect(TARGET, credentials)

    assert result.auth_state == AuthScheme.BASIC.value
    assert result.authenticated is True
    # /queryDevInfo retried once, /devInfo also retried once (budget allows it)
    assert len(fetcher.calls) == 4
    assert fetcher.calls[1]["credentials"] == credentials
    assert result.evidence["auth_challenge"] == {"schemes": ["basic"], "realm": "TVT"}


async def test_xml_reply_is_parsed_too() -> None:
    xml = "<deviceInfo><model>TD-88</model><serialNumber>SN8</serialNumber></deviceInfo>"
    fetcher = FakeFetcher({BASE + "/queryDevInfo": _response(200, xml)})
    result = await TVTAdapter(fetch=fetcher).inspect(TARGET)
    assert result.model == "TD-88"
    assert result.serial == "SN8"


async def test_module_declares_its_adapter() -> None:
    assert (TVTAdapter,) == ADAPTERS
