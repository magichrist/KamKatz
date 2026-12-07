"""Unit tests for the Reolink CGI adapter.

Mocked fetcher only.  The adapter may request exactly GetDevInfo and
GetAbility, must keep its capability claims model-dependent, and must never put
credentials in a URL or perform Reolink's state-changing token login.
"""

from __future__ import annotations

from kamkatz.recon.adapters.base import (
    AdapterCredentials,
    AdapterHttpResponse,
    AdapterTarget,
    AuthScheme,
)
from kamkatz.recon.adapters.reolink import (
    ABILITY_PATH,
    ADAPTERS,
    CAPABILITY_MATRIX,
    DEFAULT_CAPABILITIES,
    DEVICE_INFO_PATH,
    HUB_REQUIRED,
    MODEL_DEPENDENT,
    PROTOCOL_ID,
    ReolinkAdapter,
    capabilities_for_model,
)

HOST = "10.0.0.15"
BASE = f"http://{HOST}:80"
TARGET = AdapterTarget(host=HOST, port=80)

DEVINFO_BODY = """[{"cmd": "GetDevInfo", "code": 0, "value": {"DevInfo": {
    "name": "driveway",
    "model": "RLC-810A",
    "firmVer": "v3.1.0.1234",
    "hardVer": "IPC_523128M8MP",
    "cfgVer": "v2.0.0.0",
    "serial": "REOLINK0001",
    "password": "must-not-be-kept"
}}}]"""

ABILITY_BODY = """[{"cmd": "GetAbility", "code": 0, "value": {"Ability": {
    "onvif": {"permit": 0},
    "rtsp": {"permit": 1},
    "https": {"permit": 1}
}}}]"""


class FakeFetcher:
    def __init__(self, replies: dict[str, AdapterHttpResponse | None]) -> None:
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
        return self.replies.get(url)


def _response(
    status: int = 200, body: str = "", headers: dict[str, str] | None = None
) -> AdapterHttpResponse:
    return AdapterHttpResponse(status_code=status, headers=headers or {}, body=body)


def test_capability_matrix_is_conservative() -> None:
    assert capabilities_for_model("RLC-810A")["onvif"] == MODEL_DEPENDENT
    assert capabilities_for_model("RLN-16")["rtsp"] == MODEL_DEPENDENT
    assert capabilities_for_model("Argus 3 Pro")["onvif"] == HUB_REQUIRED
    assert capabilities_for_model("Go PT")["rtsp"] == HUB_REQUIRED
    assert capabilities_for_model("Model-Unknown") == DEFAULT_CAPABILITIES
    assert capabilities_for_model("") == DEFAULT_CAPABILITIES
    for caps in CAPABILITY_MATRIX.values():
        assert "supported" not in caps.values()  # never a blanket claim


async def test_contract_declares_only_get_cgi_operations() -> None:
    assert ReolinkAdapter.protocol_id == PROTOCOL_ID
    assert ReolinkAdapter.contract_errors() == []
    contract = ReolinkAdapter.contract()
    assert contract["intrusive_enabled"] is False
    assert set(contract["safe_read_only_operations"]) == {"get-device-info", "get-capabilities"}
    paths = [endpoint.path for endpoint in ReolinkAdapter.endpoints]
    assert paths == [DEVICE_INFO_PATH, ABILITY_PATH]
    assert all("cmd=Get" in path and "cmd=Set" not in path for path in paths)


async def test_inspect_parses_dev_info_and_ability() -> None:
    fetcher = FakeFetcher(
        {
            BASE + DEVICE_INFO_PATH: _response(200, DEVINFO_BODY, {"Server": "Reolink"}),
            BASE + ABILITY_PATH: _response(200, ABILITY_BODY),
        }
    )
    result = await ReolinkAdapter(fetch=fetcher).inspect(TARGET)

    assert result.reachable is True
    assert result.model == "RLC-810A"
    assert result.firmware == "v3.1.0.1234"
    assert result.serial == "REOLINK0001"
    assert result.evidence["identity"]["device_name"] == "driveway"
    assert result.capabilities["onvif"] == MODEL_DEPENDENT
    assert result.capabilities["rtsp"] == MODEL_DEPENDENT
    assert result.capabilities["ability-subsystems"]
    assert "must-not-be-kept" not in str(result.to_dict())
    assert result.evidence["fingerprint"]["confidence"] == "high"


async def test_credentials_are_never_placed_in_urls_or_sent_blindly() -> None:
    fetcher = FakeFetcher(
        {
            BASE + DEVICE_INFO_PATH: _response(401, "", {"WWW-Authenticate": 'Basic realm="Reolink"'}),
            BASE + ABILITY_PATH: _response(401, "", {"WWW-Authenticate": 'Basic realm="Reolink"'}),
        }
    )
    credentials = AdapterCredentials("admin", "hunter2")
    result = await ReolinkAdapter(fetch=fetcher).inspect(TARGET, credentials)

    assert result.auth_state == "required-not-supplied"
    for call in fetcher.calls:
        url = str(call["url"])
        assert "hunter2" not in url
        assert "admin" not in url
        assert "password=" not in url
        assert call["credentials"] is None
    assert "token-login" in ReolinkAdapter.intrusive_operations()
    assert "token-login" not in ReolinkAdapter.safe_read_only_operations()


async def test_battery_model_ability_stays_hub_dependent() -> None:
    devinfo = '[{"cmd": "GetDevInfo", "value": {"DevInfo": {"model": "Argus 3 Pro"}}}]'
    fetcher = FakeFetcher({BASE + DEVICE_INFO_PATH: _response(200, devinfo), BASE + ABILITY_PATH: None})
    result = await ReolinkAdapter(fetch=fetcher).inspect(TARGET)
    assert result.capabilities["onvif"] == HUB_REQUIRED
    assert result.capabilities["rtsp"] == HUB_REQUIRED


async def test_module_declares_its_adapter() -> None:
    assert (ReolinkAdapter,) == ADAPTERS
