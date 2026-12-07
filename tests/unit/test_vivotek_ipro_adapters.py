"""Unit tests for the Vivotek and i-PRO CGI adapters.

Mocked fetchers only.  Both adapters may request exactly their documented
read-only device-info surface, must never perform a state-changing operation,
and must drop credential-like fields from parsed replies.
"""

from __future__ import annotations

from kamkatz.recon.adapters.base import (
    AdapterCredentials,
    AdapterHttpResponse,
    AdapterTarget,
)
from kamkatz.recon.adapters.ipro import (
    ADAPTERS as IPRO_ADAPTERS,
)
from kamkatz.recon.adapters.ipro import (
    BASIC_INFO_PATH,
    IPROAdapter,
)
from kamkatz.recon.adapters.ipro import (
    PROTOCOL_ID as IPRO_PROTOCOL_ID,
)
from kamkatz.recon.adapters.vivotek import (
    ADAPTERS as VIVOTEK_ADAPTERS,
)
from kamkatz.recon.adapters.vivotek import (
    GETPARAM_PATH,
    PROTOCOL_ID,
    VivotekAdapter,
)

HOST = "10.0.0.16"
BASE = f"http://{HOST}:80"
TARGET = AdapterTarget(host=HOST, port=80)

VIVOTEK_PARAM_BODY = """\n
modelname='FD9360-H'\nfirmwareversion='0.9.3.0'\nserialnumber='VVTK0001'\n
hostname='lobby'\nmacaddress='00:02:D1:AA:BB:CC'\n
root_password='must-not-be-kept'\nadmin_passwd='must-not-be-kept'\n"""

IPRO_BODY = """<root>
  <modelname>WV-S2136</modelname>
  <firmwareversion>4.20</firmwareversion>
  <serialnumber>IPRO0001</serialnumber>
  <hostname>gate</hostname>
</root>"""


class FakeFetcher:
    def __init__(self, replies: dict[str, AdapterHttpResponse | None]) -> None:
        self.replies = replies
        self.calls: list[dict[str, object]] = []

    async def __call__(
        self,
        url: str,
        *,
        credentials: AdapterCredentials | None = None,
        auth: object = None,
        headers: dict[str, str] | None = None,
    ) -> AdapterHttpResponse | None:
        self.calls.append({"url": url, "credentials": credentials, "auth": auth})
        return self.replies.get(url)


def _response(
    status: int = 200, body: str = "", headers: dict[str, str] | None = None
) -> AdapterHttpResponse:
    return AdapterHttpResponse(status_code=status, headers=headers or {}, body=body)


# ------------------------------------------------------------------ Vivotek


def test_vivotek_contract_declares_only_get_operations() -> None:
    assert VivotekAdapter.protocol_id == PROTOCOL_ID
    assert VivotekAdapter.contract_errors() == []
    contract = VivotekAdapter.contract()
    assert contract["intrusive_enabled"] is False
    assert VivotekAdapter.intrusive_operations() == ["ptz-move", "config-write", "io-toggle"]
    safe = set(VivotekAdapter.safe_read_only_operations())
    for operation in VivotekAdapter.intrusive_operations():
        assert operation not in safe
    assert [endpoint.path for endpoint in VivotekAdapter.endpoints] == [GETPARAM_PATH]


async def test_vivotek_inspect_parses_identity_and_drops_secrets() -> None:
    fetcher = FakeFetcher(
        {BASE + GETPARAM_PATH: _response(200, VIVOTEK_PARAM_BODY, {"Server": "VIVOTEK"})}
    )
    result = await VivotekAdapter(fetch=fetcher).inspect(TARGET)

    assert result.reachable is True
    assert result.model == "FD9360-H"
    assert result.firmware == "0.9.3.0"
    assert result.serial == "VVTK0001"
    assert result.evidence["identity"]["device_name"] == "lobby"
    assert result.capabilities["param-tree"] == "observed"
    assert "must-not-be-kept" not in str(result.to_dict())
    assert result.evidence["fingerprint"]["confidence"] == "high"


async def test_vivotek_credentials_are_only_sent_on_challenge() -> None:
    fetcher = FakeFetcher(
        {
            BASE + GETPARAM_PATH: _response(
                401, "", {"WWW-Authenticate": 'Basic realm="Vivotek"'}
            )
        }
    )
    result = await VivotekAdapter(fetch=fetcher).inspect(
        TARGET, AdapterCredentials("admin", "hunter2")
    )

    assert result.auth_state in ("basic", "required-not-supplied", "failed")
    for call in fetcher.calls:
        url = str(call["url"])
        assert "hunter2" not in url
        assert "admin@" not in url


async def test_vivotek_module_declares_its_adapter() -> None:
    assert (VivotekAdapter,) == VIVOTEK_ADAPTERS


# ------------------------------------------------------------------ i-PRO


def test_ipro_contract_declares_only_get_operations() -> None:
    assert IPROAdapter.protocol_id == IPRO_PROTOCOL_ID
    assert IPROAdapter.contract_errors() == []
    contract = IPROAdapter.contract()
    assert contract["intrusive_enabled"] is False
    assert IPROAdapter.intrusive_operations() == [
        "ptz-move",
        "config-write",
        "io-toggle",
        "firmware-update",
    ]
    safe = set(IPROAdapter.safe_read_only_operations())
    for operation in IPROAdapter.intrusive_operations():
        assert operation not in safe
    assert [endpoint.path for endpoint in IPROAdapter.endpoints] == [BASIC_INFO_PATH]


async def test_ipro_inspect_parses_device_info() -> None:
    fetcher = FakeFetcher(
        {BASE + BASIC_INFO_PATH: _response(200, IPRO_BODY, {"Server": "i-PRO"})}
    )
    result = await IPROAdapter(fetch=fetcher).inspect(TARGET)

    assert result.reachable is True
    assert result.model == "WV-S2136"
    assert result.firmware == "4.20"
    assert result.serial == "IPRO0001"
    assert result.evidence["identity"]["device_name"] == "gate"
    assert result.capabilities["ipro-cgi"] == "unknown"
    assert result.evidence["fingerprint"]["confidence"] == "high"


async def test_ipro_challenge_is_reported_without_credentials() -> None:
    fetcher = FakeFetcher(
        {
            BASE + BASIC_INFO_PATH: _response(
                401, "", {"WWW-Authenticate": 'Basic realm="i-PRO"'}
            )
        }
    )
    result = await IPROAdapter(fetch=fetcher).inspect(TARGET)

    assert result.auth_state == "required-not-supplied"
    assert result.authenticated is False


async def test_ipro_module_declares_its_adapter() -> None:
    assert (IPROAdapter,) == IPRO_ADAPTERS
