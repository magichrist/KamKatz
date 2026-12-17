"""Unit tests for the Axis VAPIX adapter.

Mocked fetcher only.  Only the three documented read-only VAPIX calls may be
made: basic device info, the Properties.System parameter listing and stream
status.  No PTZ movement, no parameter writes, no stream start/stop.
"""

from __future__ import annotations

from kamkatz.recon.adapters.axis import (
    ADAPTERS,
    BASIC_DEVICE_INFO_PATH,
    PROTOCOL_ID,
    STREAM_STATUS_PATH,
    SYSTEM_PARAMS_PATH,
    AxisVAPIXAdapter,
)
from kamkatz.recon.adapters.base import (
    AdapterCredentials,
    AdapterHttpResponse,
    AdapterTarget,
    AuthScheme,
)

HOST = "10.0.0.14"
BASE = f"http://{HOST}:80"
TARGET = AdapterTarget(host=HOST, port=80)

BASIC_INFO = """ProdNbr=Q1786-LE
ProdType=Camera
Version=11.11.73
SerialNumber=ACCC8E123456
HardwareID=1.2
"""

SYSTEM_PARAMS = """root.Properties.System.ProdNbr=Q1786-LE
root.Properties.System.SerialNumber=ACCC8E123456
root.Properties.System.Firmware.Version=11.11.73
root.Properties.System.DevType=Camera
"""

STREAM_STATUS = """<streamstatus>
  <root>
    <group name="Media">
      <stream name="profile_1" status="idle"/>
      <stream name="profile_2" status="active"/>
    </group>
  </root>
</streamstatus>"""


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


async def test_contract_declares_only_read_only_vapix_operations() -> None:
    assert AxisVAPIXAdapter.protocol_id == PROTOCOL_ID
    assert AxisVAPIXAdapter.contract_errors() == []
    contract = AxisVAPIXAdapter.contract()
    assert contract["intrusive_enabled"] is False
    assert set(contract["safe_read_only_operations"]) == {
        "get-device-info",
        "get-device-parameters",
        "get-stream-status",
    }


async def test_declared_paths_contain_no_write_or_ptz_actions() -> None:
    paths = [endpoint.path for endpoint in AxisVAPIXAdapter.endpoints]
    assert set(paths) == {BASIC_DEVICE_INFO_PATH, SYSTEM_PARAMS_PATH, STREAM_STATUS_PATH}
    joined = " ".join(paths).lower()
    for forbidden in ("action=update", "ptz", "start", "stop", "io=", "reboot"):
        assert forbidden not in joined
    for operation in AxisVAPIXAdapter.intrusive_operations():
        assert operation not in AxisVAPIXAdapter.safe_read_only_operations()


async def test_inspect_parses_device_info_parameters_and_stream_status() -> None:
    fetcher = FakeFetcher(
        {
            BASE + BASIC_DEVICE_INFO_PATH: _response(200, BASIC_INFO, {"Server": "AXIS OS 11"}),
            BASE + SYSTEM_PARAMS_PATH: _response(200, SYSTEM_PARAMS),
            BASE + STREAM_STATUS_PATH: _response(200, STREAM_STATUS),
        }
    )
    result = await AxisVAPIXAdapter(fetch=fetcher).inspect(TARGET)

    assert result.reachable is True
    assert result.model == "Q1786-LE"
    assert result.firmware == "11.11.73"
    assert result.serial == "ACCC8E123456"
    assert result.device_type == "Camera"
    assert result.capabilities["stream-status"] == "observed"
    assert result.capabilities["stream-profiles"] == ["profile_1", "profile_2"]
    assert result.evidence["fingerprint"]["confidence"] == "high"
    assert len(fetcher.calls) == 3


async def test_digest_challenge_uses_digest_on_retry() -> None:
    challenge = {"WWW-Authenticate": 'Digest realm="AXIS_ACCC8E123456", nonce="abc"'}
    fetcher = FakeFetcher(
        {
            BASE + BASIC_DEVICE_INFO_PATH: [_response(401, "", challenge), _response(200, BASIC_INFO)],
            BASE + SYSTEM_PARAMS_PATH: _response(401, "", challenge),
            BASE + STREAM_STATUS_PATH: _response(401, "", challenge),
        }
    )
    credentials = AdapterCredentials("root", "pw")
    result = await AxisVAPIXAdapter(fetch=fetcher).inspect(TARGET, credentials)

    assert result.authenticated is True
    assert result.auth_state == AuthScheme.DIGEST.value
    assert fetcher.calls[1]["auth"] == AuthScheme.DIGEST
    assert result.evidence["auth_challenge"]["realm"] == "AXIS_ACCC8E123456"


async def test_401_without_credentials_is_recorded() -> None:
    challenge = {"WWW-Authenticate": 'Basic realm="AXIS"'}
    fetcher = FakeFetcher(
        {
            BASE + path: _response(401, "", challenge)
            for path in (BASIC_DEVICE_INFO_PATH, SYSTEM_PARAMS_PATH, STREAM_STATUS_PATH)
        }
    )
    result = await AxisVAPIXAdapter(fetch=fetcher).inspect(TARGET)

    assert result.auth_state == "required-not-supplied"
    assert len(fetcher.calls) == 3
    assert all(call["credentials"] is None for call in fetcher.calls)


async def test_module_declares_its_adapter() -> None:
    assert (AxisVAPIXAdapter,) == ADAPTERS
