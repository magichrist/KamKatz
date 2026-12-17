"""Unit tests for the Tiandy adapter.

Mocked fetcher only.  Tiandy's HTTP device-info API is not publicly
documented, so the adapter must probe only the root surface and record what it
does not know instead of inventing endpoints or identity fields.
"""

from __future__ import annotations

from kamkatz.recon.adapters.base import AdapterHttpResponse, AdapterTarget, AuthScheme
from kamkatz.recon.adapters.tiandy import ADAPTERS, PROTOCOL_ID, ROOT_PATH, TiandyAdapter

HOST = "10.0.0.12"
BASE = f"http://{HOST}:80"
TARGET = AdapterTarget(host=HOST, port=80)


class FakeFetcher:
    def __init__(self, replies: dict[str, AdapterHttpResponse | None]) -> None:
        self.replies = replies
        self.calls: list[str] = []

    async def __call__(
        self,
        url: str,
        *,
        credentials: object = None,
        auth: AuthScheme = AuthScheme.NONE,
        headers: dict[str, str] | None = None,
    ) -> AdapterHttpResponse | None:
        self.calls.append(url)
        return self.replies.get(url)


def _response(
    status: int = 200, body: str = "", headers: dict[str, str] | None = None
) -> AdapterHttpResponse:
    return AdapterHttpResponse(status_code=status, headers=headers or {}, body=body)


async def test_contract_is_valid_and_read_only() -> None:
    assert TiandyAdapter.protocol_id == PROTOCOL_ID
    assert TiandyAdapter.contract_errors() == []
    contract = TiandyAdapter.contract()
    assert contract["intrusive_enabled"] is False
    assert contract["safe_read_only_operations"] == ["fingerprint-http"]
    assert TiandyAdapter.documented_auth == "unknown"


async def test_only_the_documented_root_surface_is_requested() -> None:
    fetcher = FakeFetcher({BASE + ROOT_PATH: _response(200, "<html><title>Tiandy</title></html>")})
    await TiandyAdapter(fetch=fetcher).inspect(TARGET)
    assert fetcher.calls == [BASE + ROOT_PATH]
    assert all(endpoint.documented for endpoint in TiandyAdapter.endpoints)


async def test_no_device_info_is_invented() -> None:
    fetcher = FakeFetcher({BASE + ROOT_PATH: _response(200, "<html>login</html>")})
    result = await TiandyAdapter(fetch=fetcher).inspect(TARGET)

    assert result.reachable is True
    assert result.model == ""
    assert result.firmware == ""
    assert result.serial == ""
    assert result.device_type == ""
    assert result.capabilities["http-api"] == "unknown"
    assert result.capabilities["tiandy-sdk"] == "unknown"
    assert (
        "Tiandy HTTP device-info paths are not publicly documented; none are probed or claimed."
        in (result.evidence["unknowns"])
    )


async def test_realm_marker_fingerprints_tiandy() -> None:
    challenge = {"WWW-Authenticate": 'Basic realm="Tiandy Technologies"'}
    fetcher = FakeFetcher({BASE + ROOT_PATH: _response(401, "", challenge)})
    result = await TiandyAdapter(fetch=fetcher).inspect(TARGET)

    assert result.auth_state == "required-not-supplied"
    assert result.evidence["auth_challenge"]["realm"] == "Tiandy Technologies"
    matched = result.evidence["fingerprint"]["matched"]
    assert "realm:tiandy" in matched


async def test_server_header_marker_fingerprints_tiandy() -> None:
    fetcher = FakeFetcher({BASE + ROOT_PATH: _response(200, "", {"Server": "Tiandy-Web"})})
    result = await TiandyAdapter(fetch=fetcher).inspect(TARGET)
    assert result.evidence["fingerprint"]["confidence"] == "high"
    assert "header:tiandy" in result.evidence["fingerprint"]["matched"]


async def test_unreachable_device_is_recorded_not_raised() -> None:
    result = await TiandyAdapter(fetch=FakeFetcher({})).inspect(TARGET)
    assert result.reachable is False
    assert result.errors == [f"no-response:{ROOT_PATH}"]


async def test_module_declares_its_adapter() -> None:
    assert (TiandyAdapter,) == ADAPTERS
