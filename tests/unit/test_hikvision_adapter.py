"""Unit tests for the Hikvision ISAPI adapter.

All devices are mocked: a fake HTTP fetcher serves canned ISAPI documents and
records every request, so the tests can prove which paths were requested and
that nothing state-changing was ever sent.
"""

from __future__ import annotations

import asyncio
from urllib.parse import urlsplit

from kamkatz.recon.adapters.base import (
    AdapterCredentials,
    AdapterHttpResponse,
    AdapterTarget,
    AuthScheme,
)
from kamkatz.recon.adapters.hikvision_isapi import (
    ISAPI_DEVICE_INFO,
    ISAPI_INPUT_PROXY_CHANNELS,
    ISAPI_STATUS,
    ISAPI_STREAMING_CHANNELS,
    SAFE_ISAPI_PATHS,
    HikvisionDeviceInfo,
    HikvisionISAPIAdapter,
    extract_capabilities,
    fingerprint_response,
    parse_device_info,
    parse_input_proxy_channels,
    parse_status,
    parse_streaming_channels,
)

DEVICE_INFO_XML = """<?xml version="1.0" encoding="UTF-8"?>
<DeviceInfo version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema">
<deviceName>Front Door</deviceName>
<deviceID>88</deviceID>
<model>DS-2DE4425IW-DE</model>
<serialNumber>DS-2DE4425IW-DE20200101AAWR123456789</serialNumber>
<macAddress>aa:bb:cc:dd:ee:ff</macAddress>
<firmwareVersion>V5.7.3</firmwareVersion>
<firmwareReleasedDate>build 210120</firmwareReleasedDate>
<encoderVersion>V8.1</encoderVersion>
<deviceType>IPCamera</deviceType>
<hardwareVersion>0x0</hardwareVersion>
</DeviceInfo>"""

STATUS_XML = """<?xml version="1.0" encoding="UTF-8"?>
<DeviceStatus version="1.0" xmlns="http://www.hikvision.com/ver20/XMLSchema">
<currentDeviceTime>2026-12-07T10:00:00+00:00</currentDeviceTime>
<deviceUpTime>86400</deviceUpTime>
<deviceSoftwareVersion>V5.7.3</deviceSoftwareVersion>
<PTZStatus><enabled>true</enabled></PTZStatus>
</DeviceStatus>"""

INPUT_PROXY_XML = """<?xml version="1.0" encoding="UTF-8"?>
<InputProxyChannelList version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema">
<InputProxyChannel>
<id>1</id>
<name>Camera 01</name>
<sourceInputPortDescriptor>
<proxyProtocol>ONVIF</proxyProtocol>
<ipAddress>10.0.0.11</ipAddress>
<managePortNo>80</managePortNo>
<srcInputPort>1</srcInputPort>
<userName>admin</userName>
</sourceInputPortDescriptor>
<online>true</online>
<streaming>false</streaming>
</InputProxyChannel>
<InputProxyChannel>
<id>2</id>
<name>Camera 02</name>
<sourceInputPortDescriptor>
<proxyProtocol>HIKVISION</proxyProtocol>
<ipAddress>10.0.0.12</ipAddress>
<managePortNo>8000</managePortNo>
<srcInputPort>2</srcInputPort>
</sourceInputPortDescriptor>
<online>false</online>
<streaming>false</streaming>
</InputProxyChannel>
</InputProxyChannelList>"""

STREAMING_XML = """<?xml version="1.0" encoding="UTF-8"?>
<StreamingChannelList version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema">
<StreamingChannel>
<id>101</id>
<channelName>Camera 01</channelName>
<enabled>true</enabled>
<Video>
<videoCodecType>H.264</videoCodecType>
<videoResolutionWidth>1920</videoResolutionWidth>
<videoResolutionHeight>1080</videoResolutionHeight>
<maxFrameRate>2500</maxFrameRate>
<PTZ><PTZChannelID>1</PTZChannelID></PTZ>
</Video>
<Audio><audioCompressionType>G.711ulaw</audioCompressionType></Audio>
</StreamingChannel>
<StreamingChannel>
<id>102</id>
<channelName>Camera 01 sub</channelName>
<enabled>true</enabled>
<Video>
<videoCodecType>H.265</videoCodecType>
<videoResolutionWidth>640</videoResolutionWidth>
<videoResolutionHeight>360</videoResolutionHeight>
<maxFrameRate>1500</maxFrameRate>
</Video>
</StreamingChannel>
</StreamingChannelList>"""


class FakeFetcher:
    """Canned per-path responses with a record of every request."""

    def __init__(self, routes: dict[str, AdapterHttpResponse | list[AdapterHttpResponse]]):
        self.routes: dict[str, list[AdapterHttpResponse]] = {}
        for path, value in routes.items():
            self.routes[path] = list(value) if isinstance(value, list) else [value]
        self.calls: list[dict[str, object]] = []

    async def __call__(
        self,
        url: str,
        *,
        credentials: AdapterCredentials | None = None,
        auth: AuthScheme = AuthScheme.NONE,
        headers: dict[str, str] | None = None,
    ) -> AdapterHttpResponse | None:
        self.calls.append({"url": url, "path": urlsplit(url).path, "auth": auth,
                           "credentials": credentials})
        queue = self.routes.get(urlsplit(url).path)
        if not queue:
            return None
        return queue.pop(0) if len(queue) > 1 else queue[0]

    def requested_paths(self) -> list[str]:
        return [str(call["path"]) for call in self.calls]


def _response(
    status: int, body: str = "", headers: dict[str, str] | None = None
) -> AdapterHttpResponse:
    return AdapterHttpResponse(status_code=status, headers=headers or {}, body=body)


def _challenge(scheme: str = "Basic") -> AdapterHttpResponse:
    return _response(401, "", {"WWW-Authenticate": f'{scheme} realm="Hikvision"'})

# ------------------------------------------------------------------ parsing


def test_parse_device_info_namespaced_xml() -> None:
    info = parse_device_info(DEVICE_INFO_XML)
    assert isinstance(info, HikvisionDeviceInfo)
    assert info.device_name == "Front Door"
    assert info.model == "DS-2DE4425IW-DE"
    assert info.firmware == "V5.7.3"
    assert info.firmware_released == "build 210120"
    assert info.serial.startswith("DS-2DE4425")
    assert info.encoder_version == "V8.1"
    assert info.device_type == "IPCamera"
    assert info.raw["model"] == "DS-2DE4425IW-DE"


def test_parse_device_info_tolerates_malformed_xml() -> None:
    info = parse_device_info("<DeviceInfo><model>X")
    assert info == HikvisionDeviceInfo()
    assert parse_device_info("").model == ""


def test_parse_status_flattens_fields() -> None:
    status = parse_status(STATUS_XML)
    assert status["currentDeviceTime"].startswith("2026-12-07")
    assert status["deviceUpTime"] == "86400"
    assert parse_status("not xml") == {}


def test_parse_input_proxy_channels_never_reads_credentials() -> None:
    channels = parse_input_proxy_channels(INPUT_PROXY_XML)
    assert len(channels) == 2
    first = channels[0]
    assert first.channel_id == "1"
    assert first.name == "Camera 01"
    assert first.protocol == "ONVIF"
    assert first.ip_address == "10.0.0.11"
    assert first.manage_port == 80
    assert first.online is True
    assert "admin" not in str(first.to_dict())


def test_parse_streaming_channels() -> None:
    channels = parse_streaming_channels(STREAMING_XML)
    assert len(channels) == 2
    main = channels[0]
    assert main.channel_id == "101"
    assert main.codec == "H.264"
    assert (main.width, main.height) == (1920, 1080)
    assert main.max_frame_rate == 2500.0
    assert main.has_ptz is True
    assert main.audio_codec == "G.711ulaw"
    assert channels[1].has_ptz is False
    assert parse_streaming_channels("<broken") == []


def test_extract_capabilities_ptz_channels_and_codecs() -> None:
    info = parse_device_info(DEVICE_INFO_XML)
    caps = extract_capabilities(
        info, parse_status(STATUS_XML),
        parse_input_proxy_channels(INPUT_PROXY_XML),
        parse_streaming_channels(STREAMING_XML),
    )
    assert caps["ptz"]["present"] is True
    assert "model family indicates PTZ" in caps["ptz"]["evidence"]
    assert caps["channels"] == {"input_proxy": 2, "streaming": 2, "online_inputs": 1}
    assert caps["codecs"] == ["H.264", "H.265"]
    assert caps["audio_codecs"] == ["G.711ulaw"]
    assert caps["recorder"] is True
    assert "ptz" in caps["device_roles"]


def test_extract_capabilities_plain_camera_has_no_ptz() -> None:
    info = HikvisionDeviceInfo(model="DS-2CD2042WD-I")
    caps = extract_capabilities(info, {}, [], [])
    assert caps["ptz"]["present"] is False
    assert caps["device_roles"] == ["camera"]


# ------------------------------------------------------------------ fingerprint


def test_fingerprint_server_header() -> None:
    fp = fingerprint_response("/", {"Server": "App-webs/"}, "")
    assert fp.matched is True
    assert any("App-webs" in reason for reason in fp.reasons)


def test_fingerprint_isapi_path_and_schema() -> None:
    fp = fingerprint_response(ISAPI_DEVICE_INFO, {}, DEVICE_INFO_XML)
    assert fp.matched is True
    assert fp.confidence >= 0.4
    assert any("/ISAPI/" in reason for reason in fp.reasons)
    assert any("ISAPI" in reason for reason in fp.reasons)


def test_fingerprint_negative_for_generic_page() -> None:
    fp = fingerprint_response("/index.html", {"Server": "nginx"}, "<html><title>Router</title></html>")
    assert fp.matched is False
    assert fp.reasons == []


# ------------------------------------------------------------------ contract


def test_contract_declares_isapi_surfaces() -> None:
    contract = HikvisionISAPIAdapter.contract()
    assert contract["protocol_id"] == "hikvision_isapi"
    assert contract["schema_version"] == 1
    assert contract["intrusive_operations"] == []
    assert contract["intrusive_enabled"] is False
    assert contract["safe_read_only_operations"] == [
        "get_device_info", "get_device_status", "get_input_proxy_channels",
        "get_streaming_channels",
    ]
    assert "Hikvision" in contract["vendors"]
    assert contract["fixtures"]


def test_contract_does_not_assume_legacy_cgi_paths() -> None:
    contract = HikvisionISAPIAdapter.contract()
    joined = " ".join(contract["notes"])
    assert "legacy CGI paths are NOT assumed" in joined
    assert "/System/deviceInfo" not in contract["safe_read_only_operations"]
    assert "/cgi-bin/" not in contract["safe_read_only_operations"]


def test_model_family_matching() -> None:
    assert HikvisionISAPIAdapter.supports_model("DS-2CD2042WD-I") is True
    assert HikvisionISAPIAdapter.supports_model("DS-2DE4425IW-DE") is True
    assert HikvisionISAPIAdapter.supports_model("DS-7616NI-K2") is True
    assert HikvisionISAPIAdapter.supports_model("AXIS-P3265") is False
    assert HikvisionISAPIAdapter.supports_model("") is True


# ------------------------------------------------------------------ inspection


def _inspect(routes, credentials=None):
    fetcher = FakeFetcher(routes)
    adapter = HikvisionISAPIAdapter(fetch=fetcher)
    result = asyncio.run(
        adapter.inspect(AdapterTarget("10.0.0.10", 80, "http"), credentials)
    )
    return result, fetcher


def test_inspect_without_fetcher_records_an_error() -> None:
    result = asyncio.run(
        HikvisionISAPIAdapter().inspect(AdapterTarget("10.0.0.10", 80, "http"))
    )
    assert result.errors
    assert result.reachable is False


def test_inspect_auth_required_without_credentials() -> None:
    result, fetcher = _inspect({ISAPI_DEVICE_INFO: _challenge()})
    assert result.reachable is True
    assert result.auth_state == "required-not-supplied"
    assert result.authenticated is False
    assert result.model == ""
    # the four declared safe paths were attempted, nothing else
    assert set(fetcher.requested_paths()) <= set(SAFE_ISAPI_PATHS)
    assert fetcher.requested_paths()[0] == ISAPI_DEVICE_INFO


def test_inspect_with_credentials_parses_and_enriches() -> None:
    routes = {
        ISAPI_DEVICE_INFO: [_challenge(), _response(200, DEVICE_INFO_XML)],
        ISAPI_STATUS: _response(200, STATUS_XML),
        ISAPI_INPUT_PROXY_CHANNELS: _response(200, INPUT_PROXY_XML),
        ISAPI_STREAMING_CHANNELS: _response(200, STREAMING_XML),
    }
    result, fetcher = _inspect(routes, AdapterCredentials("admin", "secret"))
    assert result.authenticated is True
    assert result.auth_state == "basic"
    assert result.model == "DS-2DE4425IW-DE"
    assert result.firmware == "V5.7.3"
    assert result.capabilities["ptz"]["present"] is True
    assert result.capabilities["channels"]["streaming"] == 2
    assert result.evidence["device_info"]["model"] == "DS-2DE4425IW-DE"
    assert result.evidence["status"]["deviceUpTime"] == "86400"
    # the retry used the supplied credentials with the offered scheme
    retry = [call for call in fetcher.calls if call["credentials"] is not None]
    assert retry and retry[0]["auth"] is AuthScheme.BASIC
    # only declared ISAPI paths, never a legacy CGI path
    assert set(fetcher.requested_paths()) <= set(SAFE_ISAPI_PATHS)
    assert all(path != "/System/deviceInfo" for path in fetcher.requested_paths())


def test_inspect_anonymous_device_info_is_reported_as_exposure() -> None:
    routes = {ISAPI_DEVICE_INFO: _response(200, DEVICE_INFO_XML)}
    result, _fetcher = _inspect(routes)
    assert result.auth_state == "none"
    exposure = [o for o in result.observations if o.severity == "medium"]
    assert exposure and "exposed anonymously" in exposure[0].title
    assert exposure[0].confidence == "confirmed"


def test_inspect_records_status_of_every_path() -> None:
    routes = {
        ISAPI_DEVICE_INFO: _challenge(),
        ISAPI_STATUS: _response(404),
        ISAPI_INPUT_PROXY_CHANNELS: _response(404),
        ISAPI_STREAMING_CHANNELS: _response(404),
    }
    result, _fetcher = _inspect(routes)
    statuses = {entry["path"]: entry["status"] for entry in result.evidence["paths"]}
    assert statuses[ISAPI_DEVICE_INFO] == 401
    assert statuses[ISAPI_STATUS] == 404


def test_inspect_never_requests_anything_outside_the_safe_declaration() -> None:
    routes = {
        ISAPI_DEVICE_INFO: _challenge(),
        ISAPI_STATUS: _response(404),
        ISAPI_INPUT_PROXY_CHANNELS: _response(404),
        ISAPI_STREAMING_CHANNELS: _response(404),
    }
    _result, fetcher = _inspect(routes)
    for call in fetcher.calls:
        assert str(call["url"]).startswith("http://10.0.0.10:80")
        assert call["path"] in SAFE_ISAPI_PATHS
    # every request is a GET by construction: the fetcher has no method parameter
    contract = HikvisionISAPIAdapter.contract()
    assert contract["intrusive_operations"] == []
