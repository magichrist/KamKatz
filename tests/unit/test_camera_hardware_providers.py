"""Code-only tests for provider normalization using injected fake transports."""

from __future__ import annotations

import xml.etree.ElementTree as ET

from kamkatz.camera.hardware.capabilities import (
    CAPABILITY_DAY_NIGHT,
    CAPABILITY_IR_CUT,
    CAPABILITY_IR_ILLUMINATOR,
    CapabilityCategory,
    DiscoveryStatus,
)
from kamkatz.camera.hardware.models import OperationOutcome, OperationRequest
from kamkatz.camera.hardware.providers.hikvision import (
    CAPABILITY_PTZ,
    CAPABILITY_PTZ_STOP,
    HikvisionProvider,
)
from kamkatz.camera.hardware.providers.onvif_ptz import ONVIFPTZProvider
from kamkatz.recon.adapters.base import AdapterHttpResponse

SOAP = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
    "<s:Body>{body}</s:Body></s:Envelope>"
)
PTZ_NS = "http://www.onvif.org/ver20/ptz/wsdl"

GET_NODES = SOAP.format(
    body=(
        f'<t:PTZNode xmlns:t="{PTZ_NS}" token="node-1" name="Main">'
        "<t:SupportedPTZSpaces>"
        "<t:PanTiltPositionSpace>"
        "<t:URI>http://www.onvif.org/ver10/tptz/PanTiltSpaces/PositionGenericSpace</t:URI>"
        "<t:XRange>-1 1</t:XRange><t:YRange>-1 1</t:YRange>"
        "</t:PanTiltPositionSpace>"
        "<t:ZoomPositionSpace>"
        "<t:URI>http://www.onvif.org/ver10/tptz/ZoomSpaces/PositionGenericSpace</t:URI>"
        "<t:XRange>0 10</t:XRange>"
        "</t:ZoomPositionSpace>"
        "</t:SupportedPTZSpaces>"
        "</t:PTZNode>"
    )
)
GET_STATUS = SOAP.format(
    body=(
        f'<t:GetStatusResponse xmlns:t="{PTZ_NS}"><t:PTZStatus><t:Position>'
        '<t:PanTilt x="0.1" y="0.2"/><t:Zoom x="0.3"/>'
        "</t:Position><t:MoveStatus><t:PanTilt>IDLE</t:PanTilt></t:MoveStatus>"
        "</t:PTZStatus></t:GetStatusResponse>"
    )
)
GET_PRESETS = SOAP.format(
    body=(
        f'<t:GetPresetsResponse xmlns:t="{PTZ_NS}">'
        '<t:Preset token="1"><t:Name>Home</t:Name></t:Preset>'
        '<t:Preset token="2"><t:Name>Gate</t:Name></t:Preset>'
        "</t:GetPresetsResponse>"
    )
)
OK = SOAP.format(body="<t:ResponseStatus>OK</t:ResponseStatus>")


class FakeOnvifSend:
    """Route canned ONVIF SOAP replies by action name; record every request."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, dict[str, str]]] = []

    async def __call__(self, xml: str, headers: dict[str, str]) -> tuple[int, str]:
        self.requests.append((xml, headers))
        if "GetNodes" in xml:
            return 200, GET_NODES
        if "GetStatus" in xml:
            return 200, GET_STATUS
        if "GetPresets" in xml:
            return 200, GET_PRESETS
        if "ContinuousMove" in xml or "GotoPreset" in xml or "Stop" in xml:
            return 200, OK
        return 200, SOAP.format(body="")

    def actions(self) -> list[str]:
        names = []
        for xml, _headers in self.requests:
            root = ET.fromstring(xml)
            for element in root.iter():
                local = element.tag.rsplit("}", 1)[-1]
                if local in (
                    "GetNodes",
                    "GetStatus",
                    "GetPresets",
                    "ContinuousMove",
                    "Stop",
                    "GotoPreset",
                ):
                    names.append(local)
        return names


async def _no_sleep(_seconds: float) -> None:
    return None


# ------------------------------------------------------------------ ONVIF PTZ


async def test_onvif_ptz_discovery_keeps_capabilities_distinct() -> None:
    send = FakeOnvifSend()
    provider = ONVIFPTZProvider("http://192.0.2.10/onvif/ptz", send, sleep=_no_sleep)
    capabilities = {cap.capability_id: cap for cap in await provider.discover_controls()}
    assert set(capabilities) == {CAPABILITY_PTZ, CAPABILITY_PTZ_STOP, "ptz-presets"}
    assert capabilities[CAPABILITY_PTZ].discovery_status is DiscoveryStatus.OBSERVED
    assert capabilities[CAPABILITY_PTZ].category is CapabilityCategory.PTZ
    assert capabilities[CAPABILITY_PTZ].current_value == {"pan": 0.1, "tilt": 0.2, "zoom": 0.3}
    assert capabilities[CAPABILITY_PTZ_STOP].writable is True
    # No IR or day/night capability is claimed from ONVIF PTZ discovery.
    assert CAPABILITY_IR_CUT not in capabilities
    assert CAPABILITY_IR_ILLUMINATOR not in capabilities
    assert CAPABILITY_DAY_NIGHT not in capabilities


async def test_onvif_ptz_move_is_bounded_and_always_stopped() -> None:
    send = FakeOnvifSend()
    provider = ONVIFPTZProvider("http://192.0.2.10/onvif/ptz", send, sleep=_no_sleep)
    await provider.discover_controls()
    send.requests.clear()

    rejected = await provider.execute_operation(
        OperationRequest(CAPABILITY_PTZ, {"pan": 0.5}, confirm=True)
    )
    assert rejected.outcome is OperationOutcome.REJECTED
    assert "duration" in rejected.reason
    assert "ContinuousMove" not in send.actions()

    result = await provider.execute_operation(
        OperationRequest(CAPABILITY_PTZ, {"pan": 0.5, "duration": 0.5}, confirm=True)
    )
    assert result.outcome is OperationOutcome.ACCEPTED
    actions = send.actions()
    assert "ContinuousMove" in actions
    assert actions.index("Stop") > actions.index("ContinuousMove")


async def test_onvif_ptz_rejects_unknown_control_and_keeps_raw_evidence() -> None:
    send = FakeOnvifSend()
    provider = ONVIFPTZProvider("http://192.0.2.10/onvif/ptz", send, sleep=_no_sleep)
    await provider.discover_controls()
    result = await provider.execute_operation(
        OperationRequest("wiper", "on", confirm=True)
    )
    assert result.outcome is OperationOutcome.REJECTED
    assert "unsupported" in result.reason
    exchanges = provider.diagnostics.exchanges
    assert exchanges
    assert any("GetNodes" in exchange.request for exchange in exchanges)


# ------------------------------------------------------------------ Hikvision


def _response(status: int, body: str = "") -> AdapterHttpResponse:
    return AdapterHttpResponse(status_code=status, body=body, headers={})


def _xml_text(xml: str, name: str) -> str:
    root = ET.fromstring(xml)
    for element in root.iter():
        if element.tag.rsplit("}", 1)[-1] == name and element.text:
            return element.text.strip()
    return ""


class FakeHttpTransport:
    """Injected vendor transport; delegates to a handler and records requests."""

    def __init__(self, handler) -> None:
        self.handler = handler
        self.requests: list[tuple[str, str, str | None]] = []

    async def __call__(
        self,
        method: str,
        url: str,
        *,
        credentials=None,
        auth=None,
        headers=None,
        body=None,
    ) -> AdapterHttpResponse | None:
        self.requests.append((method, url, body))
        return self.handler(method, url, body)


CANARY = "canary-HW-SECRET-9"

PTZ_STATUS_XML = (
    "<PTZStatus><AbsoluteHigh><azimuth>10.5</azimuth>"
    "<elevation>-2.0</elevation><absoluteZoom>3.0</absoluteZoom></AbsoluteHigh></PTZStatus>"
)


def _hikvision_handler(state: dict[str, str]):
    def handler(method: str, url: str, body: str | None) -> AdapterHttpResponse:
        if url.endswith("/ISAPI/PTZCtrl/channels/1/status"):
            return _response(200, PTZ_STATUS_XML)
        if url.endswith("/ISAPI/PTZCtrl/channels/1/continuous"):
            return _response(200, "<ResponseStatus/>")
        if url.endswith("/ISAPI/Image/channels/1/irCutFilter"):
            if method == "GET":
                return _response(
                    200,
                    "<IrcutFilter><IrcutFilterType>"
                    f"{state['ircut']}</IrcutFilterType><note>{CANARY}</note></IrcutFilter>",
                )
            state["ircut"] = _xml_text(body or "", "IrcutFilterType")
            return _response(200, "<ResponseStatus><statusCode>1</statusCode></ResponseStatus>")
        if url.endswith("/ISAPI/Image/channels/1/SupplementLight"):
            if method == "GET":
                return _response(
                    200,
                    "<SupplementLight><supplementLightMode>"
                    f"{state['light']}</supplementLightMode></SupplementLight>",
                )
            state["light"] = _xml_text(body or "", "supplementLightMode")
            return _response(200, "<ResponseStatus/>")
        return _response(404, "not found")

    return handler


def _hikvision_provider() -> tuple[HikvisionProvider, FakeHttpTransport, dict[str, str]]:
    state = {"ircut": "day", "light": "auto"}
    transport = FakeHttpTransport(_hikvision_handler(state))
    provider = HikvisionProvider("http://192.0.2.10", transport, sleep=_no_sleep)
    provider.diagnostics.add_secret(CANARY)
    return provider, transport, state


async def test_hikvision_normalizes_ir_controls_without_conflating_them() -> None:
    provider, _transport, _state = _hikvision_provider()
    capabilities = {cap.capability_id: cap for cap in await provider.discover_controls()}
    assert capabilities[CAPABILITY_IR_CUT].category is CapabilityCategory.IR_CUT
    assert capabilities[CAPABILITY_IR_ILLUMINATOR].category is CapabilityCategory.IR_ILLUMINATOR
    assert capabilities[CAPABILITY_DAY_NIGHT].category is CapabilityCategory.DAY_NIGHT
    assert capabilities[CAPABILITY_DAY_NIGHT].discovery_status is DiscoveryStatus.UNSUPPORTED
    assert capabilities[CAPABILITY_IR_CUT].current_value == "day"
    assert capabilities[CAPABILITY_IR_ILLUMINATOR].current_value == "auto"
    assert capabilities[CAPABILITY_PTZ].current_value == {"pan": 10.5, "tilt": -2.0, "zoom": 3.0}


async def test_hikvision_write_is_read_back_and_promoted_to_verified() -> None:
    provider, transport, state = _hikvision_provider()
    await provider.discover_controls()
    result = await provider.execute_operation(
        OperationRequest(CAPABILITY_IR_CUT, "night", confirm=True)
    )
    assert result.outcome is OperationOutcome.ACCEPTED
    assert result.readback == "night"
    assert state["ircut"] == "night"
    assert transport.requests[-2][0] == "PUT"
    capability = next(
        cap for cap in provider.capabilities() if cap.capability_id == CAPABILITY_IR_CUT
    )
    assert capability.discovery_status is DiscoveryStatus.VERIFIED


async def test_hikvision_unsupported_write_is_rejected_explicitly() -> None:
    provider, _transport, _state = _hikvision_provider()
    await provider.discover_controls()
    result = await provider.execute_operation(
        OperationRequest(CAPABILITY_DAY_NIGHT, "night", confirm=True)
    )
    assert result.outcome is OperationOutcome.REJECTED
    assert "not supported" in result.reason


async def test_hikvision_raw_evidence_is_kept_but_redacted() -> None:
    provider, _transport, _state = _hikvision_provider()
    await provider.discover_controls()
    exported = provider.diagnostics.export()
    assert exported
    text = str(exported)
    assert "/ISAPI/Image/channels/1/irCutFilter" in text
    assert CANARY not in text


async def test_hikvision_ptz_move_is_stopped_after_the_bounded_duration() -> None:
    provider, transport, _state = _hikvision_provider()
    await provider.discover_controls()
    transport.requests.clear()
    result = await provider.execute_operation(
        OperationRequest(
            CAPABILITY_PTZ, {"pan": 0.5, "duration": 0.2}, confirm=True
        )
    )
    assert result.outcome is OperationOutcome.ACCEPTED
    puts = [body for method, _url, body in transport.requests if method == "PUT"]
    assert any("<Pan>50</Pan>" in (body or "") for body in puts)
    assert any("<Pan>0</Pan>" in (body or "") for body in puts)
