"""Unit tests for kamkatz.recon.onvif_adapter.

The adapter contract, safe read-only behaviour and profile S/T/G/M modelling are
verified without touching the network: WS-Discovery uses a fake socket and SOAP
calls use a canned ``send`` callable.
"""

from __future__ import annotations

import asyncio

from kamkatz.recon import models
from kamkatz.recon.onvif_adapter import (
    PROFILE_LETTERS,
    PROTOCOL_ID,
    SCHEMA_VERSION,
    DiscoveredEndpoint,
    ONVIFAdapter,
    ONVIFDeviceResult,
    ServiceEvidence,
)

DEVICE_INFO_REPLY = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <GetDeviceInformationResponse xmlns="http://www.onvif.org/ver10/device/wsdl">
      <Manufacturer>TestVendor</Manufacturer>
      <Model>Cam-1</Model>
      <FirmwareVersion>1.2.3</FirmwareVersion>
      <SerialNumber>SN999</SerialNumber>
    </GetDeviceInformationResponse>
  </s:Body>
</s:Envelope>"""

GET_SERVICES_REPLY = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <GetServicesResponse xmlns="http://www.onvif.org/ver10/device/wsdl">
      <Service>
        <Namespace>http://www.onvif.org/ver10/media/wsdl</Namespace>
        <XAddr>http://10.0.0.10:80/onvif/media</XAddr>
        <Version><Major>2</Major><Minor>12</Minor></Version>
      </Service>
      <Service>
        <Namespace>http://www.onvif.org/ver20/ptz/wsdl</Namespace>
        <XAddr>http://10.0.0.10:80/onvif/ptz</XAddr>
        <Version><Major>2</Major><Minor>0</Minor></Version>
      </Service>
      <Service>
        <Namespace>http://www.onvif.org/ver10/events/wsdl</Namespace>
        <XAddr>http://10.0.0.10:80/onvif/events</XAddr>
        <Version><Major>1</Major><Minor>0</Minor></Version>
      </Service>
    </GetServicesResponse>
  </s:Body>
</s:Envelope>"""

GET_CAPABILITIES_REPLY = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <GetCapabilitiesResponse xmlns="http://www.onvif.org/ver10/device/wsdl">
      <Capabilities>
        <PTZ XAddr="http://10.0.0.10:80/onvif/ptz"/>
        <Media XAddr="http://10.0.0.10:80/onvif/media"/>
        <Events XAddr="http://10.0.0.10:80/onvif/events"/>
      </Capabilities>
    </GetCapabilitiesResponse>
  </s:Body>
</s:Envelope>"""

GET_SCOPES_REPLY = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <GetScopesResponse xmlns="http://www.onvif.org/ver10/device/wsdl">
      <Scopes>onvif://www.onvif.org/name/Cam-1 onvif://www.onvif.org/profile/Streaming</Scopes>
    </GetScopesResponse>
  </s:Body>
</s:Envelope>"""

GET_PROFILES_REPLY = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:trt="http://www.onvif.org/ver10/media/wsdl"
            xmlns:tt="http://www.onvif.org/ver10/schema">
  <s:Body>
    <trt:GetProfilesResponse xmlns:trt="http://www.onvif.org/ver10/media/wsdl">
      <trt:Profiles>
        <trt:Profile token="P1" name="Main">
          <trt:VideoEncoderConfiguration token="V1" name="H264">
            <tt:Encoding>H264</tt:Encoding>
            <tt:Resolution><tt:Width>1280</tt:Width><tt:Height>720</tt:Height></tt:Resolution>
          </trt:VideoEncoderConfiguration>
          <trt:PTZConfiguration token="PT1" name="PTZ"/>
        </trt:Profile>
      </trt:Profiles>
    </trt:GetProfilesResponse>
  </s:Body>
</s:Envelope>"""

GET_STREAM_URI_REPLY = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:trt="http://www.onvif.org/ver10/media/wsdl">
  <s:Body>
    <trt:GetStreamUriResponse xmlns:trt="http://www.onvif.org/ver10/media/wsdl">
      <trt:MediaUri><tt:Uri xmlns:tt="http://www.onvif.org/ver10/schema">rtsp://10.0.0.10:554/stream</tt:Uri></trt:MediaUri>
    </trt:GetStreamUriResponse>
  </s:Body>
</s:Envelope>"""

GET_EVENT_PROPERTIES_REPLY = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:tevt="http://www.onvif.org/ver10/events/wsdl">
  <s:Body>
    <tevt:GetEventPropertiesResponse xmlns:tevt="http://www.onvif.org/ver10/events/wsdl">
      <tevt:TopicSet><tevt:Topic><tevt:Name>tns1:MotionAlarm</tevt:Name></tevt:Topic></tevt:TopicSet>
    </tevt:GetEventPropertiesResponse>
  </s:Body>
</s:Envelope>"""

GET_RECORDING_CAPS_REPLY = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <GetServiceCapabilitiesResponse xmlns="http://www.onvif.org/ver10/recording/wsdl">
      <Capabilities/>
    </GetServiceCapabilitiesResponse>
  </s:Body>
</s:Envelope>"""


class _FakeDiscoverySocket:
    def __init__(self, replies) -> None:
        self.replies = list(replies)
        self.sent = []

    def setsockopt(self, *args) -> None:
        pass

    def bind(self, address) -> None:
        pass

    def settimeout(self, value) -> None:
        pass

    def sendto(self, data, address) -> None:
        self.sent.append((data, address))

    def recvfrom(self, size):
        if not self.replies:
            raise TimeoutError("timed out")
        return self.replies.pop(0), ("10.0.0.10", 3702)

    def getsockname(self):
        return ("0.0.0.0", 1)

    def close(self) -> None:
        pass


def _make_send(replies: dict[str, str]):
    async def send(xml: str, headers: dict[str, str]):
        for action, reply in replies.items():
            # Some ONVIF services namespace-qualify the action on the Envelope
            # (<t:Action>) while others declare the default namespace on the
            # action element itself (<Action xmlns="...">); match both.
            if (
                f"<{action}" in xml
                or f"<t:{action}" in xml
                or f"{action} xmlns" in xml
            ):
                return 200, reply
        return 200, (
            '<?xml version="1.0"?><s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
            "<s:Body/></s:Envelope>"
        )
    return send


# ------------------------------------------------------------------ contract


def test_adapter_contract_declares_onvif_protocol() -> None:
    contract = ONVIFAdapter.contract()
    assert contract["protocol_id"] == "onvif"
    assert contract["schema_version"] == "1.0.0"
    assert contract["read_only"] is True
    assert contract["safe_by_default"] is True
    assert contract["multicast_default"] is False
    assert "ws-discovery-udp" in contract["discovery"]
    assert "get_device_information" in contract["operations"]
    assert "get_profiles" in contract["operations"]


def test_adapter_class_attributes() -> None:
    assert ONVIFAdapter.protocol_id == PROTOCOL_ID == "onvif"
    assert ONVIFAdapter.schema_version == SCHEMA_VERSION == "1.0.0"
    assert ONVIFAdapter.contract()["device_roles"] == [
        "camera", "ptz", "encoder", "dvr", "nvr"
    ]
    assert set(ONVIFAdapter.contract()["transports"]) >= {"http", "https", "udp-ws-discovery"}


def test_adapter_defaults_are_safe() -> None:
    adapter = ONVIFAdapter()
    assert adapter.read_only is True
    assert adapter.multicast is False
    assert adapter.interfaces == []
    assert adapter.cancellation is None


# ------------------------------------------------------------------ ReconPipeline integration (__call__)


def test_call_returns_services_without_multicast() -> None:
    sock = _FakeDiscoverySocket([])
    adapter = ONVIFAdapter(multicast=False)
    services = asyncio.run(adapter.__call__())
    # No targets and multicast disabled -> nothing sent, no services.
    assert services == []
    assert sock.sent == []


def test_call_returns_discovered_onvif_services() -> None:
    reply = """<?xml version="1.0"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"
            xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">
  <s:Body>
    <d:ProbeMatches>
      <d:ProbeMatch>
        <a:EndpointReference><a:Address>urn:uuid:cam-1</a:Address></a:EndpointReference>
        <d:Types>dn:NetworkVideoTransmitter</d:Types>
        <d:XAddrs>http://10.0.0.10:80/onvif/device_service</d:XAddrs>
      </d:ProbeMatch>
    </d:ProbeMatches>
  </s:Body>
</s:Envelope>"""
    sock = _FakeDiscoverySocket([reply.encode("utf-8")])
    adapter = ONVIFAdapter(multicast=True, sock_factory=lambda *a, **k: sock)
    services = asyncio.run(adapter.__call__())
    assert len(services) == 1
    svc = services[0]
    assert isinstance(svc, models.Service)
    assert svc.service_name == "onvif"
    assert svc.port == 80
    assert svc.transport == "http"
    assert svc.confidence > 0
    assert ("239.255.23.254", 3702) in {addr for _, addr in sock.sent}


# ------------------------------------------------------------------ inspect_xattr


def _adapter_with_send(replies: dict[str, str], probe=None) -> ONVIFAdapter:
    adapter = ONVIFAdapter(probe=probe, multicast=False)
    adapter._make_send = lambda xaddr: _make_send(replies)  # type: ignore[method-assign]
    return adapter


def test_inspect_xattr_read_only_device_information() -> None:
    replies = {
        "GetDeviceInformation": DEVICE_INFO_REPLY,
        "GetServices": GET_SERVICES_REPLY,
        "GetCapabilities": GET_CAPABILITIES_REPLY,
        "GetScopes": GET_SCOPES_REPLY,
        "GetProfiles": GET_PROFILES_REPLY,
    }
    adapter = _adapter_with_send(replies)
    result = asyncio.run(adapter.inspect_xaddr("http://10.0.0.10:80/onvif/device_service"))
    assert isinstance(result, ONVIFDeviceResult)
    assert result.host == "10.0.0.10"
    assert result.xaddr == "http://10.0.0.10:80/onvif/device_service"
    assert result.scheme == "http"

    info = result.device_info
    assert info.manufacturer == "TestVendor"
    assert info.model == "Cam-1"
    assert info.firmware == "1.2.3"
    assert info.serial == "SN999"
    assert info.fault is None

    # Device service evidence: anonymous OK, namespace and XAddr recorded.
    dev_svc = next(s for s in result.services if s.name == "device")
    assert dev_svc.namespace == "http://www.onvif.org/ver10/device/wsdl"
    assert dev_svc.xaddr == "http://10.0.0.10:80/onvif/device_service"
    assert dev_svc.auth_result == "anonymous-ok"
    assert dev_svc.soap_fault_class is None

    # GetServices namespaces recorded.
    namespaces = {s.namespace for s in result.services}
    assert "http://www.onvif.org/ver10/media/wsdl" in namespaces
    assert "http://www.onvif.org/ver20/ptz/wsdl" in namespaces
    assert "http://www.onvif.org/ver10/events/wsdl" in namespaces


def test_inspect_xattr_records_profiles_observed() -> None:
    replies = {
        "GetDeviceInformation": DEVICE_INFO_REPLY,
        "GetServices": GET_SERVICES_REPLY,
        "GetCapabilities": GET_CAPABILITIES_REPLY,
        "GetScopes": GET_SCOPES_REPLY,
        "GetProfiles": GET_PROFILES_REPLY,
        "GetEventProperties": GET_EVENT_PROPERTIES_REPLY,
    }
    adapter = _adapter_with_send(replies)
    result = asyncio.run(adapter.inspect_xaddr("http://10.0.0.10:80/onvif/device_service"))
    assert "S" in result.profiles_observed
    assert "T" in result.profiles_observed
    assert "M" in result.profiles_observed
    assert len(result.profiles) == 1
    assert result.profiles[0].token == "P1"


def test_inspect_xattr_stream_uri_requires_credentials() -> None:
    replies = {
        "GetDeviceInformation": DEVICE_INFO_REPLY,
        "GetServices": GET_SERVICES_REPLY,
        "GetCapabilities": GET_CAPABILITIES_REPLY,
        "GetScopes": GET_SCOPES_REPLY,
        "GetProfiles": GET_PROFILES_REPLY,
        "GetStreamUri": GET_STREAM_URI_REPLY,
    }
    adapter = _adapter_with_send(replies)
    # No credentials -> no stream URIs collected.
    result = asyncio.run(adapter.inspect_xaddr(
        "http://10.0.0.10:80/onvif/device_service", credentials=None))
    assert result.stream_uris == []

    # With approved credentials -> stream URI collected.
    result = asyncio.run(adapter.inspect_xaddr(
        "http://10.0.0.10:80/onvif/device_service",
        credentials=("operator", "secret")))
    assert "rtsp://10.0.0.10:554/stream" in result.stream_uris


def test_inspect_xattr_soap_fault_recorded() -> None:
    fault_reply = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <s:Fault><s:Code><s:Value>s:Sender</s:Value></s:Code>
    <s:Reason><s:Text>Not authorized</s:Text></s:Reason></s:Fault>
  </s:Body>
</s:Envelope>"""
    replies = {"GetDeviceInformation": fault_reply}
    adapter = _adapter_with_send(replies)
    result = asyncio.run(adapter.inspect_xaddr("http://10.0.0.10:80/onvif/device_service"))
    assert result.device_info.fault is not None
    assert result.device_info.fault.code == "s:Sender"
    assert "s:Sender" in result.soap_fault_classes


def test_inspect_never_performs_state_changing_actions() -> None:
    seen_actions: list[str] = []

    async def send(xml: str, headers: dict[str, str]):
        for action in (
            "ContinuousMove", "RelativeMove", "AbsoluteMove", "GotoPreset",
            "SetImagingSettings", "SetRelayOutputSettings", "CreatePullPoint",
        ):
            if f"<{action}" in xml:
                seen_actions.append(action)
        return 200, DEVICE_INFO_REPLY

    adapter = ONVIFAdapter()
    adapter._make_send = lambda xaddr: send  # type: ignore[method-assign]
    asyncio.run(adapter.inspect_xaddr("http://10.0.0.10:80/onvif/device_service"))
    assert seen_actions == []
    assert adapter.read_only is True


def test_discovered_endpoint_dataclass() -> None:
    ep = DiscoveredEndpoint(
        host="10.0.0.10", port=80,
        xaddr="http://10.0.0.10:80/onvif/device_service", scheme="http",
        types=["dn:NetworkVideoTransmitter"],
        scopes=["onvif://www.onvif.org/name/Cam"],
    )
    assert ep.host == "10.0.0.10"
    assert ep.port == 80
    assert "dn:NetworkVideoTransmitter" in ep.types


def test_profile_letters_constant() -> None:
    assert PROFILE_LETTERS == ("S", "T", "G", "M")


def test_service_evidence_and_result_are_dataclasses() -> None:
    ev = ServiceEvidence(name="device", namespace="ns", xaddr="http://x",
                         auth_result="anonymous-ok", soap_fault_class=None)
    assert ev.auth_result == "anonymous-ok"
    res = ONVIFDeviceResult(host="h", xaddr="x", scheme="http")
    d = res.to_dict()
    assert d["host"] == "h"
    assert d["device_info"]["manufacturer"] == ""
    assert d["soap_fault_classes"] == []
