"""Unit tests for kamkatz.recon.onvif_device_mgmt.

All SOAP exchanges are served by canned ``send`` callables; no sockets are
opened and no device is contacted.
"""

from __future__ import annotations

import asyncio

from kamkatz.recon.onvif_device_mgmt import (
    Capabilities,
    DeviceManagementClient,
    SOAPFault,
    parse_soap_fault,
    ws_username_token,
)

DEVICE_INFO_XML = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <GetDeviceInformationResponse xmlns="http://www.onvif.org/ver10/device/wsdl">
      <Manufacturer>Axis Communications</Manufacturer>
      <Model>M3065-V</Model>
      <FirmwareVersion>9.80.1</FirmwareVersion>
      <SerialNumber>ABCD12345678</SerialNumber>
      <HardwareId>AXIS-M3065-V</HardwareId>
    </GetDeviceInformationResponse>
  </s:Body>
</s:Envelope>"""

GET_SERVICES_XML = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <GetServicesResponse xmlns="http://www.onvif.org/ver10/device/wsdl">
      <Service>
        <Namespace>http://www.onvif.org/ver10/device/wsdl</Namespace>
        <XAddr>http://10.0.0.10:80/onvif/device_service</XAddr>
        <Version><Major>1</Major><Minor>40</Minor></Version>
      </Service>
      <Service>
        <Namespace>http://www.onvif.org/ver10/media/wsdl</Namespace>
        <XAddr>http://10.0.0.10:80/onvif/media</XAddr>
        <Version><Major>2</Major><Minor>12</Minor></Version>
      </Service>
    </GetServicesResponse>
  </s:Body>
</s:Envelope>"""

GET_CAPABILITIES_XML = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <GetCapabilitiesResponse xmlns="http://www.onvif.org/ver10/device/wsdl">
      <Capabilities>
        <Network XAddr="http://10.0.0.10:80/onvif/device_service">
          <IPVersion>IPv4</IPVersion>
        </Network>
        <PTZ XAddr="http://10.0.0.10:80/onvif/ptz">
          <EFlip>STOP</EFlip>
        </PTZ>
        <Media XAddr="http://10.0.0.10:80/onvif/media"/>
      </Capabilities>
    </GetCapabilitiesResponse>
  </s:Body>
</s:Envelope>"""

SOAP_FAULT_XML = """<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <s:Fault>
      <s:Code>
        <s:Value>s:Sender</s:Value>
        <s:Subcode><s:Value>env:Sender</s:Value></s:Subcode>
      </s:Code>
      <s:Reason><s:Text>Not authorized</s:Text></s:Reason>
      <s:Detail><tx:Error xmlns:tx="x"/>detail</s:Detail>
    </s:Fault>
  </s:Body>
</s:Envelope>"""


def _client(reply: str) -> DeviceManagementClient:
    async def send(xml: str, headers: dict[str, str]):
        return 200, reply
    return DeviceManagementClient("http://10.0.0.10:80/onvif/device_service", send)


def test_get_device_information_parses_all_fields() -> None:
    client = _client(DEVICE_INFO_XML)
    info = asyncio.run(client.get_device_information())
    assert info.fault is None
    assert info.manufacturer == "Axis Communications"
    assert info.model == "M3065-V"
    assert info.firmware == "9.80.1"
    assert info.serial == "ABCD12345678"
    assert info.hardware_id == "AXIS-M3065-V"


def test_get_device_information_unauthenticated_succeeds() -> None:
    client = _client(DEVICE_INFO_XML)
    info = asyncio.run(client.get_device_information(credentials=None))
    assert info.manufacturer == "Axis Communications"


def test_get_services_returns_namespaces_xaddrs_versions() -> None:
    client = _client(GET_SERVICES_XML)
    result = asyncio.run(client.get_services())
    assert result.fault is None
    assert len(result.services) == 2
    dev, media = result.services
    assert dev.namespace == "http://www.onvif.org/ver10/device/wsdl"
    assert dev.xaddr == "http://10.0.0.10:80/onvif/device_service"
    assert dev.version_major == 1 and dev.version_minor == 40
    assert media.namespace == "http://www.onvif.org/ver10/media/wsdl"
    assert media.xaddr == "http://10.0.0.10:80/onvif/media"
    assert media.version_major == 2 and media.version_minor == 12


def test_get_capabilities_parses_categories_and_xaddrs() -> None:
    client = _client(GET_CAPABILITIES_XML)
    result = asyncio.run(client.get_capabilities())
    assert result.fault is None
    caps = result.capabilities
    assert caps.network.get("IPVersion") == "IPv4"
    assert caps.xaddrs.get("Network") == "http://10.0.0.10:80/onvif/device_service"
    assert caps.xaddrs.get("PTZ") == "http://10.0.0.10:80/onvif/ptz"
    assert caps.xaddrs.get("Media") == "http://10.0.0.10:80/onvif/media"
    assert caps.to_dict()["fault"] is None


def test_parse_soap_fault_extracts_code_reason_detail() -> None:
    fault = parse_soap_fault(SOAP_FAULT_XML)
    assert fault is not None
    assert fault.code == "s:Sender"
    assert fault.subcode == "env:Sender"
    assert fault.reason == "Not authorized"
    assert "detail" in fault.detail


def test_parse_soap_fault_no_fault_returns_none() -> None:
    assert parse_soap_fault(DEVICE_INFO_XML) is None
    assert parse_soap_fault("not xml") is None


def test_get_device_information_records_fault() -> None:
    client = _client(SOAP_FAULT_XML)
    info = asyncio.run(client.get_device_information())
    assert info.fault is not None
    assert info.fault.code == "s:Sender"
    assert info.manufacturer == ""


def test_get_services_records_fault() -> None:
    client = _client(SOAP_FAULT_XML)
    result = asyncio.run(client.get_services())
    assert result.fault is not None
    assert result.services == []


def test_get_capabilities_records_fault() -> None:
    client = _client(SOAP_FAULT_XML)
    result = asyncio.run(client.get_capabilities())
    assert result.capabilities.fault is not None
    assert result.capabilities.fault.code == "s:Sender"


def test_ws_username_token_shape() -> None:
    header = ws_username_token("admin", "1234")
    assert "<Username>admin</Username>" in header
    digest_type = (
        "http://docs.oasis-open.org/wss/2004/01/"
        "oasis-200401-wss-username-token-profile-1.0#PasswordDigest"
    )
    assert f'Type="{digest_type}"' in header
    assert "<Nonce" in header
    assert "<Created" in header
    assert 's:mustUnderstand="1"' in header


def test_ws_username_token_different_passwords_produce_different_digests() -> None:
    a = ws_username_token("admin", "pass-a")
    b = ws_username_token("admin", "pass-b")
    assert a != b


def test_capabilities_to_dict_is_serializable() -> None:
    caps = Capabilities()
    caps.network = {"IPVersion": "IPv4"}
    caps.xaddrs["Network"] = "http://10.0.0.10:80/onvif/device_service"
    data = caps.to_dict()
    assert data["network"] == {"IPVersion": "IPv4"}
    assert data["xaddrs"]["Network"] == "http://10.0.0.10:80/onvif/device_service"
    assert data["fault"] is None


def test_soap_fault_is_dataclass() -> None:
    f = SOAPFault(code="s:Receiver", reason="internal error")
    assert f.code == "s:Receiver"
    assert f.reason == "internal error"
    assert f.detail == ""
