"""Unit tests for kamkatz.recon.snmp: read-only SNMP inventory.

No real network is used: SNMPClient._blocking_exchange is monkeypatched to
return canned BER responses.  SNMP is never probed without an explicit
community string.  No documentation is read and no sockets are opened.
"""

from __future__ import annotations

import pytest

from kamkatz.recon import snmp
from kamkatz.recon.snmp import (
    OID_SYS_DESCR,
    OID_SYS_NAME,
    OID_SYS_OBJECT_ID,
    SNMPInventory,
    _decode_oid,
    _encode_get_request,
    _encode_integer,
    _encode_length,
    _encode_octet_string,
    _encode_oid,
    _parse_get_response,
    _read_integer,
    system_inventory,
)

# ------------------------------------------------------------------ BER encoding primitives


def test_encode_integer_round_trip() -> None:
    for value in (0, 1, 127, 128, 255, 256, 65535):
        encoded = _encode_integer(value)
        assert encoded[0] == 0x02
        assert _read_integer(encoded[2:]) == value


def test_encode_oid_round_trip() -> None:
    for oid in ("1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.5.0", "0.1.2", "1.2.840.113554"):
        encoded = _encode_oid(oid)
        assert encoded[0] == 0x06
        assert _decode_oid(encoded[2:]) == oid


def test_encode_octet_string() -> None:
    encoded = _encode_octet_string(b"public")
    assert encoded[0] == 0x04
    assert encoded[2:] == b"public"


def test_encode_get_request_structure() -> None:
    req = _encode_get_request(42, "public", [OID_SYS_DESCR, OID_SYS_NAME])
    assert req[0] == 0x30  # SEQUENCE
    # version INTEGER 1 (v2c), community "public", then PDU
    assert b"\x04\x06public" in req


# ------------------------------------------------------------------ response parsing


def _build_get_response(values: dict[str, str], request_id: int = 1) -> bytes:
    varbinds = b""
    for oid, value in values.items():
        inner = _encode_oid(oid) + _encode_octet_string(value.encode("utf-8"))
        varbinds += bytes([0x30]) + _encode_length(len(inner)) + inner
    varbind_seq = bytes([0x30]) + _encode_length(len(varbinds)) + varbinds
    pdu_body = _encode_integer(request_id) + _encode_integer(0) + _encode_integer(0) + varbind_seq
    pdu = bytes([0xA2]) + _encode_length(len(pdu_body)) + pdu_body  # GetResponse-PDU
    community = _encode_octet_string(b"public")
    version = _encode_integer(1)  # SNMPv2c
    message = version + community + pdu
    return bytes([0x30]) + _encode_length(len(message)) + message


def test_parse_get_response_returns_values() -> None:
    values = {OID_SYS_DESCR: "Test Camera v1", OID_SYS_NAME: "cam-1"}
    parsed = _parse_get_response(_build_get_response(values))
    assert parsed[OID_SYS_DESCR] == "Test Camera v1"
    assert parsed[OID_SYS_NAME] == "cam-1"


def test_parse_get_response_malformed_returns_empty() -> None:
    assert _parse_get_response(b"") == {}
    assert _parse_get_response(b"\x00\x01\x02") == {}


# ------------------------------------------------------------------ system_inventory


@pytest.mark.asyncio
async def test_system_inventory_no_credentials_is_not_attempted_meaningfully() -> None:
    inventory = await system_inventory("10.0.0.1", community=None)
    assert isinstance(inventory, SNMPInventory)
    assert inventory.attempted is True
    assert inventory.error == "no community string supplied"
    assert inventory.sys_descr == ""
    assert inventory.interfaces == []


@pytest.mark.asyncio
async def test_system_inventory_reads_system_objects(monkeypatch) -> None:
    canned = _build_get_response(
        {
            OID_SYS_DESCR: "IPCamera/1.2 (Linux)",
            OID_SYS_NAME: "cam-lobby",
            OID_SYS_OBJECT_ID: "1.3.6.1.4.1.9999.1",
            "1.3.6.1.2.1.2.1.0": "2",
        }
    )

    def fake_blocking(self, request: bytes) -> bytes:
        assert request[0] == 0x30  # a GET request
        return canned

    monkeypatch.setattr(snmp.SNMPClient, "_blocking_exchange", fake_blocking)

    inventory = await system_inventory("10.0.0.1", community="public")
    assert inventory.attempted is True
    assert inventory.error == ""
    assert inventory.sys_descr == "IPCamera/1.2 (Linux)"
    assert inventory.sys_name == "cam-lobby"
    assert inventory.sys_object_id == "1.3.6.1.4.1.9999.1"


@pytest.mark.asyncio
async def test_system_inventory_sample_interfaces(monkeypatch) -> None:
    canned = _build_get_response(
        {
            OID_SYS_DESCR: "NVR",
            OID_SYS_NAME: "nvr-1",
            OID_SYS_OBJECT_ID: "1.3.6.1.4.1.9999.1",
            "1.3.6.1.2.1.2.1.0": "3",
            "1.3.6.1.2.1.2.2.1.2.1": "eth0",
            "1.3.6.1.2.1.2.2.1.2.2": "eth1",
        }
    )

    def fake_blocking(self, request: bytes) -> bytes:
        return canned

    monkeypatch.setattr(snmp.SNMPClient, "_blocking_exchange", fake_blocking)

    inventory = await system_inventory("10.0.0.1", community="public", sample_interfaces=2)
    assert len(inventory.interfaces) == 2
    assert inventory.interfaces[0].index == 1
    assert inventory.interfaces[0].description == "eth0"
    assert inventory.interfaces[1].index == 2
    assert inventory.interfaces[1].description == "eth1"


@pytest.mark.asyncio
async def test_system_inventory_timeout_returns_empty(monkeypatch) -> None:
    def fake_blocking(self, request: bytes) -> bytes:
        raise TimeoutError("no answer")

    monkeypatch.setattr(snmp.SNMPClient, "_blocking_exchange", fake_blocking)

    inventory = await system_inventory("10.0.0.1", community="public", timeout=0.1)
    assert inventory.attempted is True
    assert inventory.error == ""
    assert inventory.sys_descr == ""
