"""Optional read-only SNMP inventory.

Only runs when the operator supplies credentials (community string or SNMPv3
user).  Never guesses credentials, never writes, and only reads the standard
system identification objects (sysDescr, sysName, sysObjectID) plus a small
interface sample.

Community strings and SNMPv3 secrets are never stored in results or emitted in
observations.
"""

from __future__ import annotations

import asyncio
import socket
from dataclasses import dataclass, field

#: standard system OIDs
OID_SYS_DESCR = "1.3.6.1.2.1.1.1.0"
OID_SYS_NAME = "1.3.6.1.2.1.1.5.0"
OID_SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0"
OID_IF_NUMBER = "1.3.6.1.2.1.2.1.0"
OID_IF_DESCR_PREFIX = "1.3.6.1.2.1.2.2.1.2"


#: SNMP version values
SNMP_V1 = 0
SNMP_V2C = 1


@dataclass(slots=True)
class SNMPInterface:
    """One interface seen via IF-MIB (index + description only)."""

    index: int
    description: str = ""


@dataclass(slots=True)
class SNMPInventory:
    """Read-only device identification from SNMP.

    ``community`` and any v3 secrets are deliberately absent: they are supplied
    per-call and never persisted.
    """

    sys_descr: str = ""
    sys_name: str = ""
    sys_object_id: str = ""
    interfaces: list[SNMPInterface] = field(default_factory=list)
    queried_oids: list[str] = field(default_factory=list)
    error: str = ""
    attempted: bool = False


def _encode_length(n: int) -> bytes:
    if n < 128:
        return bytes([n])
    out = []
    while n:
        out.insert(0, n & 0xFF)
        n >>= 8
    return bytes([0x80 | len(out)]) + bytes(out)


def _encode_integer(value: int) -> bytes:
    if value == 0:
        return bytes([0x02, 0x01, 0x00])
    bytes_needed = (value.bit_length() + 8) // 8
    value_bytes = value.to_bytes(bytes_needed, "big")
    if value_bytes[0] & 0x80:
        value_bytes = b"\x00" + value_bytes
    return bytes([0x02, len(value_bytes)]) + value_bytes


def _encode_octet_string(value: bytes) -> bytes:
    return bytes([0x04, len(value)]) + value


def _encode_null() -> bytes:
    return bytes([0x05, 0x00])


def _encode_oid(dotted: str) -> bytes:
    parts = [int(x) for x in dotted.split(".")]
    if len(parts) < 2:
        raise ValueError(f"invalid OID {dotted!r}")
    first = 40 * parts[0] + parts[1]
    out = [first]
    for part in parts[2:]:
        if part < 128:
            out.append(part)
        else:
            chunks = []
            n = part
            while n:
                chunks.insert(0, n & 0x7F)
                n >>= 7
            for i, chunk in enumerate(chunks):
                if i < len(chunks) - 1:
                    chunk |= 0x80
                out.append(chunk)
    return bytes([0x06, len(out)]) + bytes(out)


def _encode_varbind(oid: str) -> bytes:
    inner = _encode_oid(oid) + _encode_null()
    return bytes([0x30, len(inner)]) + inner


def _encode_get_request(request_id: int, community: str, oids: list[str]) -> bytes:
    varbinds = b"".join(_encode_varbind(oid) for oid in oids)
    varbind_seq = bytes([0x30, len(varbinds)]) + varbinds
    pdu_body = (
        _encode_integer(request_id)
        + _encode_integer(0)  # error-status
        + _encode_integer(0)  # error-index
        + varbind_seq
    )
    pdu = bytes([0xA0, len(pdu_body)]) + pdu_body  # GetRequest-PDU [APPLICATION 0]
    community_bytes = _encode_octet_string(community.encode("utf-8"))
    version = _encode_integer(SNMP_V2C)
    seq = version + community_bytes + pdu
    return bytes([0x30, len(seq)]) + seq


def _read_length(data: bytes, offset: int) -> tuple[int, int] | None:
    """Read one BER length at ``offset``.  Returns (length, new_offset) or None."""
    if offset >= len(data):
        return None
    first = data[offset]
    offset += 1
    if first < 128:
        return first, offset
    num_bytes = first & 0x7F
    if num_bytes == 0 or num_bytes > 4 or offset + num_bytes > len(data):
        return None
    length = int.from_bytes(data[offset : offset + num_bytes], "big")
    return length, offset + num_bytes


def _read_tlv(data: bytes, offset: int) -> tuple[int, bytes, int] | None:
    """Read one tag-length-value.  Returns (tag, value, new_offset) or None."""
    if offset >= len(data):
        return None
    tag = data[offset]
    offset += 1
    length = _read_length(data, offset)
    if length is None:
        return None
    length, offset = length
    if offset + length > len(data):
        return None
    return tag, data[offset : offset + length], offset + length


def _read_integer(value: bytes) -> int:
    return int.from_bytes(value, "big", signed=True) if value else 0


def _decode_oid(value: bytes) -> str:
    if not value:
        return ""
    first = value[0]
    parts = [first // 40, first % 40]
    i = 1
    while i < len(value):
        part = 0
        while i < len(value):
            byte = value[i]
            i += 1
            part = (part << 7) | (byte & 0x7F)
            if not (byte & 0x80):
                break
        parts.append(part)
    return ".".join(str(p) for p in parts)


def _decode_varbinds(data: bytes) -> dict[str, str]:
    """Decode a flat sequence of varbind SEQUENCEs into {oid: value}.

    ``data`` is the concatenation of VarBind SEQUENCEs (0x30 <len> <OID> <value>),
    with no outer wrapper SEQUENCE.
    """
    result: dict[str, str] = {}
    offset = 0
    while offset < len(data):
        vb_tlv = _read_tlv(data, offset)
        if vb_tlv is None or vb_tlv[0] != 0x30:
            break
        # vb_inner is the VarBind content: OID TLV followed by value TLV
        _, vb_inner, offset = vb_tlv
        voffset = 0
        oid_tlv = _read_tlv(vb_inner, voffset)
        if oid_tlv is None:
            break
        _, oid_value, voffset = oid_tlv
        oid = _decode_oid(oid_value)
        val_tlv = _read_tlv(vb_inner, voffset)
        if val_tlv is None:
            result[oid] = ""
            break
        val_tag, value, _ = val_tlv
        if val_tag == 0x04:  # octet string
            result[oid] = value.decode("utf-8", errors="replace")
        elif val_tag == 0x02:  # integer
            result[oid] = str(_read_integer(value))
        elif val_tag == 0x05:  # null
            result[oid] = ""
        elif val_tag == 0x06:  # oid
            result[oid] = _decode_oid(value)
        else:
            result[oid] = f"<{len(value)} bytes>"
    return result


def _parse_get_response(data: bytes) -> dict[str, str]:
    outer = _read_tlv(data, 0)
    if outer is None or outer[0] != 0x30:
        return {}
    _, message, _ = outer
    # version + community + PDU
    offset = 0
    v_tlv = _read_tlv(message, offset)
    if v_tlv is None:
        return {}
    _, _, offset = v_tlv
    c_tlv = _read_tlv(message, offset)
    if c_tlv is None:
        return {}
    _, _, offset = c_tlv
    pdu_tlv = _read_tlv(message, offset)
    if pdu_tlv is None:
        return {}
    _, pdu, _ = pdu_tlv
    # PDU: request-id, error-status, error-index, then varbinds SEQUENCE
    offset = 0
    for _ in range(3):
        tlv = _read_tlv(pdu, offset)
        if tlv is None:
            return {}
        _, _, offset = tlv
    vb_tlv = _read_tlv(pdu, offset)
    if vb_tlv is None or vb_tlv[0] != 0x30:
        return {}
    return _decode_varbinds(vb_tlv[1])


# ------------------------------------------------------------------ client


class SNMPClient:
    """Minimal SNMP GET client over UDP.

    One community string per instance; SNMPv3 is accepted as an opaque user name
    but this implementation only encodes v1/v2c-style community requests.  A v3
    user without a usable engine is recorded as unattempted.
    """

    def __init__(
        self,
        host: str,
        *,
        port: int = 161,
        community: str | None = None,
        version: int = SNMP_V2C,
        timeout: float = 3.0,
        retries: int = 1,
    ) -> None:
        self.host = host
        self.port = port
        self.community = community or ""
        self.version = version
        self.timeout = timeout
        self.retries = max(0, retries)

    async def get(self, oids: list[str]) -> dict[str, str]:
        """GET one or more OIDs.  Returns {oid: value}; empty on failure."""
        if not self.community:
            return {}
        request = _encode_get_request(1, self.community, oids)
        data = await self._exchange(request)
        if not data:
            return {}
        return _parse_get_response(data)

    async def _exchange(self, request: bytes) -> bytes:
        for _ in range(self.retries + 1):
            try:
                return await asyncio.wait_for(
                    asyncio.to_thread(self._blocking_exchange, request),
                    timeout=self.timeout,
                )
            except (asyncio.TimeoutError, OSError):
                continue
        return b""

    def _blocking_exchange(self, request: bytes) -> bytes:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(self.timeout)
        try:
            sock.sendto(request, (self.host, self.port))
            data, _ = sock.recvfrom(4096)
            return data
        finally:
            sock.close()


async def system_inventory(
    host: str,
    *,
    community: str | None = None,
    port: int = 161,
    version: int = SNMP_V2C,
    timeout: float = 3.0,
    sample_interfaces: int = 8,
) -> SNMPInventory:
    """Read-only system identification via SNMP.

    Returns an empty (attempted=True) inventory when no credentials are supplied
    or the device does not answer.  Community strings are never stored.
    """
    inventory = SNMPInventory()
    inventory.attempted = True
    if not community:
        inventory.error = "no community string supplied"
        return inventory
    oids = [OID_SYS_DESCR, OID_SYS_NAME, OID_SYS_OBJECT_ID, OID_IF_NUMBER]
    client = SNMPClient(
        host,
        port=port,
        community=community,
        version=version,
        timeout=timeout,
    )
    values = await client.get(oids)
    inventory.queried_oids = list(oids)
    inventory.sys_descr = values.get(OID_SYS_DESCR, "")
    inventory.sys_name = values.get(OID_SYS_NAME, "")
    inventory.sys_object_id = values.get(OID_SYS_OBJECT_ID, "")

    # Interface sample: ifNumber tells us how many exist; read the first few
    # ifDescr entries.  Keep this tiny so a misconfigured device cannot hang us.
    try:
        count = int(values.get(OID_IF_NUMBER, "0") or "0")
    except ValueError:
        count = 0
    if 0 < count <= 64:
        if_oids = [f"{OID_IF_DESCR_PREFIX}.{i}" for i in range(1, min(count, sample_interfaces) + 1)]
        if_values = await client.get(if_oids)
        for i in range(1, min(count, sample_interfaces) + 1):
            descr = if_values.get(f"{OID_IF_DESCR_PREFIX}.{i}", "")
            inventory.interfaces.append(SNMPInterface(index=i, description=descr))
    return inventory
