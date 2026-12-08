"""Deterministic CCTV protocol packet fixtures (bytes/text only, no network).

Each builder returns a known-good packet for one protocol so parser tests can
exercise the real parsing code against stable, hand-checkable input.  Nothing
here opens a socket or reads a capture file.
"""

from __future__ import annotations

import struct

# --------------------------------------------------------------------------- RTSP / SDP

RTSP_OPTIONS_REQUEST = (
    b"OPTIONS rtsp://10.0.0.10:554/stream RTSP/1.0\r\n"
    b"CSeq: 1\r\n"
    b"User-Agent: KamKatz\r\n"
    b"\r\n"
)

RTSP_OPTIONS_RESPONSE = (
    b"RTSP/1.0 200 OK\r\n"
    b"CSeq: 1\r\n"
    b"Server: H264DVR\r\n"
    b"Public: OPTIONS, DESCRIBE, SETUP, TEARDOWN, PLAY, PAUSE\r\n"
    b"\r\n"
)

SDP_H264_SESSION = (
    "v=0\r\n"
    "o=- 123456 123456 IN IP4 10.0.0.10\r\n"
    "s=Main Stream\r\n"
    "c=IN IP4 0.0.0.0\r\n"
    "t=0 0\r\n"
    "m=video 0 RTP/AVP 96\r\n"
    "a=rtpmap:96 H264/90000\r\n"
    "a=fmtp:96 packetization-mode=1;profile-level-id=4D0029\r\n"
    "a=control:trackID=1\r\n"
    "m=audio 0 RTP/AVP 8\r\n"
    "a=rtpmap:8 PCMA/8000\r\n"
    "a=control:trackID=2\r\n"
)

RTSP_DESCRIBE_RESPONSE = (
    b"RTSP/1.0 200 OK\r\n"
    b"CSeq: 2\r\n"
    b"Content-Type: application/sdp\r\n"
    b"Content-Length: " + str(len(SDP_H264_SESSION.encode())).encode() + b"\r\n"
    b"\r\n" + SDP_H264_SESSION.encode()
)

# --------------------------------------------------------------------------- RTP / RTCP


def rtp_h264_packet(
    *,
    sequence: int = 1234,
    timestamp: int = 90000,
    ssrc: int = 0x11223344,
    payload_type: int = 96,
    marker: bool = True,
    payload: bytes = b"\x67\x42\x00\x1f\x8c\x8d\x40\x50",
) -> bytes:
    """Minimal RTP v2 packet carrying an H.264 payload."""
    first = 0x80            # version 2, no padding/extension/CSRC
    second = (0x80 if marker else 0x00) | (payload_type & 0x7F)
    header = (
        bytes([first, second])
        + struct.pack("!H", sequence)
        + struct.pack("!I", timestamp)
        + struct.pack("!I", ssrc)
    )
    return header + payload


def rtcp_sender_report(
    *, ssrc: int = 0x11223344, packet_count: int = 100, octet_count: int = 20000
) -> bytes:
    """RTCP sender report (PT=200) with sender info, no report blocks."""
    body = (
        struct.pack("!I", ssrc)
        + struct.pack("!II", 0xE0E0E0E0, 0x01020304)  # NTP timestamp
        + struct.pack("!I", 90000)                     # RTP timestamp
        + struct.pack("!I", packet_count)
        + struct.pack("!I", octet_count)
    )
    length_words = len(body) // 4
    return bytes([0x80, 200]) + struct.pack("!H", length_words) + body


def rtcp_receiver_report(*, ssrc: int = 0x11223344, report_ssrc: int = 0x55667788) -> bytes:
    """RTCP receiver report (PT=201) with one reception report block."""
    block = (
        struct.pack("!I", report_ssrc)
        + bytes([5])                       # fraction lost
        + struct.pack("!I", 25)[1:]         # 24-bit cumulative packets lost
        + struct.pack("!I", 4321)           # extended highest sequence
        + struct.pack("!I", 123)            # jitter
        + struct.pack("!I", 5000)           # last SR
        + struct.pack("!I", 250)            # delay since last SR
    )
    body = struct.pack("!I", ssrc) + block
    return bytes([0x81, 201]) + struct.pack("!H", len(body) // 4) + body

# --------------------------------------------------------------------------- ONVIF SOAP

ONVIF_PROBE_MATCHES = (
    b'<?xml version="1.0" encoding="UTF-8"?>'
    b'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"'
    b' xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing"'
    b' xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">'
    b"<s:Body><d:ProbeMatches><d:ProbeMatch>"
    b"<a:EndpointReference><a:Address>urn:uuid:lab-camera-0001</a:Address></a:EndpointReference>"
    b"<d:Types>dn:NetworkVideoTransmitter tds:Device</d:Types>"
    b"<d:Scopes>onvif://www.onvif.org/type/video_encoder "
    b"onvif://www.onvif.org/Profile/Streaming</d:Scopes>"
    b"<d:XAddrs>http://10.0.0.10:80/onvif/device_service</d:XAddrs>"
    b"</d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>"
)

ONVIF_GET_DEVICE_INFORMATION_RESPONSE = (
    b'<?xml version="1.0" encoding="UTF-8"?>'
    b'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">'
    b"<s:Body>"
    b'<GetDeviceInformationResponse xmlns="http://www.onvif.org/ver10/device/wsdl">'
    b"<Manufacturer>Acme</Manufacturer><Model>ACME-1</Model>"
    b"<FirmwareVersion>1.2.3</FirmwareVersion><SerialNumber>SN-SECRET</SerialNumber>"
    b"<HardwareId>HW-1</HardwareId>"
    b"</GetDeviceInformationResponse>"
    b"</s:Body></s:Envelope>"
)

# --------------------------------------------------------------------------- SSDP

SSDP_NOTIFY = (
    "NOTIFY * HTTP/1.1\r\n"
    "HOST: 239.255.255.250:1900\r\n"
    "CACHE-CONTROL: max-age=1800\r\n"
    "NT: urn:schemas-upnp-org:device:Basic:1\r\n"
    "NTS: ssdp:alive\r\n"
    "USN: uuid:cam-1::urn:schemas-upnp-org:device:Basic:1\r\n"
    "LOCATION: http://10.0.0.10:49152/desc.xml\r\n"
    "SERVER: Linux/3.0 UPnP/1.0 IpCamera/1.0\r\n"
    "\r\n"
)

SSDP_SEARCH_RESPONSE = (
    "HTTP/1.1 200 OK\r\n"
    "CACHE-CONTROL: max-age=1800\r\n"
    "ST: urn:schemas-upnp-org:device:Basic:1\r\n"
    "USN: uuid:cam-1::urn:schemas-upnp-org:device:Basic:1\r\n"
    "LOCATION: http://10.0.0.10:49152/desc.xml\r\n"
    "SERVER: Linux/3.0 UPnP/1.0 IpCamera/1.0\r\n"
    "\r\n"
)

# --------------------------------------------------------------------------- mDNS


def _dns_name(name: str) -> bytes:
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\x00"


def mdns_response() -> bytes:
    """mDNS response with a matching PTR/SRV/TXT triple for one camera service."""
    instance = "Cam-1._http._tcp.local"
    question = _dns_name("_http._tcp.local") + struct.pack("!HH", 12, 1)

    ptr_rdata = _dns_name(instance)
    ptr = (
        _dns_name("_http._tcp.local")
        + struct.pack("!HHIH", 12, 1, 120, len(ptr_rdata))
        + ptr_rdata
    )

    srv_rdata = struct.pack("!HHH", 0, 0, 80) + _dns_name("cam.local")
    srv = (
        _dns_name(instance)
        + struct.pack("!HHIH", 33, 1, 120, len(srv_rdata))
        + srv_rdata
    )

    txt_value = b"model=IPC-1"
    txt_rdata = bytes([len(txt_value)]) + txt_value
    txt = (
        _dns_name(instance)
        + struct.pack("!HHIH", 16, 1, 120, len(txt_rdata))
        + txt_rdata
    )

    header = struct.pack("!HHHHHH", 0, 0x8400, 1, 3, 0, 0)
    return header + question + ptr + srv + txt

# --------------------------------------------------------------------------- SNMP


def _ber_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(encoded)]) + encoded


def _ber(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _ber_length(len(value)) + value


def _ber_int(value: int) -> bytes:
    length = max(1, (value.bit_length() + 8) // 8)
    return _ber(0x02, value.to_bytes(length, "big", signed=True))


def _ber_oid(arcs: list[int]) -> bytes:
    raw = bytes([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        raw += bytes(reversed(chunk))
    return _ber(0x06, raw)


def snmp_v2c_get_response(*, community: bytes = b"public") -> bytes:
    """SNMPv2c response with sysName and sysUpTime varbinds."""
    sys_descr = _ber(
        0x30,
        _ber_oid([1, 3, 6, 1, 2, 1, 1, 1, 0]) + _ber(0x04, b"Acme IP Camera"),
    )
    sys_uptime = _ber(
        0x30,
        _ber_oid([1, 3, 6, 1, 2, 1, 1, 3, 0]) + _ber(0x43, (123456).to_bytes(3, "big")),
    )
    pdu = _ber(
        0xA2,
        _ber_int(42) + _ber_int(0) + _ber_int(0) + _ber(0x30, sys_descr + sys_uptime),
    )
    return _ber(0x30, _ber_int(1) + _ber(0x04, community) + pdu)
