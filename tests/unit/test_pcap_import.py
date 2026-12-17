"""Unit tests for kamkatz.recon.pcap_import: PCAP import and flow extraction.

PCAP files are built in memory; no live capture, no sockets, no scapy/pyshark
required.  The module must import and work when those libraries are absent
(graceful degradation).
"""

from __future__ import annotations

import importlib
import struct

import pytest

from kamkatz.recon import pcap_import
from kamkatz.recon.pcap_import import (
    PCAPFlow,
    PCAPImport,
    flows_by_protocol,
    import_pcap,
)


def _ip(src: str, dst: str, protocol: int, payload: bytes) -> bytes:
    """Build an IPv4 packet (header + payload), checksum zeroed."""
    src_bytes = bytes(int(x) for x in src.split("."))
    dst_bytes = bytes(int(x) for x in dst.split("."))
    total_len = 20 + len(payload)
    header = bytes([0x45, 0x00]) + total_len.to_bytes(2, "big") + b"\x00\x00\x00\x00"
    header += bytes([64, protocol]) + b"\x00\x00" + src_bytes + dst_bytes
    return header + payload


def _tcp(src_port: int, dst_port: int, payload: bytes) -> bytes:
    header = (
        src_port.to_bytes(2, "big")
        + dst_port.to_bytes(2, "big")
        + (1).to_bytes(4, "big")
        + (2).to_bytes(4, "big")
        + bytes([0x50, 0x00])  # data offset 5, no flags
        + (8192).to_bytes(2, "big")
        + b"\x00\x00\x00\x00"
    )
    return header + payload


def _udp(src_port: int, dst_port: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    return (
        src_port.to_bytes(2, "big")
        + dst_port.to_bytes(2, "big")
        + length.to_bytes(2, "big")
        + b"\x00\x00"
        + payload
    )


def _ethernet_frame(ethertype: int, payload: bytes) -> bytes:
    return b"\x00" * 6 + b"\x00" * 6 + ethertype.to_bytes(2, "big") + payload


def _pcap_record(packet: bytes, ts_sec: int = 1000, ts_usec: int = 0) -> bytes:
    header = struct.pack("<IIII", ts_sec, ts_usec, len(packet), len(packet))
    return header + packet


def _build_pcap(frames: list[bytes]) -> bytes:
    global_header = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    return global_header + b"".join(_pcap_record(f) for f in frames)


def _write_tmp_pcap(tmp_path, frames: list[bytes]) -> str:
    data = _build_pcap(frames)
    path = tmp_path / "capture.pcap"
    path.write_bytes(data)
    return str(path)


# ------------------------------------------------------------------ graceful degradation


def test_module_imports_without_scapy_or_pyshark() -> None:
    # scapy/pyshark are not installed in this environment; the module must still
    # import and provide import_pcap via the pure-Python parser.
    assert importlib.import_module("kamkatz.recon.pcap_import") is pcap_import
    assert callable(import_pcap)


# ------------------------------------------------------------------ import + flow extraction


@pytest.mark.asyncio
async def test_import_pcap_classifies_rtsp_http_ssdp_mdns_snmp(tmp_path) -> None:
    frames = [
        # RTSP over TCP: client -> server on port 554
        _ethernet_frame(
            0x0800,
            _ip("10.0.0.10", "10.0.0.1", 6, _tcp(40000, 554, b"OPTIONS /stream RTSP/1.0\r\nCSeq: 1\r\n\r\n")),
        ),
        # HTTP over TCP: client -> server on port 80
        _ethernet_frame(
            0x0800, _ip("10.0.0.10", "10.0.0.2", 6, _tcp(40001, 80, b"GET / HTTP/1.1\r\nHost: cam\r\n\r\n"))
        ),
        # SSDP over UDP: response from port 1900
        _ethernet_frame(
            0x0800,
            _ip(
                "10.0.0.3",
                "10.0.0.10",
                17,
                _udp(
                    1900,
                    40002,
                    b"HTTP/1.1 200 OK\r\nST: urn:dial-multiscreen-org:service:dial:1\r\n"
                    b"USN: uuid:cam::urn:dial-multiscreen-org:service:dial:1\r\n"
                    b"LOCATION: http://10.0.0.3:80/dd.xml\r\n\r\n",
                ),
            ),
        ),
        # mDNS over UDP: port 5353 with .local question
        _ethernet_frame(
            0x0800,
            _ip(
                "10.0.0.4",
                "224.0.0.251",
                17,
                _udp(
                    5353,
                    5353,
                    b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03cam\x05local\x00\x00\x0c\x00\x01",
                ),
            ),
        ),
        # SNMP over UDP: port 161 GET request
        _ethernet_frame(
            0x0800,
            _ip(
                "10.0.0.10",
                "10.0.0.5",
                17,
                _udp(
                    40003,
                    161,
                    b"\x30\x26\x02\x01\x01\x04\x06public\xa5\x1a\x02\x01\x01"
                    b"\x02\x01\x00\x02\x01\x00\x30\x0f\x30\x0d\x06\x08"
                    b"\x2b\x06\x01\x02\x01\x01\x01\x00\x05\x00",
                ),
            ),
        ),
    ]
    path = _write_tmp_pcap(tmp_path, frames)
    result = import_pcap(path)

    assert result.error == ""
    assert result.packet_count == 5
    assert result.flow_count >= 5
    by_proto = result.by_protocol
    assert "rtsp" in by_proto
    assert "http" in by_proto
    assert "ssdp" in by_proto
    assert "mdns" in by_proto
    assert "snmp" in by_proto

    rtsp_flows = flows_by_protocol(result, "rtsp")
    assert len(rtsp_flows) == 1
    assert rtsp_flows[0].dst_port == 554


def test_import_pcap_unknown_payload_stays_unknown(tmp_path) -> None:
    frames = [
        _ethernet_frame(
            0x0800, _ip("10.0.0.10", "10.0.0.1", 6, _tcp(40000, 9999, b"\x00\x01\x02\x03random binary"))
        )
    ]
    path = _write_tmp_pcap(tmp_path, frames)
    result = import_pcap(path)
    assert result.error == ""
    assert all(f.application == "unknown" for f in result.flows)


def test_import_pcap_invalid_file_returns_error(tmp_path) -> None:
    path = tmp_path / "notapcap.pcap"
    path.write_bytes(b"not a pcap file at all")
    result = import_pcap(path)
    assert result.error != ""
    assert result.packet_count == 0
    assert result.flow_count == 0


def test_import_pcap_missing_file_returns_error(tmp_path) -> None:
    result = import_pcap(str(tmp_path / "does_not_exist.pcap"))
    assert result.error != ""
    assert result.packet_count == 0


def test_pcap_flow_and_import_are_dataclasses() -> None:
    flow = PCAPFlow(
        flow_id="flow-0",
        src_ip="10.0.0.10",
        src_port=40000,
        dst_ip="10.0.0.1",
        dst_port=554,
        protocol="tcp",
        application="rtsp",
        packets=1,
        byte_count=10,
    )
    assert flow.flow_id == "flow-0"
    imp = PCAPImport(source="x.pcap", link_type=1, packet_count=1, flow_count=1)
    assert imp.source == "x.pcap"
    assert isinstance(pcap_import.to_dict(flow), dict)
