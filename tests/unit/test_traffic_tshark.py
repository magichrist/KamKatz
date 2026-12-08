"""Code-only tests for the optional TShark dissection adapter."""

from __future__ import annotations

import ipaddress
import shutil
import struct
import subprocess

import pytest

from kamkatz.network.analysis import tshark
from kamkatz.network.analysis.tshark import (
    PROFILES,
    TsharkAdapter,
    TsharkCapability,
)


def _capability() -> TsharkCapability:
    return TsharkCapability(
        available=True,
        executable="/usr/bin/tshark",
        version="TShark (Wireshark) 4.6.0",
        reason="tshark is available",
    )


def _row(profile_name: str, values: dict[str, str]) -> str:
    fields = PROFILES[profile_name].all_fields()
    row = []
    for name in fields:
        value = values.get(name, "")
        row.append('"' + value.replace('"', '""') + '"')
    return "\t".join(row)


def _fake_run(monkeypatch, stdout: bytes, *, returncode: int = 0, stderr: bytes = b""):
    captured: dict[str, object] = {}

    def run(argv, **kwargs):
        captured["argv"] = argv
        captured["kwargs"] = kwargs
        return subprocess.CompletedProcess(argv, returncode, stdout=stdout, stderr=stderr)

    monkeypatch.setattr(tshark.subprocess, "run", run)
    return captured


def _capture(tmp_path):
    path = tmp_path / "capture.pcapng"
    path.write_bytes(b"not-a-real-capture")
    return path


# ------------------------------------------------------------------ absence


def test_absent_tshark_is_graceful(monkeypatch, tmp_path):
    monkeypatch.setattr(tshark.shutil, "which", lambda name: None)
    adapter = TsharkAdapter()
    capability = adapter.detect(refresh=True)
    assert capability.available is False
    assert "not found" in capability.reason
    extraction = adapter.extract(_capture(tmp_path), "rtsp")
    assert extraction.available is False
    assert extraction.events == []
    assert extraction.raw_output == ""
    assert "not found" in extraction.error
    document = extraction.to_dict()
    assert document["raw_output"]["bytes"] == 0
    assert document["raw_output"]["retained_as_evidence"] is True


def test_nonzero_version_probe_is_unavailable(monkeypatch):
    def run(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 1, stdout=b"", stderr=b"broken")

    monkeypatch.setattr(tshark.subprocess, "run", run)
    adapter = TsharkAdapter(executable="/usr/bin/tshark")
    capability = adapter.detect(refresh=True)
    assert capability.available is False
    assert "exited with 1" in capability.reason


# ------------------------------------------------------------------ argv


def test_argv_is_an_argument_list_and_bounded(tmp_path):
    adapter = TsharkAdapter(executable="/usr/bin/tshark", max_packets=50)
    argv = adapter.build_argv(_capture(tmp_path), "rtsp", limit=10**9)
    assert isinstance(argv, list)
    assert argv[0] == "/usr/bin/tshark"
    assert argv[1:3] == ["-r", str(tmp_path / "capture.pcapng")]
    assert "-Y" in argv
    filter_index = argv.index("-Y")
    assert argv[filter_index + 1] == PROFILES["rtsp"].display_filter
    count_index = argv.index("-c")
    assert int(argv[count_index + 1]) == 50
    assert "rtsp.method" in argv[argv.index("-e") + 1 :]
    assert not any(" " in item and item.startswith("tshark") for item in argv)


def test_extract_never_uses_a_shell(monkeypatch, tmp_path):
    monkeypatch.setattr(TsharkAdapter, "detect", lambda self, refresh=False: _capability())
    output = _row(
        "rtsp",
        {
            "frame.number": "7",
            "frame.time_epoch": "100.5",
            "ip.src": "192.168.1.10",
            "ip.dst": "192.168.1.20",
            "tcp.srcport": "40000",
            "tcp.dstport": "554",
            "rtsp.method": "OPTIONS",
        },
    ).encode()
    captured = _fake_run(monkeypatch, output)
    extraction = TsharkAdapter(executable="/usr/bin/tshark").extract(
        _capture(tmp_path), "rtsp"
    )
    assert extraction.error == ""
    assert isinstance(captured["argv"], list)
    assert captured["kwargs"].get("shell") is False
    assert captured["kwargs"].get("timeout")
    assert len(extraction.events) == 1
    event = extraction.events[0]
    assert event.frame_number == 7
    assert event.timestamp == 100.5
    assert event.normalized["method"] == "OPTIONS"
    assert event.flow is not None
    assert {event.flow.endpoint_a.port, event.flow.endpoint_b.port} == {40000, 554}
    observation = event.to_observation(_capability().version)
    assert observation is not None
    assert observation.parser_id == "tshark:rtsp"
    assert observation.packet_refs[0].index == 6


# ------------------------------------------------------------------ bounds


def test_output_is_bounded_and_truncation_reported(monkeypatch, tmp_path):
    monkeypatch.setattr(TsharkAdapter, "detect", lambda self, refresh=False: _capability())
    _fake_run(monkeypatch, b"x" * 500)
    extraction = TsharkAdapter(
        executable="/usr/bin/tshark", max_output_bytes=32
    ).extract(_capture(tmp_path), "rtsp")
    assert extraction.truncated is True
    assert len(extraction.raw_output.encode()) == 32
    assert "truncated" in extraction.error


def test_timeout_is_reported_not_raised(monkeypatch, tmp_path):
    monkeypatch.setattr(TsharkAdapter, "detect", lambda self, refresh=False: _capability())

    def run(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, kwargs.get("timeout", 1), output=b"partial")

    monkeypatch.setattr(tshark.subprocess, "run", run)
    extraction = TsharkAdapter(executable="/usr/bin/tshark").extract(
        _capture(tmp_path), "rtsp"
    )
    assert extraction.truncated is True
    assert extraction.raw_output == "partial"
    assert "timed out" in extraction.error


def test_nonzero_exit_keeps_stdout_as_evidence(monkeypatch, tmp_path):
    monkeypatch.setattr(TsharkAdapter, "detect", lambda self, refresh=False: _capability())
    _fake_run(monkeypatch, b"", returncode=2, stderr=b"bad field")
    extraction = TsharkAdapter(executable="/usr/bin/tshark").extract(
        _capture(tmp_path), "rtsp"
    )
    assert extraction.exit_code == 2
    assert "exited with 2" in extraction.error
    assert "bad field" in extraction.error


def test_missing_capture_is_an_error(monkeypatch, tmp_path):
    monkeypatch.setattr(TsharkAdapter, "detect", lambda self, refresh=False: _capability())
    extraction = TsharkAdapter(executable="/usr/bin/tshark").extract(
        tmp_path / "missing.pcapng", "rtsp"
    )
    assert "not found" in extraction.error
    assert extraction.events == []


# ------------------------------------------------------------------ models


def test_tls_profile_is_metadata_only(monkeypatch, tmp_path):
    monkeypatch.setattr(TsharkAdapter, "detect", lambda self, refresh=False: _capability())
    output = _row(
        "tls",
        {
            "frame.number": "2",
            "frame.time_epoch": "5.0",
            "ip.src": "192.168.1.10",
            "ip.dst": "93.184.216.34",
            "tcp.srcport": "50000",
            "tcp.dstport": "443",
            "tls.handshake.type": "1",
            "tls.handshake.extensions_server_name": "cloud.example.net",
            "tls.record.version": "0x0303",
            "tls.handshake.version": "0x0303",
        },
    ).encode()
    _fake_run(monkeypatch, output)
    extraction = TsharkAdapter(executable="/usr/bin/tshark").extract(
        _capture(tmp_path), "tls"
    )
    event = extraction.events[0]
    assert event.normalized["server_name"] == "cloud.example.net"
    assert event.normalized["decrypted"] is False
    assert "payload" not in event.normalized
    observation = event.to_observation(_capability().version)
    assert observation is not None
    assert observation.details["decrypted"] is False
    assert not any("app_data" in name for name in PROFILES["tls"].all_fields())


def test_rtsp_session_token_is_redacted(monkeypatch, tmp_path):
    monkeypatch.setattr(TsharkAdapter, "detect", lambda self, refresh=False: _capability())
    output = _row(
        "rtsp",
        {
            "frame.number": "3",
            "frame.time_epoch": "6.0",
            "ip.src": "192.168.1.10",
            "ip.dst": "192.168.1.20",
            "tcp.srcport": "40000",
            "tcp.dstport": "554",
            "rtsp.status": "200",
            "rtsp.session": "TOPSECRET",
        },
    ).encode()
    captured = _fake_run(monkeypatch, output)
    extraction = TsharkAdapter(executable="/usr/bin/tshark").extract(
        _capture(tmp_path), "rtsp"
    )
    event = extraction.events[0]
    assert event.normalized["session"].startswith("session-")
    assert "TOPSECRET" not in str(event.to_dict())
    assert "TOPSECRET" in extraction.raw_output
    assert "TOPSECRET" not in str(extraction.to_dict())
    assert captured["kwargs"].get("shell") is False


def test_quoted_field_with_tab_is_preserved(monkeypatch, tmp_path):
    monkeypatch.setattr(TsharkAdapter, "detect", lambda self, refresh=False: _capability())
    output = _row(
        "http",
        {
            "frame.number": "1",
            "frame.time_epoch": "1.0",
            "ip.src": "192.168.1.10",
            "ip.dst": "192.168.1.20",
            "tcp.srcport": "40000",
            "tcp.dstport": "80",
            "http.request.method": "GET",
            "http.user_agent": "Agent\tWith Tab",
        },
    ).encode()
    _fake_run(monkeypatch, output)
    extraction = TsharkAdapter(executable="/usr/bin/tshark").extract(
        _capture(tmp_path), "http"
    )
    assert extraction.events[0].fields["http.user_agent"] == "Agent\tWith Tab"


def test_event_ordering_is_deterministic(monkeypatch, tmp_path):
    monkeypatch.setattr(TsharkAdapter, "detect", lambda self, refresh=False: _capability())
    rows = [
        _row("dns", {"frame.number": "3", "frame.time_epoch": "3.0", "dns.qry.name": "c.example"}),
        _row("dns", {"frame.number": "1", "frame.time_epoch": "1.0", "dns.qry.name": "a.example"}),
        _row("dns", {"frame.number": "2", "frame.time_epoch": "2.0", "dns.qry.name": "b.example"}),
    ]
    _fake_run(monkeypatch, "\n".join(rows).encode())
    adapter = TsharkAdapter(executable="/usr/bin/tshark")
    first = adapter.extract(_capture(tmp_path), "dns").to_dict()
    second = adapter.extract(_capture(tmp_path), "dns").to_dict()
    assert first == second
    frames = [event["frame"] for event in first["events"]]
    assert frames == [1, 2, 3]


@pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark not installed")
def test_real_tshark_extracts_ssdp(tmp_path):
    from kamkatz.network.capture.pcapng import write_pcapng
    from tests.protocol_simulators import cctv_packets as packets

    def ethernet(payload: bytes) -> bytes:
        return bytes.fromhex("00112233445566778899aabb0800") + payload

    def ipv4(source: str, destination: str, protocol: int, payload: bytes) -> bytes:
        return (
            bytes([0x45, 0])
            + struct.pack("!H", 20 + len(payload))
            + b"\x00\x01"
            + b"\x40\x00"
            + bytes([64, protocol])
            + b"\x00\x00"
            + ipaddress.IPv4Address(source).packed
            + ipaddress.IPv4Address(destination).packed
            + payload
        )

    def udp(source_port: int, destination_port: int, payload: bytes) -> bytes:
        return struct.pack("!HHHH", source_port, destination_port, 8 + len(payload), 0) + payload

    path = tmp_path / "ssdp.pcapng"
    frame = ethernet(
        ipv4(
            "10.0.0.10",
            "239.255.255.250",
            17,
            udp(1900, 1900, packets.SSDP_NOTIFY.encode()),
        )
    )
    write_pcapng(path, [frame], timestamps=[1.0])
    extraction = TsharkAdapter().extract(path, "ssdp")
    assert extraction.error == ""
    assert extraction.events
    event = extraction.events[0]
    assert event.normalized["method"] == "NOTIFY"
    assert event.normalized["nt"].startswith("urn:schemas-upnp-org")


def test_row_splitter_handles_both_quote_escapes():
    from kamkatz.network.analysis.tshark import _split_row

    assert _split_row('"a""b"\t"c\\"d"\tplain') == ['a"b', 'c"d', "plain"]


def test_extract_all_is_sorted_and_graceful_when_absent(monkeypatch, tmp_path):
    monkeypatch.setattr(tshark.shutil, "which", lambda name: None)
    result = TsharkAdapter().extract_all(_capture(tmp_path), profiles=("rtsp", "dns"))
    assert list(result) == ["dns", "rtsp"]
    assert all(not extraction.events for extraction in result.values())


def test_onvif_discovery_normalizes_xml_tags(monkeypatch, tmp_path):
    monkeypatch.setattr(TsharkAdapter, "detect", lambda self, refresh=False: _capability())
    output = _row(
        "onvif-discovery",
        {
            "frame.number": "1",
            "frame.time_epoch": "2.0",
            "ip.src": "10.0.0.10",
            "ip.dst": "239.255.255.250",
            "udp.srcport": "3702",
            "udp.dstport": "3702",
            "xml.tag": "<d:ProbeMatches>,<d:ProbeMatch>,<a:Address>",
        },
    ).encode()
    _fake_run(monkeypatch, output)
    extraction = TsharkAdapter(executable="/usr/bin/tshark").extract(
        _capture(tmp_path), "onvif-discovery"
    )
    event = extraction.events[0]
    assert event.normalized["message_kinds"] == ["ProbeMatch", "ProbeMatches"]
    assert event.normalized["summary"] == "ONVIF discovery ProbeMatch"
