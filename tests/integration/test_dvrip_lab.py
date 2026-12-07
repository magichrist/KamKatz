"""DVRIP lab: real framing, reassembly and Xiongmai adapter against the sim.

Covers the 20-byte header, byte-by-byte fragmentation, out-of-order fragments,
unsolicited messages, login handshake, JSON payloads, error codes, garbage
prefixes, partial headers and oversized length fields.

Rule under test: partial or hostile bytes are dropped/resynced, never raised,
and a bare port is never protocol proof.
"""

from __future__ import annotations

from pathlib import Path

from kamkatz.recon.adapters.base import AdapterCredentials, AdapterTarget
from kamkatz.recon.adapters.xiongmai_dvrip import (
    DVRIPChannel,
    DVRIPFragmentAssembler,
    DVRIPFrameParser,
    XiongmaiDVRIPAdapter,
    build_frame,
    decode_json_payload,
    fingerprint_bytes,
    fingerprint_port_only,
    parse_login_response,
    sofia_hash,
)
from tests.protocol_simulators.dvrip_sim import DVRIPSimulator

GOLDEN = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "lab" / "golden"


def _golden_hex(name: str) -> bytes:
    text = (GOLDEN / name).read_text(encoding="utf-8")
    payload = "".join(
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    )
    return bytes.fromhex(payload)


def test_golden_login_frame_fixture() -> None:
    frames = DVRIPFrameParser().feed(_golden_hex("dvrip_login_success.hex"))
    assert [frame.msg_id for frame in frames] == [1001]
    assert frames[0].json_payload()["Ret"] == 100


def test_golden_unsolicited_alarm_has_no_status_keys() -> None:
    frames = DVRIPFrameParser().feed(_golden_hex("dvrip_alarm_unsolicited.hex"))
    assert len(frames) == 1
    payload = frames[0].json_payload()
    assert payload is not None
    assert not any(key in payload for key in ("Ret", "Error", "SessionID"))


def test_fragment_parser_byte_by_byte() -> None:
    sim = DVRIPSimulator()
    data = sim.login_reply_frames()[0]
    parser = DVRIPFrameParser()
    frames = []
    for byte in data:
        frames.extend(parser.feed(bytes([byte])))
    assert len(frames) == 1
    assert frames[0].msg_id == 1001
    assert parser.pending_bytes == 0


def test_fragment_assembler_out_of_order() -> None:
    sim = DVRIPSimulator()
    payloads = sim.response_frames(1000, sim.login_success(), fragments=3)
    frames = DVRIPFrameParser().feed(b"".join(payloads))
    assert len(frames) == 3
    assembler = DVRIPFragmentAssembler()
    complete = None
    for frame in reversed(frames):
        complete = assembler.add(frame)
    assert complete is not None
    assert decode_json_payload(complete)["Ret"] == 100


async def test_unsolicited_messages_are_skipped() -> None:
    sim = DVRIPSimulator()
    transport = sim.responder_transport(prelude=[sim.alarm_frame(), sim.keepalive_frame()])
    channel = DVRIPChannel(transport)
    exchange = await channel.request(1000, sim.login_request())
    assert exchange is not None
    assert exchange.data["Ret"] == 100
    assert parse_login_response(exchange.data).channels == sim.channels


def test_login_handshake_success_and_rejection() -> None:
    sim = DVRIPSimulator()
    success = parse_login_response(sim.login_success())
    assert success.success
    assert success.session_id == sim.session_id
    assert success.session_hex() == sim.session_hex
    assert success.channels == sim.channels

    rejected = parse_login_response(sim.login_rejected())
    assert not rejected.success
    assert rejected.ret == sim.ret_rejected


def test_json_error_codes() -> None:
    result = parse_login_response(DVRIPSimulator().error_payload(code=-1, detail="bad"))
    assert not result.success
    assert result.ret == -1
    assert result.error == -1
    assert result.detail == "bad"


def test_garbage_prefix_and_partial_header_resync() -> None:
    sim = DVRIPSimulator()
    parser = DVRIPFrameParser()
    assert parser.feed(sim.garbage_prefix()) == []
    assert parser.dropped_bytes > 0

    header = sim.partial_header()
    assert parser.feed(header) == []
    assert parser.pending_bytes > 0

    full = build_frame(1001, sim.login_success())
    frames = parser.feed(full[len(header):])
    assert [frame.msg_id for frame in frames] == [1001]


def test_oversized_length_resyncs_on_next_magic() -> None:
    parser = DVRIPFrameParser()
    valid = build_frame(1001, {"Ret": 100})
    frames = parser.feed(DVRIPSimulator().oversized_length_frame() + valid)
    assert [frame.msg_id for frame in frames] == [1001]
    assert parser.dropped_bytes > 0


def test_fingerprint_requires_protocol_evidence() -> None:
    sim = DVRIPSimulator()
    assert not fingerprint_bytes(b"").matched
    assert not fingerprint_bytes(b"garbage").matched
    matched = fingerprint_bytes(sim.login_reply_frames()[0])
    assert matched.matched
    assert matched.confidence >= 0.6

    hint = fingerprint_port_only(34567)
    assert not hint.matched
    assert hint.port_hint_only
    assert not fingerprint_port_only(1234).matched


def test_sofia_hash_is_stable_and_bounded() -> None:
    assert sofia_hash("") == "tlJwpbo6"
    digest = sofia_hash("admin")
    assert len(digest) == 8
    assert digest == sofia_hash("admin")


async def test_adapter_inspect_with_credentials() -> None:
    sim = DVRIPSimulator()
    transport = sim.responder_transport()

    async def connect(_host: str, _port: int, _timeout: float):
        return transport

    adapter = XiongmaiDVRIPAdapter(connect=connect)
    result = await adapter.inspect(
        AdapterTarget("127.0.0.1", 34567), AdapterCredentials("admin", "admin")
    )
    assert result.reachable
    assert result.authenticated
    assert result.auth_state == "vendor-handshake"
    assert result.capabilities["channels"] == sim.channels
    assert any(obs.confidence == "confirmed" for obs in result.observations)
    assert transport.closed


async def test_adapter_wrong_password_never_confirms() -> None:
    sim = DVRIPSimulator()
    transport = sim.responder_transport()

    async def connect(_host: str, _port: int, _timeout: float):
        return transport

    adapter = XiongmaiDVRIPAdapter(connect=connect)
    result = await adapter.inspect(
        AdapterTarget("127.0.0.1", 34567), AdapterCredentials("admin", "wrong")
    )
    assert result.reachable
    assert not result.authenticated
    assert result.auth_state == "failed"
    assert result.observations == []


async def test_adapter_without_credentials_is_passive_only() -> None:
    sim = DVRIPSimulator()
    transport = sim.scripted_transport([sim.login_reply_frames()[0]])

    async def connect(_host: str, _port: int, _timeout: float):
        return transport

    adapter = XiongmaiDVRIPAdapter(connect=connect)
    result = await adapter.inspect(AdapterTarget("127.0.0.1", 34567))
    assert result.reachable
    assert result.skipped
    assert result.evidence["fingerprint"]["matched"] is True
    assert any(obs.confidence == "likely" for obs in result.observations)
    assert transport.sent == []  # nothing was sent without credentials


async def test_adapter_connect_error_is_reported() -> None:
    async def connect(_host: str, _port: int, _timeout: float):
        raise OSError("connection refused")

    adapter = XiongmaiDVRIPAdapter(connect=connect)
    result = await adapter.inspect(AdapterTarget("127.0.0.1", 34567))
    assert not result.reachable
    assert result.errors
