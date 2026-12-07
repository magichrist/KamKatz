"""Unit tests for the Xiongmai DVRIP adapter.

The transport is a fake in-memory byte queue: no socket is ever opened.  The
tests cover framing, TCP fragmentation, DVRIP multi-packet reassembly,
unsolicited-message tolerance, the Sofia password hash and the login/config
handshake.
"""

from __future__ import annotations

import asyncio
import json

import pytest

from kamkatz.recon.adapters.base import AdapterCredentials, AdapterTarget
from kamkatz.recon.adapters.xiongmai_dvrip import (
    DVRIP_HEADER_SIZE,
    DVRIP_MAGIC,
    MSG_GET_CONFIG_REQUEST,
    MSG_GET_CONFIG_RESPONSE,
    MSG_KEEPALIVE_REQUEST,
    MSG_KEEPALIVE_RESPONSE,
    MSG_LOGIN_REQUEST,
    MSG_LOGIN_RESPONSE,
    MSG_SET_CONFIG_REQUEST,
    READ_ONLY_MESSAGE_IDS,
    DVRIPChannel,
    DVRIPFragmentAssembler,
    DVRIPFrame,
    DVRIPFrameParser,
    DVRIPLoginResult,
    XiongmaiDVRIPAdapter,
    build_frame,
    capabilities_from_configs,
    decode_json_payload,
    encode_json_payload,
    fingerprint_bytes,
    fingerprint_port_only,
    parse_login_response,
    sofia_hash,
)


class FakeTransport:
    """In-memory DVRIP transport: canned read chunks, recorded writes."""

    def __init__(self, chunks: list[bytes] | None = None) -> None:
        self.chunks = list(chunks or [])
        self.sent: list[bytes] = []
        self.closed = False

    async def send(self, data: bytes) -> None:
        self.sent.append(data)

    async def recv(self, size: int = 4096) -> bytes:
        await asyncio.sleep(0)
        if not self.chunks:
            return b""
        return self.chunks.pop(0)

    async def close(self) -> None:
        self.closed = True

    def sent_frames(self) -> list[DVRIPFrame]:
        parser = DVRIPFrameParser()
        frames: list[DVRIPFrame] = []
        for payload in self.sent:
            frames.extend(parser.feed(payload))
        return frames


def _connector(transport: FakeTransport):
    async def connect(host: str, port: int, timeout: float) -> FakeTransport:
        return transport

    return connect


def _login_reply(
    *,
    ret: int = 100,
    session: str = "0x00000001",
    data: dict | None = None,
    sequence: int = 1,
) -> bytes:
    body = {
        "Ret": ret,
        "SessionID": session,
        "Data": data if data is not None else {
            "ChannelNum": 4, "DeviceType": "XM-1", "VideoInputNum": 4,
            "AliveInterval": 30, "ExtraChannel": 2,
        },
    }
    return build_frame(MSG_LOGIN_RESPONSE, body, session_id=0, sequence=sequence)


def _config_reply(name: str, payload: dict, *, session: int = 1) -> bytes:
    body = {"Name": name, "Ret": 100, "SessionID": f"0x{session:08x}", name: payload}
    return build_frame(MSG_GET_CONFIG_RESPONSE, body, session_id=session, sequence=2)


# ------------------------------------------------------------------ sofia hash

def test_sofia_hash_known_value() -> None:
    assert sofia_hash("") == "tlJwpbo6"


def test_sofia_hash_is_eight_alphanumerics_and_deterministic() -> None:
    first = sofia_hash("admin")
    assert len(first) == 8
    assert first == sofia_hash("admin")
    assert first != sofia_hash("Admin")
    assert all(char in "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz" for char in first)


# ------------------------------------------------------------------ framing

def test_build_and_parse_round_trip() -> None:
    frame_bytes = build_frame(
        MSG_LOGIN_REQUEST, {"UserName": "admin"}, session_id=7, sequence=3
    )
    assert frame_bytes[0] == DVRIP_MAGIC
    assert len(frame_bytes) == DVRIP_HEADER_SIZE + len(frame_bytes[DVRIP_HEADER_SIZE:])
    parser = DVRIPFrameParser()
    frames = parser.feed(frame_bytes)
    assert len(frames) == 1
    frame = frames[0]
    assert frame.msg_id == MSG_LOGIN_REQUEST
    assert frame.session_id == 7
    assert frame.sequence == 3
    assert frame.json_payload()["UserName"] == "admin"


def test_encode_decode_json_payload() -> None:
    encoded = encode_json_payload({"Ret": 100})
    assert encoded.endswith(b"\x0a\x00")
    assert decode_json_payload(encoded) == {"Ret": 100}
    assert decode_json_payload(b"garbage{\"Ret\":100}\x00") == {"Ret": 100}
    assert decode_json_payload(b"") is None
    assert decode_json_payload(b"\x00\x00") is None


def test_parser_handles_partial_header() -> None:
    parser = DVRIPFrameParser()
    data = build_frame(MSG_KEEPALIVE_RESPONSE, {"Ret": 100})
    assert parser.feed(data[:7]) == []
    assert parser.pending_bytes == 7
    frames = parser.feed(data[7:])
    assert len(frames) == 1
    assert parser.pending_bytes == 0


def test_parser_handles_payload_split_across_chunks() -> None:
    parser = DVRIPFrameParser()
    data = build_frame(MSG_GET_CONFIG_RESPONSE, {"Ret": 100, "Name": "General"})
    assert parser.feed(data[: DVRIP_HEADER_SIZE + 3]) == []
    frames = parser.feed(data[DVRIP_HEADER_SIZE + 3 :])
    assert len(frames) == 1
    assert frames[0].json_payload()["Name"] == "General"


def test_parser_handles_multiple_frames_and_garbage_prefix() -> None:
    parser = DVRIPFrameParser()
    first = build_frame(MSG_KEEPALIVE_RESPONSE, {"Ret": 100}, sequence=1)
    second = build_frame(MSG_GET_CONFIG_RESPONSE, {"Ret": 100}, sequence=2)
    frames = parser.feed(b"\x01\x02garbage" + first + second)
    assert [frame.msg_id for frame in frames] == [
        MSG_KEEPALIVE_RESPONSE, MSG_GET_CONFIG_RESPONSE,
    ]
    assert parser.dropped_bytes > 0


def test_parser_resyncs_after_implausible_length() -> None:
    parser = DVRIPFrameParser(max_payload=1024)
    # a header that claims a 1 MiB payload: implausible, must be dropped byte by byte
    bogus = (
        bytes([0xFF, 0x01, 0, 0])
        + b"\x00" * 8
        + bytes([0, 0, 0, 1])
        + (1024 * 1024).to_bytes(4, "little")
    )
    valid = build_frame(MSG_LOGIN_RESPONSE, {"Ret": 100})
    frames = parser.feed(bogus + valid)
    assert len(frames) == 1
    assert frames[0].msg_id == MSG_LOGIN_RESPONSE
    assert parser.dropped_bytes > 0


def test_frame_metadata_never_includes_payload_values() -> None:
    frame = DVRIPFrame(
        session_id=1, sequence=1, total=0, current=0, msg_id=MSG_GET_CONFIG_RESPONSE,
        payload=encode_json_payload({"Password": "hunter2"}),
    )
    metadata = frame.to_metadata()
    assert "Password" in metadata["json_keys"]
    assert "hunter2" not in str(metadata)


# ------------------------------------------------------------------ fragments

def test_fragment_assembler_reassembles_out_of_order() -> None:
    assembler = DVRIPFragmentAssembler()
    second = DVRIPFrame(1, 2, total=2, current=1, msg_id=MSG_GET_CONFIG_RESPONSE,
                        payload=b"world")
    first = DVRIPFrame(1, 1, total=2, current=0, msg_id=MSG_GET_CONFIG_RESPONSE,
                       payload=b"hello ")
    assert assembler.add(second) is None
    assert assembler.add(first) == b"hello world"
    assert assembler.pending_messages == 0


def test_fragment_assembler_single_packet_passthrough() -> None:
    assembler = DVRIPFragmentAssembler()
    frame = DVRIPFrame(0, 0, total=0, current=0, msg_id=1, payload=b"x")
    assert assembler.add(frame) == b"x"


def test_fragment_assembler_drops_invalid_index() -> None:
    assembler = DVRIPFragmentAssembler()
    frame = DVRIPFrame(0, 0, total=2, current=5, msg_id=1, payload=b"x")
    assert assembler.add(frame) is None
    assert assembler.pending_messages == 0


# ------------------------------------------------------------------ fingerprint

def test_fingerprint_from_dvrip_json_frame() -> None:
    data = build_frame(MSG_LOGIN_RESPONSE, {"Ret": 102, "Error": 0}, sequence=1)
    fp = fingerprint_bytes(data)
    assert fp.matched is True
    assert fp.vendor == "Xiongmai"
    assert any("JSON" in reason for reason in fp.reasons)
    assert any("Ret" in reason or "Error" in reason for reason in fp.reasons)


def test_fingerprint_negative_for_garbage() -> None:
    fp = fingerprint_bytes(b"HTTP/1.1 200 OK\r\n\r\n")
    assert fp.matched is False
    assert fp.reasons


def test_port_is_a_hint_not_proof() -> None:
    hint = fingerprint_port_only(34567)
    assert hint.matched is False
    assert hint.port_hint_only is True
    other = fingerprint_port_only(80)
    assert other.matched is False
    assert other.port_hint_only is False


# ------------------------------------------------------------------ channel semantics

def test_channel_skips_unsolicited_messages() -> None:
    keepalive = build_frame(MSG_KEEPALIVE_RESPONSE, {"Ret": 100}, sequence=9)
    reply = _login_reply()
    transport = FakeTransport([keepalive + reply])
    channel = DVRIPChannel(transport)
    exchange = asyncio.run(
        channel.request(MSG_LOGIN_REQUEST, {"UserName": "admin"})
    )
    assert exchange is not None
    assert exchange.frame.msg_id == MSG_LOGIN_RESPONSE
    assert exchange.data["Ret"] == 100


def test_channel_returns_none_on_eof() -> None:
    channel = DVRIPChannel(FakeTransport([]))
    assert asyncio.run(channel.request(MSG_LOGIN_REQUEST, {})) is None


def test_channel_refuses_state_changing_message_ids() -> None:
    channel = DVRIPChannel(FakeTransport([]))
    with pytest.raises(ValueError):
        asyncio.run(channel.request(MSG_SET_CONFIG_REQUEST, {"Name": "General"}))
    assert MSG_SET_CONFIG_REQUEST not in READ_ONLY_MESSAGE_IDS


def test_channel_reassembles_fragmented_reply() -> None:
    payload = encode_json_payload({"Ret": 100, "Name": "General", "General": {"A": 1}})
    half = len(payload) // 2
    part0 = build_frame(MSG_GET_CONFIG_RESPONSE, payload[:half], total=2, current=0, sequence=1)
    part1 = build_frame(MSG_GET_CONFIG_RESPONSE, payload[half:], total=2, current=1, sequence=2)
    channel = DVRIPChannel(FakeTransport([part1 + part0]))
    exchange = asyncio.run(channel.request(MSG_GET_CONFIG_REQUEST, {"Name": "General"}))
    assert exchange is not None
    assert exchange.data["General"] == {"A": 1}


# ------------------------------------------------------------------ login

def test_parse_login_response_success() -> None:
    result = parse_login_response(
        {"Ret": 100, "SessionID": "0x0000000a",
         "Data": {"ChannelNum": 8, "DeviceType": "XM-2", "VideoInputNum": 6}}
    )
    assert result.success is True
    assert result.session_id == 10
    assert result.session_hex() == "0x0000000a"
    assert result.channels == 8
    assert result.device_type == "XM-2"
    assert result.to_dict()["session_present"] is True
    assert "0x0000000a" not in str(result.to_dict())


def test_parse_login_response_failure() -> None:
    result = parse_login_response({"Ret": 102, "Error": 0, "Detail": "bad password"})
    assert result.success is False
    assert result.ret == 102
    assert result.detail == "bad password"


def test_login_sends_sofia_hash_not_plaintext() -> None:
    transport = FakeTransport([_login_reply()])
    adapter = XiongmaiDVRIPAdapter(connect=_connector(transport))
    result = asyncio.run(adapter.login("10.0.0.30", 34567, "admin", "s3cret"))
    assert result.success is True
    assert result.channels == 4
    assert transport.closed is True
    sent = transport.sent_frames()
    assert [frame.msg_id for frame in sent] == [MSG_LOGIN_REQUEST]
    body = sent[0].json_payload()
    assert body["PassWord"] == sofia_hash("s3cret")
    assert "s3cret" not in json.dumps(body)


def test_login_rejected_records_return_code() -> None:
    transport = FakeTransport([_login_reply(ret=102, session="0x00000000")])
    adapter = XiongmaiDVRIPAdapter(connect=_connector(transport))
    result = asyncio.run(adapter.login("10.0.0.30", 34567, "admin", "wrong"))
    assert result.success is False
    assert result.ret == 102


def test_login_without_response_is_reported() -> None:
    adapter = XiongmaiDVRIPAdapter(connect=_connector(FakeTransport([])))
    result = asyncio.run(adapter.login("10.0.0.30", 34567, "admin", "x"))
    assert result == DVRIPLoginResult(attempted=True, detail="no login response")


# ------------------------------------------------------------------ inspect

def test_inspect_without_credentials_is_passive_and_sends_nothing() -> None:
    keepalive = build_frame(MSG_KEEPALIVE_RESPONSE, {"Ret": 100}, sequence=1)
    transport = FakeTransport([keepalive])
    adapter = XiongmaiDVRIPAdapter(connect=_connector(transport))
    result = asyncio.run(
        adapter.inspect(AdapterTarget("10.0.0.30", 34567, "tcp"))
    )
    assert result.reachable is True
    assert transport.sent == []
    assert transport.closed is True
    assert result.evidence["fingerprint"]["matched"] is True
    assert result.evidence["port_hint"]["port_hint_only"] is True
    assert result.skipped == "login requires operator-supplied credentials"
    assert any("DVRIP protocol confirmed" in o.title for o in result.observations)


def test_inspect_without_credentials_and_no_data_is_not_proof() -> None:
    transport = FakeTransport([])
    adapter = XiongmaiDVRIPAdapter(connect=_connector(transport))
    result = asyncio.run(
        adapter.inspect(AdapterTarget("10.0.0.30", 34567, "tcp"))
    )
    assert result.reachable is True               # TCP answered
    assert result.evidence["fingerprint"]["matched"] is False
    assert result.observations == []              # port alone is never proof


def test_inspect_with_credentials_reads_configs_and_never_writes() -> None:
    chunks = [
        _login_reply(),
        _config_reply("Simplify.Encode", {"Video": {"Compression": "H264"}}),
        _config_reply("NetWork", {"RtspPort": 554}),
        _config_reply("General", {"MachineName": "Gate", "Password": "hidden"}),
    ]
    transport = FakeTransport(chunks)
    adapter = XiongmaiDVRIPAdapter(connect=_connector(transport))
    result = asyncio.run(
        adapter.inspect(
            AdapterTarget("10.0.0.30", 34567, "tcp"), AdapterCredentials("admin", "pw")
        )
    )
    assert result.authenticated is True
    assert result.auth_state == "vendor-handshake"
    assert result.capabilities["channels"] == 4
    assert result.capabilities["codecs"] == ["H.264"]
    assert result.capabilities["rtsp_port"] == 554
    assert sorted(result.evidence["configs"]) == ["General", "NetWork", "Simplify.Encode"]
    # config evidence is a summary, never raw values
    assert "hidden" not in str(result.evidence)
    sent_ids = {frame.msg_id for frame in transport.sent_frames()}
    assert sent_ids <= READ_ONLY_MESSAGE_IDS
    assert MSG_SET_CONFIG_REQUEST not in sent_ids
    assert transport.closed is True


def test_inspect_with_failed_login_returns_evidence_without_session() -> None:
    transport = FakeTransport([_login_reply(ret=102, session="0x00000000")])
    adapter = XiongmaiDVRIPAdapter(connect=_connector(transport))
    result = asyncio.run(
        adapter.inspect(
            AdapterTarget("10.0.0.30", 34567, "tcp"), AdapterCredentials("admin", "wrong")
        )
    )
    assert result.authenticated is False
    assert result.auth_state == "failed"
    assert result.evidence["login"]["ret"] == 102
    assert transport.closed is True


def test_read_config_rejects_disallowed_sections() -> None:
    transport = FakeTransport([])
    adapter = XiongmaiDVRIPAdapter(connect=_connector(transport))
    login = DVRIPLoginResult(success=True, session_id=1)
    channel = DVRIPChannel(transport)

    async def run() -> None:
        with pytest.raises(ValueError):
            await adapter.read_config(channel, login, "User")
        with pytest.raises(ValueError):
            await adapter.read_config(channel, login, "Account")

    asyncio.run(run())
    assert transport.sent == []


def test_opmonitor_capability_query_reads_only_config() -> None:
    chunks = [
        _config_reply("Simplify.Encode", {"Video": {"Compression": "H265"}}),
        _config_reply("NetWork", {"HttpPort": 80}),
    ]
    transport = FakeTransport(chunks)
    adapter = XiongmaiDVRIPAdapter(connect=_connector(transport))
    login = DVRIPLoginResult(success=True, session_id=1, channels=2)
    channel = DVRIPChannel(transport)
    caps = asyncio.run(adapter.opmonitor_capability_query(channel, login))
    assert caps["codecs"] == ["H.265"]
    sent_ids = [frame.msg_id for frame in transport.sent_frames()]
    assert sent_ids == [MSG_GET_CONFIG_REQUEST, MSG_GET_CONFIG_REQUEST]
    assert MSG_KEEPALIVE_REQUEST not in sent_ids


def test_capabilities_from_configs() -> None:
    login = DVRIPLoginResult(success=True, session_id=1, channels=8, device_type="NVR")
    configs = {
        "Simplify.Encode": {"Main": {"Compression": "H.264"}},
        "NetWork": {"RtspPort": 10554},
        "Uart": {"PTZ": {"ProtocolName": "PELCOD"}},
    }
    caps = capabilities_from_configs(configs, login)
    assert caps["channels"] == 8
    assert caps["codecs"] == ["H.264"]
    assert caps["rtsp_port"] == 10554
    assert caps["ptz"]["present"] is True
    assert caps["config_sections_read"] == ["NetWork", "Simplify.Encode", "Uart"]


# ------------------------------------------------------------------ contract

def test_contract_declares_dvrip_surfaces() -> None:
    contract = XiongmaiDVRIPAdapter.contract()
    assert contract["protocol_id"] == "xiongmai_dvrip"
    assert contract["schema_version"] == 1
    assert "login_handshake" in contract["safe_read_only_operations"]
    assert "opmonitor_capability_query" in contract["safe_read_only_operations"]
    assert "opmonitor_claim_stream" in contract["intrusive_operations"]
    assert contract["intrusive_enabled"] is False
    assert contract["fixtures"]
    notes = " ".join(contract["notes"])
    assert "hint, not proof" in notes
    assert "OPMonitor" in notes


def test_transport_requirements_are_tcp_only() -> None:
    contract = XiongmaiDVRIPAdapter.contract()
    assert contract["transport_requirements"] == ["tcp"]
    assert "Xiongmai" in contract["vendors"]
