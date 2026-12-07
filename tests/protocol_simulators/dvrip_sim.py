"""Deterministic in-memory Xiongmai/Sofia DVRIP simulator.

Builds real DVRIP frames (20-byte little-endian header + payload) so the
KAMKATZ frame parser, fragment assembler, request/response channel and the
Xiongmai adapter can be exercised without a socket.

Scenarios: login handshake (accept/reject), fragmented responses, unsolicited
keep-alive/alarm messages, JSON error codes, garbage prefixes, partial headers
and an oversized length field.  All queues are bounded.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from kamkatz.recon.adapters.xiongmai_dvrip import (
    DVRIP_HEADER,
    DVRIP_MAGIC,
    DVRIP_MAX_PAYLOAD,
    DVRIP_VERSION,
    DVRIPFrame,
    DVRIPFrameParser,
    build_frame,
    sofia_hash,
)

MAX_CHUNKS = 64
MSG_LOGIN_REQUEST = 1000
MSG_LOGIN_RESPONSE = 1001
MSG_KEEPALIVE_REQUEST = 1020
MSG_KEEPALIVE_RESPONSE = 1021
MSG_GET_CONFIG_REQUEST = 1042
MSG_GET_CONFIG_RESPONSE = 1043


@dataclass
class DVRIPSimulator:
    """One simulated DVRIP device."""

    username: str = "admin"
    password: str = "admin"
    session_id: int = 0x1A2B3C4D
    device_type: str = "XM-IPC"
    channels: int = 8
    video_inputs: int = 8
    alive_interval: int = 30
    ret_success: int = 100
    ret_rejected: int = 101
    max_chunks: int = MAX_CHUNKS
    configs: dict[str, dict[str, Any]] = field(default_factory=dict)

    # ------------------------------------------------------------------ payloads
    @property
    def session_hex(self) -> str:
        return f"0x{self.session_id:08x}"

    def login_request(self, *, password: str | None = None) -> dict[str, Any]:
        secret = self.password if password is None else password
        return {
            "UserName": self.username,
            "PassWord": sofia_hash(secret),
            "EncryptType": "MD5",
            "LoginType": "DVRIP-Web",
        }

    def login_success(self) -> dict[str, Any]:
        return {
            "Ret": self.ret_success,
            "SessionID": self.session_hex,
            "Data": {
                "DeviceType": self.device_type,
                "ChannelNum": self.channels,
                "VideoInputNum": self.video_inputs,
                "AliveInterval": self.alive_interval,
                "ExtraChannel": 0,
            },
        }

    def login_rejected(self, *, error: int = 1, detail: str = "invalid password") -> dict[str, Any]:
        return {
            "Ret": self.ret_rejected,
            "Error": error,
            "Detail": detail,
            "SessionID": "0x00000000",
        }

    def config_response(self, section: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
        defaults: dict[str, dict[str, Any]] = {
            "Simplify.Encode": {
                "MainFormat": [
                    {
                        "Video": {"Compression": "H.264", "Resolution": "1920x1080"},
                        "VideoEnable": 1,
                    }
                ],
                "ExtraFormat": [
                    {
                        "Video": {"Compression": "H.264", "Resolution": "640x480"},
                        "VideoEnable": 1,
                    }
                ],
            },
            "NetWork": {"NetWork": {"RTSPPort": 554, "HttpPort": 80, "TCPPort": 34567}},
            "General": {"General": {"MachineName": "lab-nvr", "Password": "should-not-leak"}},
        }
        payload = self.configs.get(section, defaults.get(section, {}))
        if data is not None:
            payload = data
        return {
            "Ret": self.ret_success,
            "SessionID": self.session_hex,
            "Name": section,
            section: payload,
        }

    def error_payload(self, code: int = -1, detail: str = "unsupported") -> dict[str, Any]:
        return {"Ret": code, "Error": code, "Detail": detail, "SessionID": self.session_hex}

    # ------------------------------------------------------------------ frames
    def response_frames(
        self,
        request_msg_id: int,
        payload: dict[str, Any] | bytes | str,
        *,
        fragments: int = 1,
        session_id: int | None = None,
    ) -> list[bytes]:
        """Reply frames for one request, optionally split into fragments."""
        session = self.session_id if session_id is None else session_id
        if isinstance(payload, dict):
            body = json.dumps(payload, separators=(",", ":")).encode() + b"\x0a\x00"
        elif isinstance(payload, str):
            body = payload.encode()
        else:
            body = bytes(payload)
        count = max(1, min(fragments, 255))
        size = max(1, (len(body) + count - 1) // count)
        parts = [body[index * size : (index + 1) * size] for index in range(count)]
        parts = [part for part in parts if part]
        total = len(parts)
        return [
            build_frame(
                request_msg_id + 1,
                part,
                session_id=session,
                sequence=index,
                total=total,
                current=index,
            )
            for index, part in enumerate(parts)
        ]

    def login_reply_frames(self, *, accepted: bool = True, fragments: int = 1) -> list[bytes]:
        payload = self.login_success() if accepted else self.login_rejected()
        return self.response_frames(MSG_LOGIN_REQUEST, payload, fragments=fragments)

    def keepalive_frame(self) -> bytes:
        return build_frame(MSG_KEEPALIVE_RESPONSE, {"Ret": 100, "SessionID": self.session_hex})

    def alarm_frame(self) -> bytes:
        """An unsolicited alarm frame with no status keys."""
        return build_frame(1000, {"AlarmType": "motion", "Channel": 1})

    def garbage_prefix(self) -> bytes:
        return b"\xde\xad\xbe\xef not a dvrip header"

    def partial_header(self) -> bytes:
        return build_frame(MSG_LOGIN_RESPONSE, self.login_success())[:12]

    def oversized_length_frame(self, length: int = DVRIP_MAX_PAYLOAD + 1) -> bytes:
        """A plausible magic with an implausible length; the parser must resync."""
        header = DVRIP_HEADER.pack(
            DVRIP_MAGIC, DVRIP_VERSION, 0, self.session_id, 0, 0, 0, 9999, length
        )
        return header + b"partial payload"

    # ------------------------------------------------------------------ responses
    def respond_to(self, request: DVRIPFrame) -> bytes:
        """Compute the reply for one parsed request frame."""
        if request.msg_id == MSG_LOGIN_REQUEST:
            data = request.json_payload() or {}
            accepted = (
                data.get("UserName") == self.username
                and data.get("PassWord") == sofia_hash(self.password)
            )
            payload = self.login_success() if accepted else self.login_rejected()
            return build_frame(MSG_LOGIN_RESPONSE, payload, session_id=self.session_id)
        if request.msg_id == MSG_KEEPALIVE_REQUEST:
            return build_frame(MSG_KEEPALIVE_RESPONSE, {"Ret": 100}, session_id=self.session_id)
        if request.msg_id == MSG_GET_CONFIG_REQUEST:
            data = request.json_payload() or {}
            section = str(data.get("Name") or "General")
            return build_frame(
                MSG_GET_CONFIG_RESPONSE,
                self.config_response(section),
                session_id=self.session_id,
            )
        return build_frame(request.msg_id + 1, self.error_payload(), session_id=self.session_id)

    # ------------------------------------------------------------------ transports
    def scripted_transport(self, chunks: list[bytes]) -> FakeDVRIPTransport:
        return FakeDVRIPTransport(chunks[: self.max_chunks])

    def responder_transport(self, *, prelude: list[bytes] | None = None) -> ScriptedDVRIPTransport:
        """Transport that answers each request through :meth:`respond_to`."""
        return ScriptedDVRIPTransport(
            self.respond_to,
            prelude=(prelude or [])[: self.max_chunks],
            max_chunks=self.max_chunks,
        )


class FakeDVRIPTransport:
    """Plain queue-backed transport (chunks are returned in order)."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = list(chunks)
        self.sent: list[bytes] = []
        self.closed = False

    async def send(self, data: bytes) -> None:
        self.sent.append(bytes(data))

    async def recv(self, size: int = 4096) -> bytes:
        if not self._chunks:
            return b""
        return self._chunks.pop(0)[:size]

    async def close(self) -> None:
        self.closed = True


class ScriptedDVRIPTransport:
    """Transport that parses each request and enqueues the simulator's reply."""

    def __init__(
        self, responder, *, prelude: list[bytes] | None = None, max_chunks: int = MAX_CHUNKS
    ) -> None:
        self._responder = responder
        self._chunks: list[bytes] = list(prelude or [])
        self._max_chunks = max_chunks
        self._parser = DVRIPFrameParser()
        self.sent: list[bytes] = []
        self.closed = False

    async def send(self, data: bytes) -> None:
        self.sent.append(bytes(data))
        for frame in self._parser.feed(bytes(data)):
            if len(self._chunks) < self._max_chunks:
                self._chunks.append(self._responder(frame))

    async def recv(self, size: int = 4096) -> bytes:
        if not self._chunks:
            return b""
        return self._chunks.pop(0)[:size]

    async def close(self) -> None:
        self.closed = True
