"""Xiongmai / Sofia DVRIP vendor adapter.

DVRIP is the binary "Sofia" protocol spoken by Xiongmai OEM cameras, DVRs and
NVRs (XMeye/iCSee apps) over TCP - commonly 34567, but the port is a hint, not
proof.

Framing (little-endian, 20-byte header + payload)::

    head(1)=0xFF  version(1)  reserved(2)  session(4)  sequence(4)
    total(1)      current(1)  msg_id(2)    length(4)   payload(length)

``total``/``current`` are fragment counters (``0`` means a single packet) and a
reply carries ``msg_id + 1``.  Unsolicited messages (keep-alives, alarms, media
fragments) can arrive at any time, so a response is selected by message id and
never by position.

This adapter is safe by default:

* fingerprinting is passive - connect, read whatever the device volunteers,
  close; a bare open port is reported as a hint only;
* the login handshake runs only with operator-supplied credentials, and the
  password is sent as the 8-character Sofia hash, never in clear text;
* after login it reads allow-listed config sections and summarises stream
  capability from them - it never claims an ``OPMonitor`` stream (that starts
  media delivery and is declared intrusive, disabled), never writes config,
  never moves PTZ and never reboots.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import struct
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, ClassVar, Protocol

from .base import (
    AdapterCredentials,
    AdapterResult,
    AdapterTarget,
    VendorAdapter,
    redact_mapping,
)

PROTOCOL_ID = "xiongmai_dvrip"
SCHEMA_VERSION = 1

#: Header layout: head, version, reserved, session, sequence,
#: total, current, msg_id, length.
DVRIP_HEADER = struct.Struct("<BBHIIBBHI")
DVRIP_HEADER_SIZE = DVRIP_HEADER.size          # 20
DVRIP_MAGIC = 0xFF
DVRIP_VERSION = 0x01
DVRIP_MAX_PAYLOAD = 4 * 1024 * 1024
DVRIP_JSON_TERMINATOR = b"\x0a\x00"

#: TCP ports commonly associated with DVRIP.  Hints only - never proof.
DVRIP_PORT_HINTS: tuple[int, ...] = (34567, 8899, 9000)

#: Message ids (community-observed; verify against firmware).
MSG_LOGIN_REQUEST = 1000
MSG_LOGIN_RESPONSE = 1001
MSG_KEEPALIVE_REQUEST = 1020
MSG_KEEPALIVE_RESPONSE = 1021
MSG_SET_CONFIG_REQUEST = 1040
MSG_SET_CONFIG_RESPONSE = 1041
MSG_GET_CONFIG_REQUEST = 1042
MSG_GET_CONFIG_RESPONSE = 1043
MSG_PTZ_CONTROL_REQUEST = 1400
MSG_PTZ_CONTROL_RESPONSE = 1401
MSG_OPMACHINE_REQUEST = 1450
MSG_OPMACHINE_RESPONSE = 1451

#: Requests this adapter may send: login, keep-alive and read-config only.
READ_ONLY_MESSAGE_IDS: frozenset[int] = frozenset(
    {MSG_LOGIN_REQUEST, MSG_KEEPALIVE_REQUEST, MSG_GET_CONFIG_REQUEST}
)

#: Config sections that are safe to read (no credential material is kept).
READ_ONLY_CONFIG_SECTIONS: tuple[str, ...] = (
    "Simplify.Encode",
    "NetWork",
    "General",
    "Camera",
    "Record",
    "Storage",
    "Uart",
    "Detect",
    "fVideo",
)

#: Default sections inspected after login.
DEFAULT_CONFIG_SECTIONS: tuple[str, ...] = ("Simplify.Encode", "NetWork", "General")

_SOFIA_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_SECRET_KEY_TOKENS = ("password", "passwd", "secret", "token", "privatekey", "psk", "key")


# --------------------------------------------------------------------------- password hash

def sofia_hash(password: str) -> str:
    """The 8-character Sofia password hash used by DVRIP login.

    ``md5(password)`` is folded pairwise into a 62-character alphabet
    (``0-9A-Za-z``): ``alphabet[(digest[2i] + digest[2i+1]) % 62]`` for ``i`` in
    ``0..7``.  ``sofia_hash("")`` is the well-known ``tlJwpbo6``.
    """
    digest = hashlib.md5(password.encode("utf-8")).digest()
    return "".join(
        _SOFIA_ALPHABET[(digest[2 * i] + digest[2 * i + 1]) % len(_SOFIA_ALPHABET)]
        for i in range(8)
    )


# --------------------------------------------------------------------------- framing

@dataclass(slots=True)
class DVRIPFrame:
    """One decoded DVRIP packet."""

    session_id: int
    sequence: int
    total: int
    current: int
    msg_id: int
    payload: bytes = b""
    version: int = DVRIP_VERSION

    @property
    def is_fragment(self) -> bool:
        return self.total > 1

    def json_payload(self) -> dict[str, Any] | None:
        return decode_json_payload(self.payload)

    def to_metadata(self) -> dict[str, Any]:
        """Header metadata only - never payload values (they may hold secrets)."""
        parsed = self.json_payload()
        return {
            "session_id": self.session_id,
            "sequence": self.sequence,
            "total": self.total,
            "current": self.current,
            "msg_id": self.msg_id,
            "length": len(self.payload),
            "version": self.version,
            "json_keys": sorted(parsed)[:16] if parsed is not None else [],
        }


def encode_json_payload(data: dict[str, Any]) -> bytes:
    """JSON payload as DVRIP expects it (terminated with ``\\n\\0``)."""
    return json.dumps(data, separators=(",", ":")).encode("utf-8") + DVRIP_JSON_TERMINATOR


def decode_json_payload(payload: bytes) -> dict[str, Any] | None:
    """Tolerant JSON payload decode (trailing NULs, leading/trailing junk)."""
    if not payload:
        return None
    text = payload.decode("utf-8", "replace").strip("\x00 \t\r\n")
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        parsed = json.loads(text[start : end + 1])
    except (TypeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def build_frame(
    msg_id: int,
    payload: bytes | dict[str, Any] | str = b"",
    *,
    session_id: int = 0,
    sequence: int = 0,
    total: int = 0,
    current: int = 0,
    version: int = DVRIP_VERSION,
) -> bytes:
    """Serialize one DVRIP packet (dict payloads are JSON-encoded)."""
    if isinstance(payload, dict):
        body = encode_json_payload(payload)
    elif isinstance(payload, str):
        body = payload.encode("utf-8")
    else:
        body = bytes(payload)
    if len(body) > DVRIP_MAX_PAYLOAD:
        raise ValueError(f"payload of {len(body)} bytes exceeds DVRIP limit")
    header = DVRIP_HEADER.pack(
        DVRIP_MAGIC, version, 0, session_id & 0xFFFFFFFF, sequence & 0xFFFFFFFF,
        total & 0xFF, current & 0xFF, msg_id & 0xFFFF, len(body),
    )
    return header + body


class DVRIPFrameParser:
    """Incremental frame parser tolerant of TCP fragmentation and garbage.

    ``feed`` may be called with arbitrary chunks; it returns every complete
    frame and keeps the remainder buffered.  Bytes that cannot begin a valid
    header are dropped (counted in ``dropped_bytes``) instead of aborting.
    """

    def __init__(self, max_payload: int = DVRIP_MAX_PAYLOAD) -> None:
        self._buffer = bytearray()
        self._max_payload = max_payload
        self.dropped_bytes = 0

    @property
    def pending_bytes(self) -> int:
        return len(self._buffer)

    def reset(self) -> None:
        self._buffer.clear()
        self.dropped_bytes = 0

    def feed(self, data: bytes) -> list[DVRIPFrame]:
        if data:
            self._buffer.extend(data)
        frames: list[DVRIPFrame] = []
        while True:
            if not self._buffer:
                break
            magic = self._buffer.find(DVRIP_MAGIC)
            if magic < 0:
                self.dropped_bytes += len(self._buffer)
                self._buffer.clear()
                break
            if magic > 0:
                self.dropped_bytes += magic
                del self._buffer[:magic]
            if len(self._buffer) < DVRIP_HEADER_SIZE:
                break
            head, version, _reserved, session, sequence, total, current, msg_id, length = (
                DVRIP_HEADER.unpack_from(self._buffer)
            )
            if head != DVRIP_MAGIC or version not in (0, DVRIP_VERSION) or length > self._max_payload:
                # not a plausible header: drop one byte and resync on the next 0xFF
                self.dropped_bytes += 1
                del self._buffer[:1]
                continue
            if len(self._buffer) < DVRIP_HEADER_SIZE + length:
                break  # wait for the rest of the payload
            payload = bytes(self._buffer[DVRIP_HEADER_SIZE : DVRIP_HEADER_SIZE + length])
            del self._buffer[: DVRIP_HEADER_SIZE + length]
            frames.append(
                DVRIPFrame(
                    session_id=session,
                    sequence=sequence,
                    total=total,
                    current=current,
                    msg_id=msg_id,
                    payload=payload,
                    version=version,
                )
            )
        return frames


class DVRIPFragmentAssembler:
    """Reassemble multi-packet DVRIP messages using the total/current counters.

    Out-of-order fragments are accepted; incomplete messages are bounded by
    ``max_messages`` and dropped oldest-first.
    """

    def __init__(self, max_messages: int = 64, max_payload: int = DVRIP_MAX_PAYLOAD) -> None:
        self._parts: dict[tuple[int, int], dict[int, bytes]] = {}
        self._max_messages = max_messages
        self._max_payload = max_payload

    @property
    def pending_messages(self) -> int:
        return len(self._parts)

    def add(self, frame: DVRIPFrame) -> bytes | None:
        if frame.total <= 1:
            return frame.payload
        if frame.current >= frame.total:
            return None
        key = (frame.session_id, frame.msg_id)
        parts = self._parts.setdefault(key, {})
        parts[frame.current] = frame.payload
        if len(self._parts) > self._max_messages:
            self._parts.pop(next(iter(self._parts)))
        if len(parts) < frame.total:
            return None
        if any(index not in parts for index in range(frame.total)):
            return None
        joined = b"".join(parts[index] for index in range(frame.total))
        del self._parts[key]
        if len(joined) > self._max_payload:
            return None
        return joined


# --------------------------------------------------------------------------- fingerprinting

@dataclass(slots=True)
class DVRIPFingerprint:
    """Explainable DVRIP protocol evidence."""

    matched: bool = False
    confidence: float = 0.0
    vendor: str = "Xiongmai"
    port_hint_only: bool = False
    reasons: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "matched": self.matched,
            "confidence": round(self.confidence, 2),
            "vendor": self.vendor,
            "port_hint_only": self.port_hint_only,
            "reasons": list(self.reasons),
        }


def fingerprint_bytes(data: bytes) -> DVRIPFingerprint:
    """Score raw bytes as DVRIP evidence (header + JSON status/error codes)."""
    parser = DVRIPFrameParser()
    frames = parser.feed(data or b"")
    if not frames:
        return DVRIPFingerprint(
            matched=False,
            reasons=["no complete DVRIP frame in the received bytes"],
        )
    reasons = [f"0xFF magic with a 20-byte header (msg_id={frames[0].msg_id})"]
    score = 0.5
    for frame in frames:
        parsed = frame.json_payload()
        if parsed is None:
            continue
        score += 0.2
        reasons.append("JSON payload inside a DVRIP frame")
        for key in ("Ret", "Error", "SessionID"):
            if key in parsed:
                score += 0.1
                reasons.append(f"JSON status field {key}={parsed[key]!r}"[:120])
                break
        break
    return DVRIPFingerprint(matched=score >= 0.6, confidence=min(score, 1.0), reasons=reasons)


def fingerprint_port_only(port: int) -> DVRIPFingerprint:
    """What an open port alone proves: a hint, never protocol identity."""
    if port in DVRIP_PORT_HINTS:
        return DVRIPFingerprint(
            matched=False,
            confidence=0.1,
            port_hint_only=True,
            reasons=[f"TCP {port} is a common DVRIP port, but an open port is not proof"],
        )
    return DVRIPFingerprint(
        matched=False,
        confidence=0.0,
        reasons=[f"TCP {port} is not a known DVRIP port hint"],
    )


# --------------------------------------------------------------------------- transport

class DVRIPTransport(Protocol):
    """Minimal duplex byte transport (asyncio streams or a test fake)."""

    async def send(self, data: bytes) -> None: ...

    async def recv(self, size: int = 4096) -> bytes: ...

    async def close(self) -> None: ...


ConnectFn = Callable[[str, int, float], Awaitable[DVRIPTransport]]


class _StreamTransport:
    """asyncio-streams transport with a bounded read timeout."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                 timeout: float) -> None:
        self._reader = reader
        self._writer = writer
        self._timeout = timeout

    async def send(self, data: bytes) -> None:
        self._writer.write(data)
        await self._writer.drain()

    async def recv(self, size: int = 4096) -> bytes:
        try:
            return await asyncio.wait_for(self._reader.read(size), timeout=self._timeout)
        except asyncio.TimeoutError:
            return b""

    async def close(self) -> None:
        self._writer.close()
        with contextlib.suppress(Exception):
            await self._writer.wait_closed()


async def open_stream_transport(host: str, port: int, timeout: float) -> DVRIPTransport:
    """Connect with asyncio streams (only used outside tests)."""
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port), timeout=timeout
    )
    return _StreamTransport(reader, writer, timeout)


@dataclass(slots=True)
class DVRIPExchange:
    """One request/response pair selected out of a mixed frame stream."""

    frame: DVRIPFrame
    request_msg_id: int
    payload: bytes
    data: dict[str, Any]

    def to_metadata(self) -> dict[str, Any]:
        return {
            "request_msg_id": self.request_msg_id,
            "reply_msg_id": self.frame.msg_id,
            "sequence": self.frame.sequence,
            "fragment_total": self.frame.total,
            "json_keys": sorted(self.data)[:16],
        }


class DVRIPChannel:
    """Request/response helper over one transport.

    Frames are matched by message id (reply = request + 1); everything else -
    keep-alives, alarms, stream fragments - is skipped as unsolicited.
    """

    def __init__(
        self,
        transport: DVRIPTransport,
        *,
        max_frames: int = 16,
        max_payload: int = DVRIP_MAX_PAYLOAD,
    ) -> None:
        self.transport = transport
        self.max_frames = max_frames
        self.parser = DVRIPFrameParser(max_payload=max_payload)
        self.assembler = DVRIPFragmentAssembler(max_payload=max_payload)
        self.sequence = 0

    async def request(
        self,
        msg_id: int,
        payload: dict[str, Any],
        *,
        session_id: int = 0,
        expected_msg_id: int | None = None,
        max_frames: int | None = None,
    ) -> DVRIPExchange | None:
        if msg_id not in READ_ONLY_MESSAGE_IDS:
            raise ValueError(f"message id {msg_id} is not a read-only DVRIP request")
        self.sequence = (self.sequence + 1) & 0xFFFFFFFF
        await self.transport.send(
            build_frame(msg_id, payload, session_id=session_id, sequence=self.sequence)
        )
        expected = expected_msg_id if expected_msg_id is not None else msg_id + 1
        for _ in range(max_frames or self.max_frames):
            chunk = await self.transport.recv()
            if not chunk:
                return None
            for frame in self.parser.feed(chunk):
                complete = self.assembler.add(frame)
                if complete is None:
                    continue
                if frame.msg_id != expected and not (
                    frame.msg_id == msg_id and _has_status_keys(complete)
                ):
                    continue          # unsolicited message: ignore it
                parsed = decode_json_payload(complete)
                if parsed is None:
                    continue
                return DVRIPExchange(
                    frame=frame, request_msg_id=msg_id, payload=complete, data=parsed
                )
        return None


def _has_status_keys(payload: bytes) -> bool:
    parsed = decode_json_payload(payload)
    return parsed is not None and any(key in parsed for key in ("Ret", "Error", "SessionID"))


# --------------------------------------------------------------------------- login

@dataclass(slots=True)
class DVRIPLoginResult:
    """Outcome of one DVRIP login handshake (never stores the password)."""

    attempted: bool = False
    success: bool = False
    ret: int | None = None
    error: int | None = None
    detail: str = ""
    session_id: int = 0
    device_type: str = ""
    channels: int = 0
    video_inputs: int = 0
    alive_interval: int | None = None
    extra_channel: int | None = None

    def session_hex(self) -> str:
        return f"0x{self.session_id:08x}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "attempted": self.attempted,
            "success": self.success,
            "ret": self.ret,
            "error": self.error,
            "detail": self.detail[:200],
            "session_present": bool(self.session_id),
            "device_type": self.device_type,
            "channels": self.channels,
            "video_inputs": self.video_inputs,
            "alive_interval": self.alive_interval,
            "extra_channel": self.extra_channel,
        }


def _coerce_session(value: Any) -> int:
    if isinstance(value, int):
        return value & 0xFFFFFFFF
    text = str(value or "").strip()
    if not text:
        return 0
    try:
        return (int(text, 16) if text.casefold().startswith("0x") else int(text)) & 0xFFFFFFFF
    except ValueError:
        return 0


def _coerce_int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def parse_login_response(data: dict[str, Any]) -> DVRIPLoginResult:
    """Turn a login reply JSON object into a :class:`DVRIPLoginResult`."""
    ret = _coerce_int(data.get("Ret"))
    error = _coerce_int(data.get("Error"))
    session = _coerce_session(data.get("SessionID"))
    body = data.get("Data") if isinstance(data.get("Data"), dict) else {}
    return DVRIPLoginResult(
        attempted=True,
        success=ret == 100,
        ret=ret,
        error=error,
        detail=str(data.get("Detail") or ""),
        session_id=session,
        device_type=str(body.get("DeviceType") or ""),
        channels=_coerce_int(body.get("ChannelNum")) or 0,
        video_inputs=_coerce_int(body.get("VideoInputNum")) or 0,
        alive_interval=_coerce_int(body.get("AliveInterval")),
        extra_channel=_coerce_int(body.get("ExtraChannel")),
    )


# --------------------------------------------------------------------------- config helpers

def section_body(name: str, data: dict[str, Any]) -> dict[str, Any]:
    """The section payload out of a config reply (shape varies by firmware)."""
    if isinstance(data.get(name), dict):
        return data[name]
    if isinstance(data.get("Data"), dict):
        return data["Data"]
    return {
        key: value
        for key, value in data.items()
        if key not in ("Ret", "SessionID", "Name", "Error", "Detail")
    }


def flatten_config(value: Any, prefix: str = "", *, limit: int = 256) -> list[tuple[str, Any]]:
    """Flatten nested config JSON into dotted ``key -> scalar`` pairs."""
    out: list[tuple[str, Any]] = []

    def walk(node: Any, path: str) -> None:
        if len(out) >= limit:
            return
        if isinstance(node, dict):
            for key, child in node.items():
                walk(child, f"{path}.{key}" if path else str(key))
        elif isinstance(node, list):
            for index, child in enumerate(node):
                walk(child, f"{path}[{index}]")
        else:
            out.append((path, node))

    walk(value, prefix)
    return out


def _normalise_codec(value: Any) -> str:
    text = str(value or "").strip()
    upper = text.upper().replace(".", "")
    if upper == "H264":
        return "H.264"
    if upper == "H265":
        return "H.265"
    return text


def capabilities_from_configs(
    configs: dict[str, dict[str, Any]], login: DVRIPLoginResult
) -> dict[str, Any]:
    """Summarise stream/PTZ capability from read-only config sections."""
    flat: dict[str, dict[str, Any]] = {}
    for name, data in configs.items():
        flat[name] = dict(flatten_config(section_body(name, data)))
    codecs = sorted(
        {
            _normalise_codec(value)
            for key, value in flat.get("Simplify.Encode", {}).items()
            if "compression" in key.casefold() and isinstance(value, str)
        }
    )
    rtsp_port: int | None = None
    for key, value in flat.get("NetWork", {}).items():
        if key.casefold().endswith("rtspport"):
            port = _coerce_int(value)
            if port is not None:
                rtsp_port = port
                break
    ptz_keys = [key for key in flat.get("Uart", {}) if "ptz" in key.casefold()]
    return {
        "device_type": login.device_type,
        "channels": login.channels,
        "video_inputs": login.video_inputs,
        "codecs": codecs,
        "rtsp_port": rtsp_port,
        "ptz": {"present": bool(ptz_keys), "evidence": ptz_keys[:8]},
        "config_sections_read": sorted(configs),
    }


def summarise_config(data: dict[str, Any], *, name: str = "") -> dict[str, Any]:
    """Non-secret summary of a config reply (values are never stored)."""
    body = section_body(name, data) if name else data
    keys = [key for key, _ in flatten_config(body)]
    return {
        "ret": data.get("Ret"),
        "key_count": len(keys),
        "sample_keys": keys[:12],
    }


# --------------------------------------------------------------------------- adapter

class XiongmaiDVRIPAdapter(VendorAdapter):
    """Safe read-only Xiongmai/Sofia DVRIP adapter."""

    protocol_id = PROTOCOL_ID
    schema_version = SCHEMA_VERSION
    oem_family = "xiongmai"
    device_roles: ClassVar[tuple[str, ...]] = ("dvr", "nvr", "camera")
    transport_requirements: ClassVar[tuple[str, ...]] = ("tcp",)
    vendors: ClassVar[tuple[str, ...]] = ("Xiongmai", "Sofia", "XMEye", "NetSurveillance")
    model_families: ClassVar[tuple[str, ...]] = ("XM",)
    notes: ClassVar[tuple[str, ...]] = (
        "TCP 34567 is a DVRIP port hint, not proof of protocol or vendor identity.",
        "Header layout: <BBHIIBBHI> (head, version, reserved, session, sequence, "
        "total, current, msg_id, length).",
        "OPMonitor Claim starts media delivery and is declared intrusive, disabled; "
        "capability is read from config.",
        "No config write, PTZ control, reboot or stream capture is performed by this adapter.",
        "Login uses operator-supplied credentials only; the password travels as the Sofia hash.",
        "Message ids and Ret codes are community-observed; verify against firmware.",
    )

    def __init__(self, connect: ConnectFn | None = None, timeout: float = 4.0) -> None:
        self.connect = connect
        self.timeout = timeout

    # ------------------------------------------------------------------ contract
    @classmethod
    def discovery_operations(cls) -> list[str]:
        return ["passive_dvrip_banner", "login_handshake", "device_info_query"]

    @classmethod
    def fingerprint_operations(cls) -> list[str]:
        return ["dvrip_header_magic", "json_status_codes", "frame_length_sanity"]

    @classmethod
    def capability_extraction(cls) -> list[str]:
        return ["channel_count", "codec_inventory", "rtsp_port", "ptz_presence"]

    @classmethod
    def safe_read_only_operations(cls) -> list[str]:
        return [
            "passive_fingerprint",
            "login_handshake",
            "device_info_query",
            "opmonitor_capability_query",
        ]

    @classmethod
    def authenticated_operations(cls) -> list[str]:
        return ["get_config_section", "read_net_config"]

    @classmethod
    def intrusive_operations(cls) -> list[str]:
        # Declared for planning only; never implemented or enabled.
        return ["set_config_section", "opmonitor_claim_stream", "ptz_control", "reboot_device"]

    @classmethod
    def unsupported_operations(cls) -> list[str]:
        # Explicit refusals: no silent fallback if a caller asks for these.
        return [
            "firmware_upgrade",
            "format_disk",
            "delete_user",
            "create_user",
        ]

    @classmethod
    def auth_modes(cls) -> list[str]:
        # Anonymous passive read, or the Sofia vendor login handshake.
        return ["none", "vendor-handshake"]

    @classmethod
    def capability_map(cls) -> dict[str, Any]:
        return {
            "fingerprint": "DVRIP header magic + JSON status codes",
            "login": f"message {MSG_LOGIN_REQUEST}/{MSG_LOGIN_RESPONSE}",
            "device_info": "config query over an authenticated DVRIP channel",
            "channel_count": "config query",
            "rtsp_port": "config query",
            "ptz_presence": "config query",
            "stream": f"OPMonitor (message {MSG_OPMACHINE_REQUEST}); claim is intrusive and disabled",
        }

    @classmethod
    def evidence_emitted(cls) -> list[str]:
        return [
            "port_hint",
            "fingerprint",
            "login",
            "configs",
            "exchange",
            "capabilities",
        ]

    @classmethod
    def rate_timeout_requirements(cls) -> dict[str, Any]:
        return {
            "request_timeout_seconds": 4.0,
            "connect_timeout_seconds": 3.0,
            "read_timeout_seconds": 4.0,
            "max_requests_per_host": 8,
            "max_frames_per_query": 16,
            "max_payload_bytes": DVRIP_MAX_PAYLOAD,
            "login_attempts_per_host": 1,
            "min_delay_between_requests": 0.0,
            "credential_lockout_aware": True,
            "retry_policy": "single attempt; no automatic re-login",
        }

    @classmethod
    def result_evidence_schema(cls) -> dict[str, Any]:
        schema = dict(super().result_evidence_schema())
        properties = dict(schema.get("properties") or {})
        properties.update(
            {
                "fingerprint": {"type": "object"},
                "port_hint": {"type": "object"},
                "login": {"type": "object"},
                "configs": {"type": "object"},
                "exchange": {"type": "object"},
            }
        )
        schema["properties"] = properties
        return schema

    @classmethod
    def fixtures(cls) -> list[str]:
        return [
            "dvrip_login_success",
            "dvrip_login_rejected",
            "dvrip_fragmented_response",
            "dvrip_unsolicited_keepalive",
            "dvrip_partial_header",
            "dvrip_garbage_prefix",
        ]

    @classmethod
    def unknowns(cls) -> list[str]:
        return [
            "Message ids and Ret codes are community-observed; firmware may differ.",
            "TCP 34567 is only a port hint, never proof of protocol or vendor identity.",
            "Stream claim (OPMonitor) is intrusive and is never performed here.",
        ]

    # ------------------------------------------------------------------ inspection
    async def inspect(
        self, target: AdapterTarget, credentials: AdapterCredentials | None = None
    ) -> AdapterResult:
        result = AdapterResult(
            protocol_id=self.protocol_id, host=target.host, port=target.port
        )
        result.evidence["port_hint"] = fingerprint_port_only(target.port).to_dict()
        try:
            transport = await self._open(target.host, target.port)
        except (OSError, asyncio.TimeoutError) as exc:
            result.errors.append(f"DVRIP connect failed: {type(exc).__name__}: {exc}")
            return result
        result.reachable = True
        try:
            if credentials is None:
                result.skipped = "login requires operator-supplied credentials"
                data = await self._passive_read(transport)
                fingerprint = fingerprint_bytes(data)
                result.evidence["fingerprint"] = fingerprint.to_dict()
                if fingerprint.matched:
                    result.observe(
                        "Xiongmai DVRIP protocol confirmed",
                        severity="info",
                        confidence="likely",
                        evidence="; ".join(fingerprint.reasons),
                        tags=["xiongmai", "dvrip", "protocol"],
                        matched_at=f"tcp://{target.host}:{target.port}",
                    )
                return result

            channel = DVRIPChannel(transport)
            login = await self.login_via(channel, credentials)
            result.auth_state = (
                "vendor-handshake" if login.success else "failed"
            )
            result.authenticated = login.success
            result.device_type = login.device_type
            result.evidence["login"] = login.to_dict()
            result.capabilities = {
                "channels": login.channels,
                "video_inputs": login.video_inputs,
                "device_type": login.device_type,
            }
            if not login.success:
                return result
            configs: dict[str, dict[str, Any]] = {}
            for name in DEFAULT_CONFIG_SECTIONS:
                data = await self.read_config(channel, login, name)
                if data is not None:
                    configs[name] = data
            result.evidence["configs"] = {
                name: summarise_config(data, name=name) for name, data in configs.items()
            }
            result.capabilities = capabilities_from_configs(configs, login)
            result.observe(
                "Xiongmai DVRIP session established (read-only)",
                severity="info",
                confidence="confirmed",
                evidence=(
                    f"login Ret=100; channels={login.channels} "
                    f"device_type={login.device_type or '?'} "
                    f"codecs={','.join(result.capabilities.get('codecs') or []) or '-'}"
                ),
                tags=["xiongmai", "dvrip", "inventory"],
                extra={
                    "channels": login.channels,
                    "codecs": result.capabilities.get("codecs") or [],
                    "rtsp_port": result.capabilities.get("rtsp_port"),
                },
                matched_at=f"tcp://{target.host}:{target.port}",
            )
            return result
        finally:
            await transport.close()

    async def _open(self, host: str, port: int) -> DVRIPTransport:
        if self.connect is not None:
            return await self.connect(host, port, self.timeout)
        return await open_stream_transport(host, port, self.timeout)

    async def _passive_read(self, transport: DVRIPTransport, *, max_chunks: int = 2) -> bytes:
        """Read whatever the device volunteers - nothing is sent."""
        data = bytearray()
        for _ in range(max_chunks):
            chunk = await transport.recv()
            if not chunk:
                break
            data.extend(chunk)
            if len(data) >= DVRIP_MAX_PAYLOAD:
                break
        return bytes(data)

    # ------------------------------------------------------------------ operations
    async def login(self, host: str, port: int, username: str, password: str) -> DVRIPLoginResult:
        """Open a connection, perform the login handshake and close it."""
        transport = await self._open(host, port)
        try:
            return await self.login_via(DVRIPChannel(transport), AdapterCredentials(username, password))
        finally:
            await transport.close()

    async def login_via(
        self, channel: DVRIPChannel, credentials: AdapterCredentials
    ) -> DVRIPLoginResult:
        """Login handshake on an existing channel (operator-supplied credentials only)."""
        exchange = await channel.request(
            MSG_LOGIN_REQUEST,
            {
                "UserName": credentials.username,
                "PassWord": sofia_hash(credentials.password),
                "EncryptType": "MD5",
                "LoginType": "DVRIP-Web",
            },
        )
        if exchange is None:
            return DVRIPLoginResult(attempted=True, detail="no login response")
        return parse_login_response(exchange.data)

    async def read_config(
        self, channel: DVRIPChannel, login: DVRIPLoginResult, name: str
    ) -> dict[str, Any] | None:
        """Read one allow-listed config section (never writes)."""
        if name not in READ_ONLY_CONFIG_SECTIONS:
            raise ValueError(
                f"config section {name!r} is not read-only-allow-listed; "
                f"allowed: {', '.join(READ_ONLY_CONFIG_SECTIONS)}"
            )
        exchange = await channel.request(
            MSG_GET_CONFIG_REQUEST,
            {"Name": name, "SessionID": login.session_hex()},
            session_id=login.session_id,
        )
        return exchange.data if exchange is not None else None

    async def device_info_query(
        self, channel: DVRIPChannel, login: DVRIPLoginResult
    ) -> dict[str, Any]:
        """Read the General section and redact any secret-looking values."""
        data = await self.read_config(channel, login, "General") or {}
        body = section_body("General", data)
        flat = redact_mapping(
            {key: str(value) for key, value in flatten_config(body)}, secret_tokens=_SECRET_KEY_TOKENS
        )
        return {"device_type": login.device_type, "channels": login.channels, "general": flat}

    async def opmonitor_capability_query(
        self, channel: DVRIPChannel, login: DVRIPLoginResult
    ) -> dict[str, Any]:
        """Stream capability from read-only config.

        The ``OPMonitor`` *Claim* operation starts media delivery, so it is
        declared intrusive and never sent here.  What the monitor would expose
        (codecs, channels, RTSP port) is read from ``Simplify.Encode`` and
        ``NetWork`` instead.
        """
        configs: dict[str, dict[str, Any]] = {}
        for name in ("Simplify.Encode", "NetWork"):
            data = await self.read_config(channel, login, name)
            if data is not None:
                configs[name] = data
        return capabilities_from_configs(configs, login)
