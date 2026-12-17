"""RTP/RTCP metadata and stream behaviour.

Read-only: parses packet headers only, never captures or reassembles stream
content.  Intended for classifying a media flow from captured bytes (e.g. a
PCAP import) without recording anything.

The static RTP payload-type table covers the well-known assignments; dynamic
payload types (96-127, e.g. H.264/H.265 negotiated over RTSP/SDP) are resolved
through an optional caller-supplied mapping.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class RTCPType(IntEnum):
    """RTCP compound packet types (RFC 3550)."""

    SR = 200  # Sender Report
    RR = 201  # Receiver Report
    SDES = 202  # Source Description
    BYE = 203  # Goodbye
    APP = 204  # Application-defined


#: Well-known static RTP payload types -> (codec, default clock rate Hz).
#: Dynamic types (96-127) are not listed here; they are resolved from SDP.
RTP_PAYLOAD_TYPES: dict[int, tuple[str, int]] = {
    0: ("PCMU", 8000),
    1: ("PCMA-1", 8000),
    2: ("G721/DVI-ADPCM", 8000),
    3: ("GSM", 8000),
    4: ("G723", 8000),
    5: ("DVI-ADPCM-4", 8000),
    6: ("DVI-ADPCM-3", 8000),
    7: ("LPC", 8000),
    8: ("PCMA", 8000),
    9: ("G722", 8000),
    10: ("L16-stereo", 44100),
    11: ("L16-mono", 44100),
    12: ("QCELP", 8000),
    13: ("CN", 8000),
    14: ("MPA", 90000),
    15: ("G728", 8000),
    16: ("DVI-ADPCM-1", 11025),
    17: ("DVI-ADPCM-2", 22050),
    18: ("G729", 8000),
    19: ("CN", 16000),
    20: ("unassigned", 90000),
    21: ("unassigned", 90000),
    22: ("unassigned", 90000),
    23: ("unassigned", 90000),
    24: ("unassigned", 90000),
    25: ("CelB", 90000),
    26: ("JPEG", 90000),
    27: ("unassigned", 90000),
    28: ("nv", 90000),
    29: ("unassigned", 90000),
    30: ("unassigned", 90000),
    31: ("H261", 90000),
    32: ("H263", 90000),
    33: ("H263-1998", 90000),
    34: ("H264", 90000),
    35: ("H265", 90000),
    36: ("unassigned", 90000),
    37: ("unassigned", 90000),
    38: ("unassigned", 90000),
    39: ("unassigned", 90000),
    40: ("unassigned", 90000),
    41: ("unassigned", 90000),
    42: ("unassigned", 90000),
    43: ("unassigned", 90000),
    44: ("unassigned", 90000),
    45: ("unassigned", 90000),
    46: ("unassigned", 90000),
    47: ("unassigned", 90000),
    48: ("unassigned", 90000),
    49: ("unassigned", 90000),
    50: ("unassigned", 90000),
    51: ("unassigned", 90000),
    52: ("unassigned", 90000),
    53: ("unassigned", 90000),
    54: ("unassigned", 90000),
    55: ("unassigned", 90000),
    56: ("unassigned", 90000),
    57: ("unassigned", 90000),
    58: ("unassigned", 90000),
    59: ("unassigned", 90000),
    60: ("unassigned", 90000),
    61: ("unassigned", 90000),
    62: ("unassigned", 90000),
    63: ("unassigned", 90000),
    64: ("unassigned", 90000),
    65: ("unassigned", 90000),
    66: ("unassigned", 90000),
    67: ("unassigned", 90000),
    68: ("unassigned", 90000),
    69: ("unassigned", 90000),
    70: ("unassigned", 90000),
    71: ("unassigned", 90000),
    72: ("unassigned", 90000),
    73: ("unassigned", 90000),
    74: ("unassigned", 90000),
    75: ("unassigned", 90000),
    76: ("unassigned", 90000),
    77: ("unassigned", 90000),
    78: ("unassigned", 90000),
    79: ("unassigned", 90000),
    90: ("unassigned", 90000),
    91: ("unassigned", 90000),
    92: ("unassigned", 90000),
    93: ("unassigned", 90000),
    94: ("unassigned", 90000),
    95: ("unassigned", 90000),
    96: ("unassigned", 90000),
    97: ("unassigned", 90000),
    98: ("unassigned", 90000),
    99: ("unassigned", 90000),
    100: ("unassigned", 90000),
    101: ("telephone-event", 8000),
    102: ("unassigned", 90000),
    103: ("unassigned", 90000),
    104: ("unassigned", 90000),
    105: ("unassigned", 90000),
    106: ("unassigned", 90000),
    107: ("unassigned", 90000),
    108: ("unassigned", 90000),
    109: ("unassigned", 90000),
    110: ("unassigned", 90000),
    111: ("unassigned", 90000),
    112: ("unassigned", 90000),
    113: ("unassigned", 90000),
    114: ("unassigned", 90000),
    115: ("unassigned", 90000),
    116: ("unassigned", 90000),
    117: ("unassigned", 90000),
    118: ("unassigned", 90000),
    119: ("unassigned", 90000),
    120: ("unassigned", 90000),
    121: ("unassigned", 90000),
    122: ("unassigned", 90000),
    123: ("unassigned", 90000),
    124: ("unassigned", 90000),
    125: ("unassigned", 90000),
    126: ("unassigned", 90000),
    127: ("unassigned", 90000),
}


@dataclass(slots=True)
class RTPPacket:
    """Parsed RTP header fields (RFC 3550)."""

    version: int = 0
    padding: bool = False
    extension: bool = False
    csrc_count: int = 0
    marker: bool = False
    payload_type: int = 0
    sequence: int = 0
    timestamp: int = 0
    ssrc: int = 0
    csrc: list[int] = field(default_factory=list)
    payload: bytes = field(default_factory=bytes)

    @property
    def valid(self) -> bool:
        return self.version == 2


@dataclass(slots=True)
class RTCPCommon:
    """RTCP common header fields (first 4 bytes of every RTCP packet)."""

    version: int = 0
    padding: bool = False
    count: int = 0
    packet_type: int = 0
    length: int = 0  # in 32-bit words, minus one


@dataclass(slots=True)
class RTCPReportBlock:
    """One reception report block (SR/RR)."""

    ssrc: int = 0
    fraction_lost: int = 0
    packets_lost: int = 0
    extended_highest_sequence: int = 0
    jitter: int = 0
    last_sr: int = 0
    delay_since_last_sr: int = 0


@dataclass(slots=True)
class RTCPSenderInfo:
    """Sender information block within an SR packet."""

    ssrc: int = 0
    ntp_timestamp_msw: int = 0
    ntp_timestamp_lsw: int = 0
    rtp_timestamp: int = 0
    sender_packet_count: int = 0
    sender_octet_count: int = 0


@dataclass(slots=True)
class RTCPSDESItem:
    """One SDES item (type + text)."""

    item_type: int = 0
    text: str = ""


@dataclass(slots=True)
class RTCPSDESChunk:
    """One SDES chunk (SSRC + items)."""

    ssrc: int = 0
    items: list[RTCPSDESItem] = field(default_factory=list)


@dataclass(slots=True)
class RTCPPacket:
    """Parsed RTCP packet."""

    common: RTCPCommon = field(default_factory=RTCPCommon)
    sender_info: RTCPSenderInfo | None = None
    report_blocks: list[RTCPReportBlock] = field(default_factory=list)
    sdes_chunks: list[RTCPSDESChunk] = field(default_factory=list)
    bye_ssrcs: list[int] = field(default_factory=list)
    app_name: str = ""
    app_data: bytes = field(default_factory=bytes)
    raw: bytes = field(default_factory=bytes)


@dataclass(slots=True)
class StreamBehavior:
    """Classification of one observed RTP/RTCP media flow.

    Read-only inference only: no stream content is captured or reassembled.
    """

    ssrc: int | None = None
    payload_type: int | None = None
    codec: str = ""
    clock_rate: int = 0
    packet_count: int = 0
    ssrc_stable: bool = False
    first_sequence: int | None = None
    last_sequence: int | None = None
    first_timestamp: int | None = None
    last_timestamp: int | None = None
    rtcp_packets: int = 0
    has_sender_report: bool = False
    has_receiver_report: bool = False
    has_bye: bool = False
    media_type: str = "unknown"  # "video", "audio", "unknown"


# ------------------------------------------------------------------ RTP parsing


def parse_rtp_packet(data: bytes) -> RTPPacket | None:
    """Parse one RTP packet from raw bytes.

    Returns ``None`` when the buffer is too short or the version is not 2.
    Nothing is validated beyond the header, so short/truncated captures fail
    safely instead of raising.
    """
    if len(data) < 12:
        return None
    first = data[0]
    version = (first >> 6) & 0x03
    padding = bool(first & 0x20)
    extension = bool(first & 0x10)
    csrc_count = first & 0x0F
    second = data[1]
    marker = bool(second & 0x80)
    payload_type = second & 0x7F
    if version != 2:
        return None
    sequence = int.from_bytes(data[2:4], "big")
    timestamp = int.from_bytes(data[4:8], "big")
    ssrc = int.from_bytes(data[8:12], "big")
    csrc: list[int] = []
    offset = 12
    for _ in range(csrc_count):
        if offset + 4 > len(data):
            break
        csrc.append(int.from_bytes(data[offset : offset + 4], "big"))
        offset += 4
    payload = data[offset:]
    return RTPPacket(
        version=version,
        padding=padding,
        extension=extension,
        csrc_count=csrc_count,
        marker=marker,
        payload_type=payload_type,
        sequence=sequence,
        timestamp=timestamp,
        ssrc=ssrc,
        csrc=csrc,
        payload=payload,
    )


def parse_rtcp_packet(data: bytes) -> RTCPPacket | None:
    """Parse one RTCP packet from raw bytes.

    Returns ``None`` on truncation or unknown version.  Only the common header
    and the block structure for SR/RR/SDES/BYE/APP are parsed; report-block
    contents are best-effort.
    """
    if len(data) < 4:
        return None
    first = data[0]
    version = (first >> 6) & 0x03
    padding = bool(first & 0x20)
    count = first & 0x1F
    packet_type = data[1]
    length = int.from_bytes(data[2:4], "big")
    if version != 2:
        return None
    packet = RTCPPacket()
    packet.common = RTCPCommon(
        version=version,
        padding=padding,
        count=count,
        packet_type=packet_type,
        length=length,
    )
    packet.raw = data[: (length + 1) * 4] if length else data
    body = data[4:]
    if packet_type == RTCPType.SR:
        if len(body) >= 20:
            packet.sender_info = RTCPSenderInfo(
                ssrc=int.from_bytes(body[0:4], "big"),
                ntp_timestamp_msw=int.from_bytes(body[4:8], "big"),
                ntp_timestamp_lsw=int.from_bytes(body[8:12], "big"),
                rtp_timestamp=int.from_bytes(body[12:16], "big"),
                sender_packet_count=int.from_bytes(body[16:20], "big"),
            )
            body = body[20:]
        for _ in range(count):
            if len(body) < 24:
                break
            packet.report_blocks.append(
                RTCPReportBlock(
                    ssrc=int.from_bytes(body[0:4], "big"),
                    fraction_lost=body[4],
                    packets_lost=int.from_bytes(body[5:8], "big"),
                    extended_highest_sequence=int.from_bytes(body[8:12], "big"),
                    jitter=int.from_bytes(body[12:16], "big"),
                    last_sr=int.from_bytes(body[16:20], "big"),
                    delay_since_last_sr=int.from_bytes(body[20:24], "big"),
                )
            )
            body = body[24:]
    elif packet_type == RTCPType.RR:
        # RR has no sender info: body starts with the sender SSRC (4 bytes),
        # then count report blocks of 24 bytes each.
        if len(body) >= 4:
            body = body[4:]  # skip sender SSRC
        for _ in range(count):
            if len(body) < 24:
                break
            packet.report_blocks.append(
                RTCPReportBlock(
                    ssrc=int.from_bytes(body[0:4], "big"),
                    fraction_lost=body[4],
                    packets_lost=int.from_bytes(body[5:8], "big"),
                    extended_highest_sequence=int.from_bytes(body[8:12], "big"),
                    jitter=int.from_bytes(body[12:16], "big"),
                    last_sr=int.from_bytes(body[16:20], "big"),
                    delay_since_last_sr=int.from_bytes(body[20:24], "big"),
                )
            )
            body = body[24:]
    elif packet_type == RTCPType.SDES:
        while len(body) >= 4:
            ssrc = int.from_bytes(body[0:4], "big")
            body = body[4:]
            items: list[RTCPSDESItem] = []
            while len(body) >= 2:
                item_type = body[0]
                item_len = body[1]
                body = body[2:]
                if item_type == 0 or item_len == 0:
                    break
                if len(body) < item_len:
                    break
                items.append(
                    RTCPSDESItem(
                        item_type=item_type,
                        text=body[:item_len].decode("utf-8", errors="replace"),
                    )
                )
                body = body[item_len:]
            packet.sdes_chunks.append(RTCPSDESChunk(ssrc=ssrc, items=items))
    elif packet_type == RTCPType.BYE:
        i = 0
        while i + 4 <= len(body):
            packet.bye_ssrcs.append(int.from_bytes(body[i : i + 4], "big"))
            i += 4
        if i < len(body):
            reason_len = body[i]
            i += 1 + reason_len
    elif packet_type == RTCPType.APP and len(body) >= 8:
        packet.app_name = body[4:8].decode("utf-8", errors="replace")
        packet.app_data = body[8:]
    return packet


# ------------------------------------------------------------------ classification


def classify_stream(
    packets: list[RTPPacket | RTCPPacket],
    *,
    dynamic_types: dict[int, tuple[str, int]] | None = None,
) -> StreamBehavior:
    """Classify one media flow from parsed packets.

    ``dynamic_types`` maps dynamic payload types (96-127) to ``(codec, clock_rate)``,
    as learned from SDP ``a=rtpmap`` lines.  Nothing about the payload is
    inspected beyond headers - this is behaviour classification, not content
    capture.
    """
    behavior = StreamBehavior()
    dynamic_types = dynamic_types or {}
    rtp_packets = [p for p in packets if isinstance(p, RTPPacket)]
    rtcp_packets = [p for p in packets if isinstance(p, RTCPPacket)]

    if not rtp_packets and not rtcp_packets:
        return behavior

    first = rtp_packets[0] if rtp_packets else None
    behavior.ssrc = first.ssrc if first else None
    behavior.payload_type = first.payload_type if first else None
    behavior.packet_count = len(rtp_packets)

    # Codec / clock rate: static table first, then dynamic mapping.
    if behavior.payload_type is not None:
        # Dynamic types (96-127) are resolved from SDP rtpmap first; the static
        # table is a fallback for well-known assignments.
        dyn = dynamic_types.get(behavior.payload_type)
        if dyn:
            behavior.codec, behavior.clock_rate = dyn
        else:
            static = RTP_PAYLOAD_TYPES.get(behavior.payload_type)
            if static:
                behavior.codec, behavior.clock_rate = static
            else:
                behavior.codec = f"dynamic-{behavior.payload_type}"
                behavior.clock_rate = 90000

    # Media type from codec name.
    codec_l = behavior.codec.lower()
    if any(k in codec_l for k in ("h264", "h265", "h263", "h261", "jpeg", "mpeg")):
        behavior.media_type = "video"
    elif any(k in codec_l for k in ("pcm", "g7", "gsm", "l16", "qcelp", "cn", "mpa", "event")):
        behavior.media_type = "audio"

    # SSRC stability: all RTP packets must share the first SSRC.
    if behavior.ssrc is not None:
        behavior.ssrc_stable = all(p.ssrc == behavior.ssrc for p in rtp_packets)

    if rtp_packets:
        behavior.first_sequence = rtp_packets[0].sequence
        behavior.last_sequence = rtp_packets[-1].sequence
        behavior.first_timestamp = rtp_packets[0].timestamp
        behavior.last_timestamp = rtp_packets[-1].timestamp

    for p in rtcp_packets:
        pt = p.common.packet_type
        behavior.rtcp_packets += 1
        if pt == RTCPType.SR:
            behavior.has_sender_report = True
        elif pt == RTCPType.RR:
            behavior.has_receiver_report = True
        elif pt == RTCPType.BYE:
            behavior.has_bye = True

    return behavior
