"""MPEG-TS muxing and structural validation for reconstructed media.

The muxer writes a real single-program transport stream: PAT and PMT tables
(with MPEG-2 CRC32), one video elementary PID carrying PES packets with 33-bit
90 kHz presentation timestamps, PCR in the adaptation field of each PES start
and continuity counters per PID.  H.264 maps to stream type 0x1B, H.265 to
0x24.

Muxing is refused - with a reason - when the capture did not provide enough to
make a decodable file: unknown clock rate, no complete access units, or no
SPS/PPS parameter sets.  The Annex B output then remains the reconstruction.

:func:`parse_mpegts` parses the result back (PSI tables, CRCs, continuity,
PES headers, PTS/PCR) so tests and operators can validate a derivative
structurally without an external demuxer.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from .annexb import ANNEX_B_START_CODE, collect_parameter_sets, required_parameter_set_types
from .models import AccessUnit, Codec, ReconstructionError

__all__ = [
    "TS_PACKET_SIZE",
    "MpegTsInfo",
    "MuxResult",
    "MuxingError",
    "mux_mpegts",
    "parse_mpegts",
]

#: Every transport-stream packet is exactly 188 bytes.
TS_PACKET_SIZE = 188
SYNC_BYTE = 0x47
PID_PAT = 0x0000
PID_PMT = 0x1000
PID_VIDEO = 0x0100
PROGRAM_NUMBER = 1
STREAM_TYPE_H264 = 0x1B
STREAM_TYPE_H265 = 0x24
VIDEO_STREAM_ID = 0xE0

_TS_CLOCK = 90_000
_PTS_MASK = (1 << 33) - 1
_PCR_LEAD_TICKS = 3600  # 40 ms at 90 kHz
_PSI_REPEAT_INTERVAL = 30
_PARAMETER_SET_NAMES = {7: "SPS", 8: "PPS", 32: "VPS", 33: "SPS", 34: "PPS"}


class MuxingError(ReconstructionError):
    """The muxer was asked to write something structurally impossible."""


@dataclass(slots=True)
class MuxResult:
    """Muxed transport stream and the timestamps that were written."""

    data: bytes = b""
    container: str = ""
    reason: str = ""
    pts: tuple[int, ...] = ()
    access_units: int = 0

    @property
    def muxed(self) -> bool:
        return bool(self.data)


# ---------------------------------------------------------------------- muxing


def _mpeg_crc32(data: bytes) -> int:
    """MPEG-2 CRC32 (poly 0x04C11DB7, init all ones, no final xor)."""
    crc = 0xFFFFFFFF
    for byte in data:
        crc ^= byte << 24
        for _ in range(8):
            crc = ((crc << 1) ^ 0x04C11DB7) & 0xFFFFFFFF if crc & 0x80000000 else (crc << 1) & 0xFFFFFFFF
    return crc


def _psi_section(table_id: int, body: bytes) -> bytes:
    section_length = len(body) + 4  # CRC32 trailer
    if section_length > 0x3FD:
        raise MuxingError("PSI section too large for a single transport packet")
    header = bytes([table_id, 0xB0 | ((section_length >> 8) & 0x0F), section_length & 0xFF])
    payload = header + body
    return payload + _mpeg_crc32(payload).to_bytes(4, "big")


def _pat_section() -> bytes:
    body = (
        PROGRAM_NUMBER.to_bytes(2, "big")
        + b"\xC1"  # reserved '11', version 0, current_next 1
        + b"\x00\x00"  # section_number, last_section_number
        + PROGRAM_NUMBER.to_bytes(2, "big")
        + (0xE000 | PID_PMT).to_bytes(2, "big")
    )
    return _psi_section(0x00, body)


def _pmt_section(stream_type: int) -> bytes:
    body = (
        PROGRAM_NUMBER.to_bytes(2, "big")
        + b"\xC1"
        + b"\x00\x00"
        + (0xE000 | PID_VIDEO).to_bytes(2, "big")  # PCR PID
        + b"\xF0\x00"  # program_info_length
        + bytes([stream_type])
        + (0xE000 | PID_VIDEO).to_bytes(2, "big")
        + b"\xF0\x00"  # ES_info_length
    )
    return _psi_section(0x02, body)


def _encode_pts(pts: int) -> bytes:
    value = pts & _PTS_MASK
    return bytes(
        [
            0x20 | (((value >> 30) & 0x07) << 1) | 0x01,
            (value >> 22) & 0xFF,
            (((value >> 15) & 0x7F) << 1) | 0x01,
            (value >> 7) & 0xFF,
            ((value & 0x7F) << 1) | 0x01,
        ]
    )


def _encode_pcr(pcr: int) -> bytes:
    base = pcr & _PTS_MASK
    extension = 0
    return bytes(
        [
            (base >> 25) & 0xFF,
            (base >> 17) & 0xFF,
            (base >> 9) & 0xFF,
            (base >> 1) & 0xFF,
            ((base & 0x01) << 7) | 0x7E | ((extension >> 8) & 0x01),
            extension & 0xFF,
        ]
    )


def _pes_packet(pts: int, payload: bytes) -> bytes:
    """One video PES packet with a PTS and the elementary-stream payload."""
    header = (
        b"\x00\x00\x01"
        + bytes([VIDEO_STREAM_ID, 0x00, 0x00])  # length 0 is allowed for video
        + b"\x84\x80\x05"  # '10' marker, alignment, PTS only, 5 header bytes
        + _encode_pts(pts)
    )
    return header + payload


class _TsWriter:
    """Emit 188-byte transport packets with per-PID continuity counters."""

    def __init__(self) -> None:
        self.chunks: list[bytes] = []
        self._continuity: dict[int, int] = {}

    def emit_psi(self, pid: int, section: bytes) -> None:
        payload = b"\x00" + section  # pointer_field
        if len(payload) > 184:
            raise MuxingError("PSI section does not fit in one transport packet")
        payload += b"\xFF" * (184 - len(payload))
        self._emit(pid, payload, pusi=True)

    def emit_pes(self, pid: int, pes: bytes, *, pcr: int) -> None:
        offset = 0
        first = True
        while offset < len(pes):
            remaining = pes[offset:]
            want_pcr = first
            max_payload = 176 if want_pcr else 184
            chunk = remaining[:max_payload]
            offset += len(chunk)
            if len(chunk) == 184 and not want_pcr:
                adaptation = b""
                afc = 0b01
            else:
                afc = 0b11
                adaptation_length = 183 - len(chunk)
                if want_pcr:
                    body = b"\x10" + _encode_pcr(pcr)
                    adaptation = (
                        bytes([adaptation_length])
                        + body
                        + b"\xFF" * (adaptation_length - len(body))
                    )
                else:
                    adaptation = bytes([adaptation_length]) + b"\xFF" * adaptation_length
            self._emit(pid, chunk, pusi=first, afc=afc, adaptation=adaptation)
            first = False

    def _emit(
        self,
        pid: int,
        payload: bytes,
        *,
        pusi: bool,
        afc: int = 0b01,
        adaptation: bytes = b"",
    ) -> None:
        continuity = self._continuity.get(pid, 0)
        self._continuity[pid] = (continuity + 1) & 0x0F
        header = bytes(
            [
                SYNC_BYTE,
                (0x40 if pusi else 0x00) | ((pid >> 8) & 0x1F),
                pid & 0xFF,
                (afc << 4) | continuity,
            ]
        )
        packet = header + adaptation + payload
        if len(packet) != TS_PACKET_SIZE:
            raise MuxingError(
                f"transport packet for pid {pid} is {len(packet)} bytes, expected {TS_PACKET_SIZE}"
            )
        self.chunks.append(packet)


def _signed_timestamp(value: int, base: int) -> int:
    """Signed 32-bit difference (wrap-aware)."""
    diff = (value - base) & 0xFFFFFFFF
    return diff - 0x100000000 if diff >= 0x80000000 else diff


def _presentation_timestamps(units: list[AccessUnit], clock_rate: int) -> tuple[int, ...]:
    elapsed = 0
    previous = units[0].timestamp
    stamps: list[int] = []
    last = -1
    for index, unit in enumerate(units):
        if index:
            delta = _signed_timestamp(unit.timestamp, previous)
            if delta > 0:
                elapsed += delta
            previous = unit.timestamp
        pts = (elapsed * _TS_CLOCK // clock_rate) & _PTS_MASK
        if pts <= last:
            # A backwards timestamp discontinuity must not break the container's
            # monotonic time base; nudge forward and let the report explain it.
            pts = (last + 1) & _PTS_MASK
        stamps.append(pts)
        last = pts
    return tuple(stamps)


def mux_mpegts(
    access_units: Iterable[AccessUnit],
    *,
    codec: Codec,
    clock_rate: int,
) -> MuxResult:
    """Mux complete access units into an MPEG-TS, or explain why not."""
    stream_type = {Codec.H264: STREAM_TYPE_H264, Codec.H265: STREAM_TYPE_H265}.get(codec)
    if stream_type is None:
        return MuxResult(reason=f"codec {codec.value} has no MPEG-TS mapping")
    if clock_rate <= 0:
        return MuxResult(reason="RTP clock rate is unknown; timestamps cannot map to 90 kHz")
    units = [unit for unit in access_units if unit.complete and unit.nal_units]
    if not units:
        return MuxResult(reason="no complete access units to mux")
    parameter_sets = collect_parameter_sets(
        (nal for unit in units for nal in unit.nal_units), codec
    )
    missing = sorted(
        nal_type
        for nal_type in required_parameter_set_types(codec)
        if not parameter_sets.get(nal_type)
    )
    if missing:
        names = ", ".join(_PARAMETER_SET_NAMES.get(item, str(item)) for item in missing)
        return MuxResult(reason=f"codec configuration is incomplete: no {names} observed")

    stamps = _presentation_timestamps(units, clock_rate)
    writer = _TsWriter()
    writer.emit_psi(PID_PAT, _pat_section())
    writer.emit_psi(PID_PMT, _pmt_section(stream_type))
    for index, (unit, pts) in enumerate(zip(units, stamps, strict=True)):
        if index and index % _PSI_REPEAT_INTERVAL == 0:
            writer.emit_psi(PID_PAT, _pat_section())
            writer.emit_psi(PID_PMT, _pmt_section(stream_type))
        elementary = b"".join(ANNEX_B_START_CODE + nal.data for nal in unit.nal_units)
        pcr = pts - _PCR_LEAD_TICKS if pts >= _PCR_LEAD_TICKS else 0
        writer.emit_pes(PID_VIDEO, _pes_packet(pts, elementary), pcr=pcr)
    return MuxResult(
        data=b"".join(writer.chunks),
        container="mpegts",
        pts=stamps,
        access_units=len(units),
    )


# ------------------------------------------------------------------ validation


@dataclass(slots=True)
class MpegTsInfo:
    """Structural facts parsed back out of a transport stream."""

    packets: int = 0
    programs: dict[int, int] = field(default_factory=dict)
    pcr_pid: int | None = None
    stream_types: dict[int, int] = field(default_factory=dict)
    pts: list[int] = field(default_factory=list)
    pcr_values: list[int] = field(default_factory=list)
    payload_prefixes: list[bytes] = field(default_factory=list)
    pids: dict[int, int] = field(default_factory=dict)
    continuity_errors: int = 0
    errors: list[str] = field(default_factory=list)

    @property
    def video_pids(self) -> list[int]:
        return sorted(
            pid for pid, stream_type in self.stream_types.items() if stream_type in (0x1B, 0x24)
        )


def _section_at(payload: bytes, info: MpegTsInfo, label: str) -> bytes | None:
    """Return one complete PSI section from a TS payload, verifying its CRC."""
    if not payload:
        info.errors.append(f"{label}: empty payload")
        return None
    pointer = payload[0]
    section = payload[1 + pointer :]
    if len(section) < 3:
        info.errors.append(f"{label}: short section")
        return None
    section_length = ((section[1] & 0x0F) << 8) | section[2]
    total = 3 + section_length
    if total > len(section):
        info.errors.append(f"{label}: section spans transport packets (validator limitation)")
        return None
    expected = int.from_bytes(section[total - 4 : total], "big")
    if _mpeg_crc32(section[: total - 4]) != expected:
        info.errors.append(f"{label}: CRC mismatch")
        return None
    return section[:total]


def _parse_pat(section: bytes, info: MpegTsInfo) -> None:
    body = section[3:-4]
    index = 5
    while index + 4 <= len(body):
        program = int.from_bytes(body[index : index + 2], "big")
        pid = ((body[index + 2] & 0x1F) << 8) | body[index + 3]
        if program:
            info.programs[program] = pid
        index += 4


def _parse_pmt(section: bytes, info: MpegTsInfo) -> None:
    body = section[3:-4]
    if len(body) < 9:
        info.errors.append("PMT: short body")
        return
    info.pcr_pid = ((body[5] & 0x1F) << 8) | body[6]
    program_info_length = ((body[7] & 0x0F) << 8) | body[8]
    index = 9 + program_info_length
    while index + 5 <= len(body):
        stream_type = body[index]
        pid = ((body[index + 1] & 0x1F) << 8) | body[index + 2]
        es_info_length = ((body[index + 3] & 0x0F) << 8) | body[index + 4]
        info.stream_types[pid] = stream_type
        index += 5 + es_info_length


def _decode_pts(raw: bytes) -> int:
    return (
        (((raw[0] >> 1) & 0x07) << 30)
        | (raw[1] << 22)
        | (((raw[2] >> 1) & 0x7F) << 15)
        | (raw[3] << 7)
        | ((raw[4] >> 1) & 0x7F)
    )


def _finish_pes(buffer: bytearray, info: MpegTsInfo, pid: int) -> None:
    data = bytes(buffer)
    if len(data) < 9 or not data.startswith(b"\x00\x00\x01"):
        info.errors.append(f"PES on pid {pid}: missing start code")
        return
    if data[6] & 0xC0 != 0x80:
        info.errors.append(f"PES on pid {pid}: bad marker bits")
        return
    flags = (data[7] >> 6) & 0x03
    header_length = data[8]
    if len(data) < 9 + header_length:
        info.errors.append(f"PES on pid {pid}: truncated header")
        return
    if flags & 0x02:
        if header_length < 5:
            info.errors.append(f"PES on pid {pid}: PTS flag without PTS bytes")
            return
        raw = data[9:14]
        for index in (0, 2, 4):
            if not raw[index] & 0x01:
                info.errors.append(f"PES on pid {pid}: PTS marker bit missing")
                return
        info.pts.append(_decode_pts(raw))
    info.payload_prefixes.append(data[9 + header_length : 13 + header_length])


def parse_mpegts(data: bytes) -> MpegTsInfo:
    """Parse a transport stream back into programs, stream types and PES facts."""
    info = MpegTsInfo()
    if len(data) % TS_PACKET_SIZE:
        info.errors.append("transport stream is not a multiple of 188 bytes")
    packet_count = len(data) // TS_PACKET_SIZE
    last_continuity: dict[int, int] = {}
    for index in range(packet_count):
        packet = data[index * TS_PACKET_SIZE : (index + 1) * TS_PACKET_SIZE]
        if packet[0] != SYNC_BYTE:
            info.errors.append(f"packet {index}: missing sync byte")
            continue
        info.packets += 1
        pusi = bool(packet[1] & 0x40)
        pid = ((packet[1] & 0x1F) << 8) | packet[2]
        info.pids[pid] = info.pids.get(pid, 0) + 1
        if (packet[3] >> 6) & 0x03:
            info.errors.append(f"packet {index}: scrambled payload")
        afc = (packet[3] >> 4) & 0x03
        continuity = packet[3] & 0x0F
        if afc & 0x01:
            previous = last_continuity.get(pid)
            if previous is not None and ((previous + 1) & 0x0F) != continuity:
                info.continuity_errors += 1
            last_continuity[pid] = continuity
        offset = 4
        if afc & 0x02:
            adaptation_length = packet[offset]
            offset += 1
            if adaptation_length > 183:
                info.errors.append(f"packet {index}: invalid adaptation field length")
                continue
            if adaptation_length:
                flags = packet[offset]
                if flags & 0x10 and adaptation_length >= 7:
                    raw = packet[offset + 1 : offset + 7]
                    base = (
                        (raw[0] << 25)
                        | (raw[1] << 17)
                        | (raw[2] << 9)
                        | (raw[3] << 1)
                        | (raw[4] >> 7)
                    )
                    info.pcr_values.append(base)
                offset += adaptation_length
        if not afc & 0x01:
            continue
        payload = packet[offset:]
        if not pusi:
            continue
        if pid == PID_PAT:
            section = _section_at(payload, info, "PAT")
            if section is not None and section[0] == 0x00:
                _parse_pat(section, info)
        elif pid in info.programs.values():
            section = _section_at(payload, info, "PMT")
            if section is not None and section[0] == 0x02:
                _parse_pmt(section, info)

    video_pids = set(info.video_pids)
    if video_pids:
        buffers: dict[int, bytearray] = {}
        for index in range(packet_count):
            packet = data[index * TS_PACKET_SIZE : (index + 1) * TS_PACKET_SIZE]
            if len(packet) < 4 or packet[0] != SYNC_BYTE:
                continue
            pusi = bool(packet[1] & 0x40)
            pid = ((packet[1] & 0x1F) << 8) | packet[2]
            if pid not in video_pids:
                continue
            afc = (packet[3] >> 4) & 0x03
            if not afc & 0x01:
                continue
            offset = 4
            if afc & 0x02:
                adaptation_length = packet[offset]
                offset += 1 + adaptation_length
            payload = packet[offset:]
            if pusi:
                if pid in buffers:
                    _finish_pes(buffers[pid], info, pid)
                buffers[pid] = bytearray()
            if pid in buffers:
                buffers[pid].extend(payload)
        for pid, buffer in sorted(buffers.items()):
            _finish_pes(buffer, info, pid)
    return info
