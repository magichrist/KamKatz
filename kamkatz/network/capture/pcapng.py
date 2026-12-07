"""Bounded PCAP and PCAPNG reading and writing.

Capture files are untrusted input: a hostile file can claim a multi-gigabyte
packet or a block longer than the file itself.  The reader therefore

* refuses files above ``max_file_bytes`` before reading them,
* never allocates more than the declared block or packet length after checking
  it against what remains in the file and against :data:`MAX_PACKET_BYTES`,
* stops at the first malformed or truncated structure and sets
  :attr:`PcapReader.truncated` instead of raising from deep inside a file, and
* skips unknown PCAPNG blocks by their declared length.

Both classic PCAP endiannesses and both microsecond/nanosecond magics are
understood, as are PCAPNG sections with either byte order, multiple interface
description blocks, enhanced/simple/obsolete packet blocks.

This module only moves bytes; it never dissects a packet, executes content or
opens a network handle.
"""

from __future__ import annotations

import math
import os
import struct
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path

from .models import CaptureError

__all__ = [
    "DEFAULT_MAX_FILE_BYTES",
    "MAX_PACKET_BYTES",
    "InterfaceMetadata",
    "PcapFormatError",
    "PcapLimitError",
    "PcapReader",
    "PcapRecord",
    "detect_format",
    "write_pcap",
    "write_pcapng",
]

#: Default ceiling for a capture file opened by the reader (512 MiB).
DEFAULT_MAX_FILE_BYTES = 512 * 1024 * 1024
#: Hard ceiling for one packet; above any realistic snap length.
MAX_PACKET_BYTES = 262_144

_PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"
_PCAPNG_BOM_LE = b"\x4d\x3c\x2b\x1a"
_PCAPNG_BOM_BE = b"\x1a\x2b\x3c\x4d"

#: magic bytes -> (struct endianness, timestamp units per second)
_PCAP_MAGICS: dict[bytes, tuple[str, int]] = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}

_BLOCK_SHB = 0x0A0D0D0A
_BLOCK_IDB = 0x00000001
_BLOCK_PB_OBSOLETE = 0x00000002
_BLOCK_SPB = 0x00000003
_BLOCK_EPB = 0x00000006


class PcapFormatError(CaptureError, ValueError):
    """The file is not a well-formed PCAP/PCAPNG capture."""


class PcapLimitError(PcapFormatError):
    """The file exceeds a configured parsing resource limit."""


@dataclass(frozen=True, slots=True)
class InterfaceMetadata:
    """One interface described by a PCAPNG IDB (or the PCAP global header)."""

    interface_id: int
    link_type: int
    snaplen: int
    timestamp_resolution: float = 1e-6
    section: int = 0

    def __post_init__(self) -> None:
        for label in ("interface_id", "link_type", "snaplen", "section"):
            value = getattr(self, label)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise PcapFormatError(f"{label} must be a non-negative integer")
        if not math.isfinite(self.timestamp_resolution) or self.timestamp_resolution <= 0:
            raise PcapFormatError("timestamp_resolution must be a finite positive number")


@dataclass(frozen=True, slots=True)
class PcapRecord:
    """One captured packet, without any protocol dissection."""

    index: int
    timestamp: float
    link_type: int
    captured_len: int
    original_len: int
    data: bytes

    def __post_init__(self) -> None:
        if self.index < 0:
            raise PcapFormatError("record index must be >= 0")
        if self.captured_len != len(self.data):
            raise PcapFormatError("captured_len must match the packet data length")
        if self.original_len < self.captured_len:
            raise PcapFormatError("original_len must be >= captured_len")
        if not math.isfinite(self.timestamp):
            raise PcapFormatError("timestamp must be finite")


class PcapReader:
    """Iterate over the packets of a PCAP or PCAPNG file safely.

    ``interfaces`` is only complete once iteration finishes (or is closed);
    a consumer that breaks early sees the metadata discovered so far.
    ``truncated`` is set when the file ended in the middle of a structure or
    described one that could not be trusted.
    """

    def __init__(self, path: str | Path, *, max_file_bytes: int = DEFAULT_MAX_FILE_BYTES) -> None:
        if isinstance(max_file_bytes, bool) or not isinstance(max_file_bytes, int):
            raise ValueError("max_file_bytes must be an integer")
        if max_file_bytes < 1:
            raise ValueError("max_file_bytes must be positive")
        self.path = Path(path)
        self.max_file_bytes = max_file_bytes
        self.format: str = ""
        self.truncated: bool = False
        self.interfaces: tuple[InterfaceMetadata, ...] = ()
        self.records_read: int = 0
        self.bytes_read: int = 0

    def __iter__(self) -> Iterator[PcapRecord]:
        try:
            size = self.path.stat().st_size
        except OSError as exc:
            raise PcapFormatError(f"cannot read capture file {self.path}: {exc}") from exc
        if size > self.max_file_bytes:
            raise PcapLimitError(
                f"capture file is {size} bytes, over the {self.max_file_bytes}-byte parsing limit"
            )
        self.truncated = False
        self.records_read = 0
        self.bytes_read = 0
        self.interfaces = ()
        with self.path.open("rb") as handle:
            magic = handle.read(4)
            self.bytes_read = len(magic)
            if magic == _PCAPNG_MAGIC:
                self.format = "pcapng"
                handle.seek(0)
                self.bytes_read = 0
                yield from self._iter_pcapng(handle)
            elif magic in _PCAP_MAGICS:
                self.format = "pcap"
                yield from self._iter_pcap(handle, magic)
            else:
                shown = magic.hex() if magic else "<empty>"
                raise PcapFormatError(f"unrecognized capture magic {shown} in {self.path}")

    def read_all(self) -> list[PcapRecord]:
        """Materialize every record (still bounded by ``max_file_bytes``)."""
        return list(self)

    # ------------------------------------------------------------------ classic PCAP
    def _iter_pcap(self, handle, magic: bytes) -> Iterator[PcapRecord]:
        endian, resolution = _PCAP_MAGICS[magic]
        header = handle.read(20)
        self.bytes_read += len(header)
        if len(header) < 20:
            raise PcapFormatError("truncated PCAP global header")
        _version_major, _version_minor, _thiszone, _sigfigs, snaplen, link_type = struct.unpack(
            endian + "HHiIII", header
        )
        self.interfaces = (
            InterfaceMetadata(
                interface_id=0,
                link_type=link_type,
                snaplen=snaplen,
                timestamp_resolution=1.0 / resolution,
            ),
        )
        index = 0
        while True:
            record_header = handle.read(16)
            self.bytes_read += len(record_header)
            if not record_header:
                return
            if len(record_header) < 16:
                self.truncated = True
                return
            ts_sec, ts_frac, captured_len, original_len = struct.unpack(
                endian + "IIII", record_header
            )
            if captured_len > MAX_PACKET_BYTES:
                self.truncated = True
                return
            data = handle.read(captured_len)
            self.bytes_read += len(data)
            if len(data) < captured_len:
                self.truncated = True
                return
            record = PcapRecord(
                index=index,
                timestamp=ts_sec + ts_frac / resolution,
                link_type=link_type,
                captured_len=captured_len,
                original_len=max(original_len, captured_len),
                data=data,
            )
            index += 1
            self.records_read = index
            yield record

    # ------------------------------------------------------------------ PCAPNG
    def _iter_pcapng(self, handle) -> Iterator[PcapRecord]:
        interfaces: list[InterfaceMetadata] = []
        section_interfaces: list[InterfaceMetadata] = []
        endian = "<"
        section = -1
        index = 0
        first_block = True
        try:
            while True:
                type_raw = handle.read(4)
                self.bytes_read += len(type_raw)
                if not type_raw:
                    if first_block:
                        raise PcapFormatError("empty PCAPNG file")
                    return
                if len(type_raw) < 4:
                    self.truncated = True
                    return
                length_raw = handle.read(4)
                self.bytes_read += len(length_raw)
                if len(length_raw) < 4:
                    self.truncated = True
                    return

                if first_block and type_raw != _PCAPNG_MAGIC:
                    raise PcapFormatError("PCAPNG must start with a Section Header Block")

                body_prefix = b""
                if type_raw == _PCAPNG_MAGIC:
                    bom = handle.read(4)
                    self.bytes_read += len(bom)
                    if len(bom) < 4:
                        self.truncated = True
                        return
                    if bom == _PCAPNG_BOM_LE:
                        endian = "<"
                    elif bom == _PCAPNG_BOM_BE:
                        endian = ">"
                    else:
                        raise PcapFormatError("invalid PCAPNG byte-order magic")
                    total_length = int.from_bytes(length_raw, _byteorder(endian))
                    block_type = _BLOCK_SHB
                    body_prefix = bom
                else:
                    block_type = int.from_bytes(type_raw, _byteorder(endian))
                    total_length = int.from_bytes(length_raw, _byteorder(endian))

                if total_length < 12 or total_length % 4 != 0:
                    self.truncated = True
                    return
                if total_length > self.max_file_bytes:
                    self.truncated = True
                    return
                remaining = (total_length - 12) - len(body_prefix)
                if remaining < 0:
                    self.truncated = True
                    return
                body_tail = handle.read(remaining)
                self.bytes_read += len(body_tail)
                if len(body_tail) < remaining:
                    self.truncated = True
                    return
                body = body_prefix + body_tail
                trailer = handle.read(4)
                self.bytes_read += len(trailer)
                if len(trailer) < 4 or int.from_bytes(trailer, _byteorder(endian)) != total_length:
                    self.truncated = True
                    return

                first_block = False

                if block_type == _BLOCK_SHB:
                    if len(body) < 16:
                        self.truncated = True
                        return
                    section += 1
                    section_interfaces = []
                elif block_type == _BLOCK_IDB:
                    if len(body) < 8:
                        self.truncated = True
                        return
                    link_type, _reserved, snaplen = struct.unpack(endian + "HHI", body[:8])
                    metadata = InterfaceMetadata(
                        interface_id=len(section_interfaces),
                        link_type=link_type,
                        snaplen=snaplen,
                        timestamp_resolution=_parse_tsresol(body[8:], endian),
                        section=max(section, 0),
                    )
                    section_interfaces.append(metadata)
                    interfaces.append(metadata)
                elif block_type == _BLOCK_EPB:
                    if len(body) < 20:
                        self.truncated = True
                        return
                    interface_id, ts_high, ts_low, captured_len, original_len = struct.unpack(
                        endian + "IIIII", body[:20]
                    )
                    record = self._packet_block(
                        index,
                        body,
                        20,
                        interface_id,
                        ts_high,
                        ts_low,
                        captured_len,
                        original_len,
                        section_interfaces,
                    )
                    if record is None:
                        self.truncated = True
                        return
                    index += 1
                    self.records_read = index
                    yield record
                elif block_type == _BLOCK_PB_OBSOLETE:
                    if len(body) < 20:
                        self.truncated = True
                        return
                    interface_id, _drops, ts_high, ts_low, captured_len, original_len = (
                        struct.unpack(endian + "HHIIII", body[:20])
                    )
                    record = self._packet_block(
                        index,
                        body,
                        20,
                        interface_id,
                        ts_high,
                        ts_low,
                        captured_len,
                        original_len,
                        section_interfaces,
                    )
                    if record is None:
                        self.truncated = True
                        return
                    index += 1
                    self.records_read = index
                    yield record
                elif block_type == _BLOCK_SPB:
                    if len(body) < 4 or not section_interfaces:
                        self.truncated = True
                        return
                    original_len = struct.unpack(endian + "I", body[:4])[0]
                    metadata = section_interfaces[0]
                    available = len(body) - 4
                    captured_len = min(original_len, available)
                    if metadata.snaplen:
                        captured_len = min(captured_len, metadata.snaplen)
                    if captured_len > MAX_PACKET_BYTES:
                        self.truncated = True
                        return
                    record = PcapRecord(
                        index=index,
                        timestamp=0.0,
                        link_type=metadata.link_type,
                        captured_len=captured_len,
                        original_len=max(original_len, captured_len),
                        data=body[4 : 4 + captured_len],
                    )
                    index += 1
                    self.records_read = index
                    yield record
                # Unknown block types are skipped by their declared length.
        finally:
            self.interfaces = tuple(interfaces)

    @staticmethod
    def _packet_block(
        index: int,
        body: bytes,
        header_len: int,
        interface_id: int,
        ts_high: int,
        ts_low: int,
        captured_len: int,
        original_len: int,
        interfaces: list[InterfaceMetadata],
    ) -> PcapRecord | None:
        if captured_len > MAX_PACKET_BYTES:
            return None
        padded = (captured_len + 3) & ~3
        if header_len + padded > len(body):
            return None
        if interface_id >= len(interfaces):
            return None
        metadata = interfaces[interface_id]
        timestamp = ((ts_high << 32) | ts_low) * metadata.timestamp_resolution
        return PcapRecord(
            index=index,
            timestamp=timestamp,
            link_type=metadata.link_type,
            captured_len=captured_len,
            original_len=max(original_len, captured_len),
            data=body[header_len : header_len + captured_len],
        )


def _byteorder(endian: str) -> str:
    """Translate struct endianness (``<``/``>``) to ``int.from_bytes`` words."""
    return "little" if endian == "<" else "big"


def _parse_tsresol(options: bytes, endian: str) -> float:
    """Timestamp resolution from IDB options; PCAPNG default is microseconds."""
    offset = 0
    while offset + 4 <= len(options):
        code, length = struct.unpack(endian + "HH", options[offset : offset + 4])
        offset += 4
        if code == 0:  # opt_endofopt
            break
        if offset + length > len(options):
            break
        value = options[offset : offset + length]
        offset += (length + 3) & ~3
        if code == 9 and len(value) == 1:  # if_tsresol
            raw = value[0]
            if raw & 0x80:
                return 2.0 ** -(raw & 0x7F)
            return 10.0**-raw
    return 1e-6


def detect_format(path: str | Path) -> str:
    """Return ``"pcap"`` or ``"pcapng"`` from the file magic.

    Raises :class:`PcapFormatError` for unreadable or unrecognized files.
    """
    try:
        with Path(path).open("rb") as handle:
            magic = handle.read(4)
    except OSError as exc:
        raise PcapFormatError(f"cannot read capture file {path}: {exc}") from exc
    if magic == _PCAPNG_MAGIC:
        return "pcapng"
    if magic in _PCAP_MAGICS:
        return "pcap"
    shown = magic.hex() if magic else "<empty>"
    raise PcapFormatError(f"unrecognized capture magic {shown} in {path}")


# ---------------------------------------------------------------------- writers


def _open_private(path: Path):
    """Open ``path`` for writing as a private (0600) file, refusing symlinks."""
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    if os.name == "posix":
        os.chmod(path, 0o600)
    return os.fdopen(descriptor, "wb")


def _coerce_packets(packets: Iterable[bytes]) -> list[bytes]:
    payloads: list[bytes] = []
    for packet in packets:
        if not isinstance(packet, (bytes, bytearray, memoryview)):
            raise TypeError("packets must be bytes-like")
        data = bytes(packet)
        if len(data) > MAX_PACKET_BYTES:
            raise ValueError(f"packet is {len(data)} bytes, over the {MAX_PACKET_BYTES} limit")
        payloads.append(data)
    return payloads


def _coerce_timestamps(timestamps: Iterable[float] | None, count: int) -> list[float]:
    if timestamps is None:
        return [0.0] * count
    values = list(timestamps)
    if len(values) != count:
        raise ValueError("timestamps must have one entry per packet")
    result: list[float] = []
    for value in values:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise TypeError("timestamps must be numbers")
        number = float(value)
        if not math.isfinite(number) or number < 0:
            raise ValueError("timestamps must be finite and non-negative")
        result.append(number)
    return result


def _validate_link_type(link_type: int) -> int:
    if isinstance(link_type, bool) or not isinstance(link_type, int):
        raise TypeError("link_type must be an integer")
    if not 0 <= link_type <= 0xFFFF:
        raise ValueError("link_type must fit in 16 bits")
    return link_type


def write_pcap(
    path: str | Path,
    packets: Iterable[bytes],
    link_type: int = 1,
    timestamps: Iterable[float] | None = None,
) -> Path:
    """Write a classic little-endian, microsecond PCAP file."""
    payloads = _coerce_packets(packets)
    times = _coerce_timestamps(timestamps, len(payloads))
    link = _validate_link_type(link_type)
    target = Path(path)
    with _open_private(target) as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, MAX_PACKET_BYTES, link))
        for packet, moment in zip(payloads, times, strict=True):
            seconds = int(moment)
            micros = round((moment - seconds) * 1_000_000)
            if micros >= 1_000_000:
                seconds += 1
                micros -= 1_000_000
            handle.write(struct.pack("<IIII", seconds, micros, len(packet), len(packet)))
            handle.write(packet)
    return target


def _block(block_type: int, body: bytes) -> bytes:
    padding = b"\x00" * (-len(body) % 4)
    total = 12 + len(body) + len(padding)
    return (
        struct.pack("<II", block_type, total)
        + body
        + padding
        + struct.pack("<I", total)
    )


def write_pcapng(
    path: str | Path,
    packets: Iterable[bytes],
    link_type: int = 1,
    timestamps: Iterable[float] | None = None,
) -> Path:
    """Write a little-endian PCAPNG file with one interface and EPB packets."""
    payloads = _coerce_packets(packets)
    times = _coerce_timestamps(timestamps, len(payloads))
    link = _validate_link_type(link_type)
    target = Path(path)
    with _open_private(target) as handle:
        handle.write(_block(_BLOCK_SHB, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)))
        handle.write(_block(_BLOCK_IDB, struct.pack("<HHI", link, 0, MAX_PACKET_BYTES)))
        for packet, moment in zip(payloads, times, strict=True):
            micros = round(moment * 1_000_000)
            body = struct.pack(
                "<IIIII", 0, micros >> 32, micros & 0xFFFFFFFF, len(packet), len(packet)
            )
            handle.write(_block(_BLOCK_EPB, body + packet))
    return target
