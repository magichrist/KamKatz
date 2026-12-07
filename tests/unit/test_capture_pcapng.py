"""Code-only tests for bounded PCAP/PCAPNG reading and writing."""

from __future__ import annotations

import os
import struct
from contextlib import suppress

import pytest

from kamkatz.network.capture.pcapng import (
    MAX_PACKET_BYTES,
    PcapFormatError,
    PcapLimitError,
    PcapReader,
    detect_format,
    write_pcap,
    write_pcapng,
)

PACKETS = [b"\x00\x01hello", b"\xff" * 60, b""]
TIMESTAMPS = [1.5, 2.25, 3.125]


def _pcap_bytes(endian: str, magic: bytes, *, snaplen: int = 1024, link_type: int = 1, records=()):
    header = magic + struct.pack(endian + "HHiIII", 2, 4, 0, 0, snaplen, link_type)
    body = b"".join(
        struct.pack(endian + "IIII", seconds, fraction, len(data), len(data)) + data
        for seconds, fraction, data in records
    )
    return header + body


def _block(block_type: int, body: bytes, endian: str = "<") -> bytes:
    padding = b"\x00" * (-len(body) % 4)
    total = 12 + len(body) + len(padding)
    return (
        struct.pack(endian + "II", block_type, total)
        + body
        + padding
        + struct.pack(endian + "I", total)
    )


def _pcapng_bytes(endian: str = "<"):
    bom = b"\x4d\x3c\x2b\x1a" if endian == "<" else b"\x1a\x2b\x3c\x4d"
    shb = _block(0x0A0D0D0A, bom + struct.pack(endian + "HHq", 1, 0, -1), endian)
    idb = _block(0x00000001, struct.pack(endian + "HHI", 1, 0, 4096), endian)
    epb = _block(
        0x00000006,
        struct.pack(endian + "IIIII", 0, 0, 1_000_000, 4, 4) + b"data",
        endian,
    )
    return shb + idb + epb


def test_roundtrip_classic_pcap(tmp_path):
    path = tmp_path / "capture.pcap"
    write_pcap(path, PACKETS, timestamps=TIMESTAMPS)
    assert detect_format(path) == "pcap"
    reader = PcapReader(path)
    records = list(reader)
    assert [record.data for record in records] == PACKETS
    assert [record.captured_len for record in records] == [len(p) for p in PACKETS]
    assert records[0].timestamp == pytest.approx(1.5)
    assert records[2].timestamp == pytest.approx(3.125)
    assert reader.truncated is False
    assert reader.interfaces[0].link_type == 1


def test_roundtrip_pcapng(tmp_path):
    path = tmp_path / "capture.pcapng"
    write_pcapng(path, PACKETS, timestamps=TIMESTAMPS)
    assert detect_format(path) == "pcapng"
    reader = PcapReader(path)
    records = list(reader)
    assert [record.data for record in records] == PACKETS
    assert [record.index for record in records] == [0, 1, 2]
    assert records[1].timestamp == pytest.approx(2.25)
    assert reader.truncated is False
    assert len(reader.interfaces) == 1


def test_detect_format_rejects_unknown_magic(tmp_path):
    path = tmp_path / "noise.bin"
    path.write_bytes(b"not a capture")
    with pytest.raises(PcapFormatError):
        detect_format(path)
    with pytest.raises(PcapFormatError):
        detect_format(tmp_path / "missing.pcap")


def test_big_endian_classic_pcap_is_understood(tmp_path):
    path = tmp_path / "be.pcap"
    path.write_bytes(
        _pcap_bytes(">", b"\xa1\xb2\xc3\xd4", records=[(10, 500_000, b"be-packet")])
    )
    records = list(PcapReader(path))
    assert records[0].data == b"be-packet"
    assert records[0].timestamp == pytest.approx(10.5)


def test_nanosecond_magic_is_understood(tmp_path):
    path = tmp_path / "nano.pcap"
    path.write_bytes(
        _pcap_bytes("<", b"\x4d\x3c\xb2\xa1", records=[(1, 500_000_000, b"nano")])
    )
    records = list(PcapReader(path))
    assert records[0].timestamp == pytest.approx(1.5)


def test_big_endian_pcapng_section(tmp_path):
    path = tmp_path / "be.pcapng"
    path.write_bytes(_pcapng_bytes(">"))
    records = list(PcapReader(path))
    assert records[0].data == b"data"
    assert records[0].timestamp == pytest.approx(1.0)


def test_unknown_pcapng_blocks_are_skipped(tmp_path):
    base = _pcapng_bytes()
    shb_len = struct.unpack("<I", base[4:8])[0]
    mystery = _block(0x0BADF00D, b"opaque-block-body")
    path = tmp_path / "unknown.pcapng"
    path.write_bytes(base[:shb_len] + mystery + base[shb_len:])
    records = list(PcapReader(path))
    assert [record.data for record in records] == [b"data"]


def test_truncated_pcapng_stops_safely(tmp_path):
    path = tmp_path / "cut.pcapng"
    write_pcapng(path, [b"first", b"second"], timestamps=[1.0, 2.0])
    data = path.read_bytes()
    path.write_bytes(data[:-6])
    reader = PcapReader(path)
    records = list(reader)
    assert [record.data for record in records] == [b"first"]
    assert reader.truncated is True


def test_truncated_pcap_stops_safely(tmp_path):
    path = tmp_path / "cut.pcap"
    write_pcap(path, [b"abcdef"], timestamps=[1.0])
    path.write_bytes(path.read_bytes()[:-3])
    reader = PcapReader(path)
    assert list(reader) == []
    assert reader.truncated is True


def test_oversized_declared_packet_is_rejected_without_overread(tmp_path):
    path = tmp_path / "huge.pcap"
    header = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiIII", 2, 4, 0, 0, 1024, 1)
    record = struct.pack("<IIII", 0, 0, MAX_PACKET_BYTES + 1, MAX_PACKET_BYTES + 1)
    path.write_bytes(header + record + b"short")
    reader = PcapReader(path)
    assert list(reader) == []
    assert reader.truncated is True


def test_oversized_pcapng_epb_is_rejected(tmp_path):
    shb = _block(0x0A0D0D0A, b"\x4d\x3c\x2b\x1a" + struct.pack("<HHq", 1, 0, -1))
    idb = _block(0x00000001, struct.pack("<HHI", 1, 0, 4096))
    epb = _block(
        0x00000006,
        struct.pack("<IIIII", 0, 0, 0, MAX_PACKET_BYTES + 1, MAX_PACKET_BYTES + 1),
    )
    path = tmp_path / "huge.pcapng"
    path.write_bytes(shb + idb + epb)
    reader = PcapReader(path)
    assert list(reader) == []
    assert reader.truncated is True


def test_file_over_parsing_limit_is_refused(tmp_path):
    path = tmp_path / "capture.pcap"
    write_pcap(path, [b"x" * 100])
    with pytest.raises(PcapLimitError):
        list(PcapReader(path, max_file_bytes=10))


def test_simple_packet_block_and_obsolete_packet_block(tmp_path):
    shb = _block(0x0A0D0D0A, b"\x4d\x3c\x2b\x1a" + struct.pack("<HHq", 1, 0, -1))
    idb = _block(0x00000001, struct.pack("<HHI", 1, 0, 64))
    spb = _block(0x00000003, struct.pack("<I", 10) + b"0123456789")
    pb = _block(
        0x00000002,
        struct.pack("<HHIIII", 0, 0, 0, 2_000_000, 4, 4) + b"abcd",
    )
    path = tmp_path / "mixed.pcapng"
    path.write_bytes(shb + idb + spb + pb)
    records = list(PcapReader(path))
    assert records[0].data == b"0123456789"
    assert records[0].captured_len == 10
    assert records[1].data == b"abcd"
    assert records[1].timestamp == pytest.approx(2.0)


def test_empty_writers_produce_valid_empty_captures(tmp_path):
    pcap = tmp_path / "empty.pcap"
    pcapng = tmp_path / "empty.pcapng"
    write_pcap(pcap, [])
    write_pcapng(pcapng, [])
    assert list(PcapReader(pcap)) == []
    assert list(PcapReader(pcapng)) == []


def test_writers_reject_bad_input(tmp_path):
    with pytest.raises(TypeError):
        write_pcap(tmp_path / "a.pcap", ["text"])  # type: ignore[list-item]
    with pytest.raises(ValueError):
        write_pcap(tmp_path / "b.pcap", [b"x"], timestamps=[1.0, 2.0])
    with pytest.raises(ValueError):
        write_pcap(tmp_path / "c.pcap", [b"x"], timestamps=[-1.0])


def test_impossible_shb_length_stops_safely(tmp_path):
    path = tmp_path / "bad-shb.pcapng"
    path.write_bytes(b"\x0a\x0d\x0d\x0a" + struct.pack("<I", 12) + b"\x4d\x3c\x2b\x1a")
    reader = PcapReader(path)
    assert list(reader) == []
    assert reader.truncated is True


def test_reader_never_crashes_on_mutated_untrusted_input(tmp_path):
    path = tmp_path / "mutated.pcapng"
    write_pcapng(path, [b"aaaa", b"bbbb", b"cccc"], timestamps=[1.0, 2.0, 3.0])
    original = path.read_bytes()
    variants = [original[:length] for length in range(0, len(original), 7)]
    for offset in range(0, len(original), 11):
        mutated = bytearray(original)
        mutated[offset] ^= 0xFF
        variants.append(bytes(mutated))
    for data in variants:
        path.write_bytes(data)
        reader = PcapReader(path)
        # A controlled refusal is acceptable; any other exception is not.
        with suppress(PcapFormatError):
            list(reader)


@pytest.mark.skipif(os.name != "posix", reason="file modes are POSIX-only")
def test_written_captures_are_private(tmp_path):
    path = tmp_path / "capture.pcapng"
    write_pcapng(path, [b"x"])
    assert path.stat().st_mode & 0o777 == 0o600
