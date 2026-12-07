"""Code-only tests for MPEG-TS muxing and its structural parser."""

from __future__ import annotations

from kamkatz.network.reconstruction.annexb import ANNEX_B_START_CODE
from kamkatz.network.reconstruction.container import (
    PID_PAT,
    PID_PMT,
    PID_VIDEO,
    STREAM_TYPE_H264,
    STREAM_TYPE_H265,
    TS_PACKET_SIZE,
    mux_mpegts,
    parse_mpegts,
)
from kamkatz.network.reconstruction.models import AccessUnit, Codec, NalUnit

SPS = b"\x67\x42\x00\x1e\x95\xa8\x14\x01"
PPS = b"\x68\xce\x38\x80"
IDR = b"\x65" + bytes(range(1, 20))
SLICE = b"\x41" + bytes(range(30, 45))
VPS = b"\x40\x01\x0c\x01"
HEVC_SPS = b"\x42\x01\x01\x60"
HEVC_PPS = b"\x44\x01\xc0"
HEVC_IDR = b"\x26\x01" + bytes(range(2, 20))


def _nal(nal_type: int, data: bytes, *, complete: bool = True) -> NalUnit:
    return NalUnit(nal_type=nal_type, data=data, complete=complete)


def _unit(timestamp: int, *nals: NalUnit, complete: bool = True) -> AccessUnit:
    return AccessUnit(timestamp=timestamp, nal_units=nals, complete=complete)


def _h264_units() -> list[AccessUnit]:
    return [
        _unit(3000, _nal(7, SPS), _nal(8, PPS)),
        _unit(6000, _nal(5, IDR)),
        _unit(9000, _nal(1, SLICE)),
    ]


def _h265_units() -> list[AccessUnit]:
    return [
        _unit(1000, _nal(32, VPS), _nal(33, HEVC_SPS), _nal(34, HEVC_PPS)),
        _unit(4000, _nal(19, HEVC_IDR)),
    ]


# ------------------------------------------------------------------ muxing


def test_h264_transport_stream_parses_back():
    result = mux_mpegts(_h264_units(), codec=Codec.H264, clock_rate=90000)
    assert result.muxed is True
    assert result.container == "mpegts"
    assert result.access_units == 3
    assert len(result.data) % TS_PACKET_SIZE == 0

    info = parse_mpegts(result.data)
    assert info.errors == []
    assert info.continuity_errors == 0
    assert info.packets == len(result.data) // TS_PACKET_SIZE
    assert info.programs == {1: PID_PMT}
    assert info.stream_types == {PID_VIDEO: STREAM_TYPE_H264}
    assert info.pcr_pid == PID_VIDEO
    assert info.pts == [0, 3000, 6000]
    assert list(result.pts) == info.pts
    assert info.pcr_values == sorted(info.pcr_values)
    assert info.pids[PID_PAT] == 1
    assert info.pids[PID_PMT] == 1
    assert len(info.payload_prefixes) == 3
    assert all(prefix == ANNEX_B_START_CODE for prefix in info.payload_prefixes)


def test_h265_transport_stream_parses_back():
    result = mux_mpegts(_h265_units(), codec=Codec.H265, clock_rate=90000)
    assert result.muxed is True
    info = parse_mpegts(result.data)
    assert info.errors == []
    assert info.stream_types == {PID_VIDEO: STREAM_TYPE_H265}
    assert info.pts == [0, 3000]


def test_pts_are_scaled_from_the_rtp_clock():
    result = mux_mpegts(_h264_units(), codec=Codec.H264, clock_rate=45000)
    assert list(result.pts) == [0, 6000, 12000]


def test_pts_stay_monotonic_across_a_backwards_discontinuity():
    units = [
        _unit(6000, _nal(7, SPS), _nal(8, PPS)),
        _unit(3000, _nal(5, IDR)),
        _unit(9000, _nal(1, SLICE)),
    ]
    result = mux_mpegts(units, codec=Codec.H264, clock_rate=90000)
    assert result.muxed is True
    assert list(result.pts) == sorted(set(result.pts))
    info = parse_mpegts(result.data)
    assert info.errors == []
    assert info.pts == list(result.pts)


def test_psi_is_repeated_for_long_streams():
    units = [_unit(1000 * index, _nal(7, SPS), _nal(8, PPS)) for index in range(1)]
    units.extend(_unit(1000 * index, _nal(1, SLICE)) for index in range(1, 31))
    result = mux_mpegts(units, codec=Codec.H264, clock_rate=90000)
    info = parse_mpegts(result.data)
    assert info.errors == []
    assert info.pids[PID_PAT] == 2
    assert info.pids[PID_PMT] == 2


def test_mux_refuses_without_parameter_sets():
    units = [_unit(1000, _nal(5, IDR)), _unit(2000, _nal(1, SLICE))]
    result = mux_mpegts(units, codec=Codec.H264, clock_rate=90000)
    assert result.muxed is False
    assert result.data == b""
    assert "SPS" in result.reason


def test_mux_refuses_unknown_clock_rate():
    result = mux_mpegts(_h264_units(), codec=Codec.H264, clock_rate=0)
    assert result.muxed is False
    assert "clock rate" in result.reason


def test_mux_refuses_unsupported_codec():
    result = mux_mpegts(_h264_units(), codec=Codec.MJPEG, clock_rate=90000)
    assert result.muxed is False
    assert "no MPEG-TS mapping" in result.reason


def test_mux_refuses_without_complete_access_units():
    units = [_unit(1000, _nal(7, SPS), _nal(8, PPS), complete=False)]
    result = mux_mpegts(units, codec=Codec.H264, clock_rate=90000)
    assert result.muxed is False
    assert "no complete access units" in result.reason


# ------------------------------------------------------------------ validation


def test_parse_reports_corrupt_stream():
    result = mux_mpegts(_h264_units(), codec=Codec.H264, clock_rate=90000)
    corrupted = bytearray(result.data)
    corrupted[0] = 0x00
    info = parse_mpegts(bytes(corrupted))
    assert info.errors
    assert any("sync byte" in error for error in info.errors)
    truncated = parse_mpegts(result.data[:-10])
    assert any("multiple of 188" in error for error in truncated.errors)
