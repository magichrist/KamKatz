"""Code-only tests for Annex B serialization of reconstructed access units."""

from __future__ import annotations

from kamkatz.network.reconstruction.annexb import ANNEX_B_START_CODE, to_annex_b
from kamkatz.network.reconstruction.models import AccessUnit, Codec, NalUnit

SPS = b"\x67\x42\x00\x1e"
PPS = b"\x68\xce\x38\x80"
IDR = b"\x65\x88\x84\x00"
VPS = b"\x40\x01\x0c"
HEVC_SPS = b"\x42\x01\x01"
HEVC_PPS = b"\x44\x01\xc0"


def _nal(nal_type: int, data: bytes, *, complete: bool = True) -> NalUnit:
    return NalUnit(nal_type=nal_type, data=data, complete=complete)


def _unit(*nals: NalUnit, timestamp: int = 1000) -> AccessUnit:
    return AccessUnit(timestamp=timestamp, nal_units=nals, complete=all(n.complete for n in nals))


def test_start_codes_precede_every_nal_unit():
    result = to_annex_b(
        [_unit(_nal(7, SPS), _nal(8, PPS)), _unit(_nal(5, IDR), timestamp=2000)],
        codec=Codec.H264,
    )
    expected = (
        ANNEX_B_START_CODE + SPS
        + ANNEX_B_START_CODE + PPS
        + ANNEX_B_START_CODE + IDR
    )
    assert result.data == expected
    assert result.nal_units == 3
    assert result.skipped_incomplete == 0


def test_parameter_sets_are_retained_and_collected():
    result = to_annex_b([_unit(_nal(7, SPS), _nal(8, PPS), _nal(5, IDR))], codec=Codec.H264)
    assert result.parameter_sets == {7: (SPS,), 8: (PPS,)}
    assert result.has_required_parameter_sets(Codec.H264) is True


def test_parameter_sets_are_deduplicated():
    result = to_annex_b(
        [_unit(_nal(7, SPS)), _unit(_nal(7, SPS), timestamp=2000)],
        codec=Codec.H264,
    )
    assert result.parameter_sets == {7: (SPS,)}
    assert result.data.count(SPS) == 2  # both occurrences stay in the stream


def test_hevc_parameter_sets():
    result = to_annex_b(
        [_unit(_nal(32, VPS), _nal(33, HEVC_SPS), _nal(34, HEVC_PPS), _nal(19, b"\x26\x01\xaa"))],
        codec=Codec.H265,
    )
    assert set(result.parameter_sets) == {32, 33, 34}
    assert result.has_required_parameter_sets(Codec.H265) is True


def test_missing_required_parameter_sets():
    result = to_annex_b([_unit(_nal(5, IDR))], codec=Codec.H264)
    assert result.parameter_sets == {}
    assert result.has_required_parameter_sets(Codec.H264) is False


def test_incomplete_nals_are_skipped_by_default():
    result = to_annex_b([_unit(_nal(5, IDR, complete=False), _nal(1, b"\x41\xaa"))], codec=Codec.H264)
    assert result.skipped_incomplete == 1
    assert result.nal_units == 1
    assert IDR not in result.data
    included = to_annex_b(
        [_unit(_nal(5, IDR, complete=False))], codec=Codec.H264, include_incomplete=True
    )
    assert included.data == ANNEX_B_START_CODE + IDR
    assert included.nal_units == 1


def test_empty_input():
    result = to_annex_b([], codec=Codec.H264)
    assert result.data == b""
    assert result.nal_units == 0
    assert result.parameter_sets == {}
    assert result.has_required_parameter_sets(Codec.H264) is False


def test_serialization_is_deterministic():
    units = [_unit(_nal(7, SPS), _nal(8, PPS), _nal(5, IDR))]
    first = to_annex_b(units, codec=Codec.H264)
    second = to_annex_b(units, codec=Codec.H264)
    assert first.data == second.data
    assert first.parameter_sets == second.parameter_sets
