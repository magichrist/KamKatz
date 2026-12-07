"""Code-only tests for BPF capture-filter compilation and validation."""

from __future__ import annotations

import pytest

from kamkatz.network.capture.filters import (
    BROAD_CAPTURE_EXPRESSION,
    CAPTURE_VS_DISPLAY_NOTE,
    CaptureFilterError,
    compile_filter,
    validate_filter,
)
from kamkatz.network.capture.models import FilterKind


def test_compile_filter_combines_asset_selectors():
    result = compile_filter(
        asset_ips=["192.0.2.10"],
        macs=["AA-BB-CC-DD-EE-FF"],
        subnets=["10.0.0.0/8"],
        protocols=["rtsp", "dns"],
        ports=[554, 8554],
    )
    assert result.kind is FilterKind.CAPTURE
    assert "host 192.0.2.10" in result.expression
    assert "ether host aa:bb:cc:dd:ee:ff" in result.expression
    assert "net 10.0.0.0/8" in result.expression
    assert "tcp port 554" in result.expression
    assert "port 53" in result.expression
    assert "(port 554 or port 8554)" in result.expression
    assert validate_filter(result.expression) == result.normalized


def test_compile_filter_without_selectors_is_explicitly_broad():
    result = compile_filter()
    assert result.expression == BROAD_CAPTURE_EXPRESSION
    assert result.normalized == " ".join(BROAD_CAPTURE_EXPRESSION.split())


def test_compile_filter_deduplicates_terms():
    result = compile_filter(asset_ips=["192.0.2.1", "192.0.2.1"], ports=[80, 80])
    assert result.expression.count("host 192.0.2.1") == 1
    assert result.expression.count("port 80") == 1


@pytest.mark.parametrize(
    "kwargs",
    [
        {"asset_ips": ["not-an-ip"]},
        {"asset_ips": ["999.1.1.1"]},
        {"macs": ["zz:zz:zz:zz:zz:zz"]},
        {"subnets": ["nonsense/33"]},
        {"protocols": ["smtp"]},
        {"ports": [0]},
        {"ports": [70_000]},
    ],
)
def test_compile_filter_rejects_invalid_selectors(kwargs):
    with pytest.raises(CaptureFilterError):
        compile_filter(**kwargs)


@pytest.mark.parametrize(
    "expression",
    [
        "",
        "   ",
        "tcp and (port 80",
        "tcp and port 80)",
        "tcp; rm -rf /",
        "tcp && udp",
        "host $(id)",
        "tcp `whoami`",
        "tcp > /tmp/x",
        "tcp\nudp",
        "hots 192.0.2.1",
        "tcp port 80 or",
    ],
)
def test_validate_filter_rejects_unsafe_or_malformed_expressions(expression):
    with pytest.raises(CaptureFilterError):
        validate_filter(expression)


@pytest.mark.parametrize(
    ("expression", "normalized"),
    [
        ("tcp port 554", "tcp port 554"),
        ("  tcp   port 554 ", "tcp port 554"),
        ("(host 192.0.2.1 or host 192.0.2.2) and udp", "(host 192.0.2.1 or host 192.0.2.2) and udp"),
        ("ether host aa:bb:cc:dd:ee:ff", "ether host aa:bb:cc:dd:ee:ff"),
        ("net 10.0.0.0/8", "net 10.0.0.0/8"),
        ("not arp", "not arp"),
    ],
)
def test_validate_filter_accepts_valid_expressions(expression, normalized):
    assert validate_filter(expression) == normalized


def test_validate_filter_rejects_non_string():
    with pytest.raises(CaptureFilterError):
        validate_filter(None)  # type: ignore[arg-type]


def test_capture_vs_display_note_is_explicit():
    assert "display" in CAPTURE_VS_DISPLAY_NOTE.lower()
    assert "capture" in CAPTURE_VS_DISPLAY_NOTE.lower()
