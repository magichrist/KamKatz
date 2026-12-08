"""Code-only tests for the optional ffmpeg packaging adapter."""

from __future__ import annotations

import stat
from pathlib import Path

import pytest

from kamkatz.network.reconstruction import ffmpeg as ffmpeg_module
from kamkatz.network.reconstruction.ffmpeg import (
    build_ffmpeg_command,
    find_ffmpeg,
    mux_with_ffmpeg,
)
from kamkatz.network.reconstruction.models import Codec


def _stub(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "ffmpeg-stub"
    path.write_text("#!/bin/sh\n" + body)
    path.chmod(0o755)
    return path


def _success_stub(tmp_path: Path) -> Path:
    return _stub(
        tmp_path,
        'for last do :; done\nprintf "FAKE-TS-DATA" > "$last"\n',
    )


# ------------------------------------------------------------------ discovery


def test_find_ffmpeg_uses_path(monkeypatch):
    monkeypatch.setattr(ffmpeg_module.shutil, "which", lambda name: "/usr/bin/ffmpeg")
    assert find_ffmpeg() == "/usr/bin/ffmpeg"


def test_find_ffmpeg_absent(monkeypatch):
    monkeypatch.setattr(ffmpeg_module.shutil, "which", lambda name: None)
    assert find_ffmpeg() is None


def test_find_ffmpeg_explicit_must_be_executable(tmp_path: Path):
    plain = tmp_path / "ffmpeg"
    plain.write_text("not executable")
    assert find_ffmpeg(plain) is None
    plain.chmod(0o755)
    assert find_ffmpeg(plain) == str(plain)
    assert find_ffmpeg(tmp_path / "missing") is None


# ------------------------------------------------------------------ command shape


def test_command_is_argv_only_and_copies(tmp_path: Path):
    command = build_ffmpeg_command(
        "/usr/bin/ffmpeg",
        tmp_path / "in.h264",
        tmp_path / "out.ts",
        codec=Codec.H264,
        container="mpegts",
    )
    assert isinstance(command, list)
    assert command[0] == "/usr/bin/ffmpeg"
    assert command[command.index("-c") + 1] == "copy"
    assert command[command.index("-f") + 1] == "h264"
    assert command[-1] == str(tmp_path / "out.ts")
    for argument in command:
        assert ";" not in argument
        assert "|" not in argument
        assert "&&" not in argument


# ------------------------------------------------------------------ graceful absence


def test_missing_ffmpeg_degrades_gracefully(monkeypatch):
    monkeypatch.setattr(ffmpeg_module.shutil, "which", lambda name: None)
    result = mux_with_ffmpeg(b"\x00\x00\x00\x01\x65", codec=Codec.H264)
    assert result.muxed is False
    assert result.data == b""
    assert "not found" in result.reason
    assert result.executable == ""


def test_unsupported_codec_and_container_are_rejected(tmp_path: Path):
    stub = _success_stub(tmp_path)
    assert "input format" in mux_with_ffmpeg(b"x", codec=Codec.MJPEG, executable=stub).reason
    assert "container" in mux_with_ffmpeg(
        b"x", codec=Codec.H264, container="mkv", executable=stub
    ).reason
    assert "no Annex B data" in mux_with_ffmpeg(b"", codec=Codec.H264, executable=stub).reason
    assert "timeout" in mux_with_ffmpeg(
        b"x", codec=Codec.H264, executable=stub, timeout=0
    ).reason


# ------------------------------------------------------------------ real invocation


def test_success_writes_container_and_output(tmp_path: Path):
    stub = _success_stub(tmp_path)
    output = tmp_path / "nested" / "video.ts"
    result = mux_with_ffmpeg(
        b"\x00\x00\x00\x01\x67\x42", codec=Codec.H264, executable=stub, output=output
    )
    assert result.muxed is True
    assert result.data == b"FAKE-TS-DATA"
    assert result.container == "mpegts"
    assert result.sha256
    assert output.read_bytes() == b"FAKE-TS-DATA"
    assert stat.S_IMODE(output.stat().st_mode) == 0o600


def test_failure_returns_reason_not_exception(tmp_path: Path):
    stub = _stub(tmp_path, 'echo "boom: synthetic failure" >&2\nexit 1\n')
    result = mux_with_ffmpeg(b"\x00\x00\x00\x01\x65", codec=Codec.H264, executable=stub)
    assert result.muxed is False
    assert "ffmpeg failed" in result.reason
    assert "boom" in result.reason


def test_timeout_is_reported(tmp_path: Path):
    stub = _stub(tmp_path, "exec sleep 5\n")
    result = mux_with_ffmpeg(
        b"\x00\x00\x00\x01\x65", codec=Codec.H264, executable=stub, timeout=0.2
    )
    assert result.muxed is False
    assert "timeout" in result.reason


def test_empty_output_is_reported(tmp_path: Path):
    stub = _stub(tmp_path, "exit 0\n")
    result = mux_with_ffmpeg(b"\x00\x00\x00\x01\x65", codec=Codec.H264, executable=stub)
    assert result.muxed is False
    assert "no output" in result.reason


def test_reason_scrubs_run_specific_details(tmp_path: Path):
    # ffmpeg prints heap addresses; identical input must give identical reasons.
    stub = _stub(tmp_path, 'echo "[out @ 0xdeadbeef] broken" >&2\nexit 1\n')
    first = mux_with_ffmpeg(b"\x00\x00\x00\x01\x65", codec=Codec.H264, executable=stub)
    second = mux_with_ffmpeg(b"\x00\x00\x00\x01\x65", codec=Codec.H264, executable=stub)
    assert first.reason == second.reason
    assert "0xdeadbeef" not in first.reason


@pytest.mark.skipif(find_ffmpeg() is None, reason="ffmpeg is not installed")
def test_real_ffmpeg_is_argv_only(tmp_path: Path):
    # A single bogus NAL is not valid media: the point is that a real ffmpeg run
    # returns a structured result instead of raising or hanging.
    result = mux_with_ffmpeg(
        b"\x00\x00\x00\x01\x65" + bytes(range(16)),
        codec=Codec.H264,
        executable=find_ffmpeg(),
        timeout=10,
    )
    assert result.executable
    assert result.muxed is (result.reason == "")
