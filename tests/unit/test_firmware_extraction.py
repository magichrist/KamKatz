"""Binwalk runner: output parsing, missing tool, traversal and bomb limits.

The real binwalk is never invoked: ``subprocess.run`` is always mocked, so the
tests behave the same on a host with or without binwalk installed.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from kamkatz.firmware.extraction import (
    BinwalkRunner,
    BinwalkUnavailable,
    ExtractionResult,
    FirmwareExtractionError,
    parse_signature_output,
    safe_extraction_member,
)

SIGNATURE_TEXT = """\
DECIMAL                            HEXADECIMAL                        DESCRIPTION
-------------------------------------------------------------------------------------------
0                                  0x0                                gzip compressed data, OS: Unix
1024                               0x400                              SquashFS filesystem, little endian
"""


def _firmware(tmp_path: Path, payload: bytes = b"\x1f\x8b" + b"x" * 98) -> Path:
    path = tmp_path / "fw.bin"
    path.write_bytes(payload)
    return path


@pytest.fixture
def binwalk(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pretend binwalk is installed, without depending on the host."""
    monkeypatch.setattr(
        "kamkatz.firmware.extraction.shutil.which", lambda _name: "/usr/bin/binwalk"
    )


def _fake_run(builder):
    calls: list[tuple[list[str], dict]] = []

    def run(argv, **kwargs):
        calls.append((list(argv), dict(kwargs)))
        if "-C" in argv:
            builder(Path(argv[argv.index("-C") + 1]))
        return subprocess.CompletedProcess(argv, 0, stdout=SIGNATURE_TEXT, stderr="")

    return run, calls


# ------------------------------------------------------------------ parsing
def test_parse_signature_output() -> None:
    entries = parse_signature_output(SIGNATURE_TEXT)
    assert len(entries) == 2
    assert entries[0].offset == 0
    assert entries[0].offset_hex == "0x0"
    assert entries[0].description.startswith("gzip compressed data")
    assert entries[1].offset == 1024
    assert entries[1].offset_hex == "0x400"
    assert entries[1].description.startswith("SquashFS")


def test_parse_signature_output_ignores_noise() -> None:
    text = (
        "\nAnalyzed 1 file for 85 file signatures (187 magic patterns)\n"
        "DECIMAL HEXADECIMAL DESCRIPTION\n"
        "------------------------------------------\n"
    )
    assert parse_signature_output(text) == []


# ------------------------------------------------------------------ availability
def test_missing_tool_is_reported_not_crashed(tmp_path: Path) -> None:
    runner = BinwalkRunner(binary="definitely-no-binwalk-xyz")
    assert runner.available() is False
    assert "not installed" in runner.missing_message()
    with pytest.raises(BinwalkUnavailable, match="not installed"):
        runner.identify(_firmware(tmp_path))
    result = runner.extract(_firmware(tmp_path), tmp_path / "out")
    assert isinstance(result, ExtractionResult)
    assert result.errors and "not installed" in result.errors[0]
    assert result.truncated is False
    assert result.files_extracted == 0


# ------------------------------------------------------------------ identify
def test_identify_parses_mocked_binwalk(tmp_path: Path, binwalk: None, monkeypatch) -> None:
    run, calls = _fake_run(lambda _target: None)
    monkeypatch.setattr("kamkatz.firmware.extraction.subprocess.run", run)
    entries = BinwalkRunner().identify(_firmware(tmp_path))
    assert [entry.offset for entry in entries] == [0, 1024]
    argv, kwargs = calls[0]
    assert argv[0] == "binwalk"
    assert argv[1] == str((tmp_path / "fw.bin").resolve())
    assert "shell" not in kwargs


def test_identify_nonzero_exit_raises(tmp_path: Path, binwalk: None, monkeypatch) -> None:
    def run(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 2, stdout="", stderr="cannot open file")

    monkeypatch.setattr("kamkatz.firmware.extraction.subprocess.run", run)
    with pytest.raises(FirmwareExtractionError, match="cannot open file"):
        BinwalkRunner().identify(_firmware(tmp_path))


def test_identify_timeout_raises(tmp_path: Path, binwalk: None, monkeypatch) -> None:
    def run(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, timeout=1)

    monkeypatch.setattr("kamkatz.firmware.extraction.subprocess.run", run)
    with pytest.raises(FirmwareExtractionError, match="timed out"):
        BinwalkRunner(timeout=1).identify(_firmware(tmp_path))


# ------------------------------------------------------------------ extract
def test_extract_counts_files_and_bytes(tmp_path: Path, binwalk: None, monkeypatch) -> None:
    def builder(target: Path) -> None:
        (target / "a.bin").write_bytes(b"a" * 100)
        (target / "sub").mkdir()
        (target / "sub" / "b.bin").write_bytes(b"b" * 50)

    run, calls = _fake_run(builder)
    monkeypatch.setattr("kamkatz.firmware.extraction.subprocess.run", run)
    result = BinwalkRunner().extract(_firmware(tmp_path), tmp_path / "out")
    assert result.bytes_extracted == 150
    assert result.files_extracted == 2
    assert result.truncated is False
    assert result.errors == ()
    assert len(result.entries) == 2
    assert result.extracted_root == str(tmp_path / "out")
    # -e is always passed; the tree is never executed.
    argv, kwargs = calls[0]
    assert "-e" in argv
    assert "shell" not in kwargs


def test_extract_timeout_is_recorded_not_raised(
    tmp_path: Path, binwalk: None, monkeypatch
) -> None:
    def run(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, timeout=1)

    monkeypatch.setattr("kamkatz.firmware.extraction.subprocess.run", run)
    result = BinwalkRunner(timeout=1).extract(_firmware(tmp_path), tmp_path / "out")
    assert result.errors and "timed out" in result.errors[0]
    assert result.truncated is False


def test_extract_never_follows_or_keeps_escaping_symlinks(
    tmp_path: Path, binwalk: None, monkeypatch
) -> None:
    outside = tmp_path / "outside-secret.txt"
    outside.write_text("secret", encoding="utf-8")

    def builder(target: Path) -> None:
        (target / "good.txt").write_text("ok", encoding="utf-8")
        (target / "evil-link").symlink_to(outside)
        (target / "evil-dir").symlink_to(outside.parent)

    run, _calls = _fake_run(builder)
    monkeypatch.setattr("kamkatz.firmware.extraction.subprocess.run", run)
    result = BinwalkRunner().extract(_firmware(tmp_path), tmp_path / "out")
    assert not (tmp_path / "out" / "evil-link").exists()
    assert not (tmp_path / "out" / "evil-dir").exists()
    assert outside.read_text(encoding="utf-8") == "secret"  # target untouched
    assert result.files_extracted == 1
    assert any("symlink" in warning for warning in result.warnings)


def test_extract_enforces_file_and_byte_caps(
    tmp_path: Path, binwalk: None, monkeypatch
) -> None:
    def builder(target: Path) -> None:
        for index in range(5):
            (target / f"f{index}.bin").write_bytes(b"x" * 500)

    run, _calls = _fake_run(builder)
    monkeypatch.setattr("kamkatz.firmware.extraction.subprocess.run", run)
    result = BinwalkRunner(max_files=2, max_total_bytes=10_000).extract(
        _firmware(tmp_path), tmp_path / "out"
    )
    assert result.truncated is True
    assert result.files_extracted == 2
    assert result.bytes_extracted == 1000
    assert len(list((tmp_path / "out").glob("f*.bin"))) == 2  # excess removed


def test_extract_enforces_decompression_ratio_cap(
    tmp_path: Path, binwalk: None, monkeypatch
) -> None:
    monkeypatch.setattr("kamkatz.firmware.extraction.MIN_RATIO_OUTPUT_BYTES", 0)

    def builder(target: Path) -> None:
        (target / "bomb.bin").write_bytes(b"z" * 500)

    run, _calls = _fake_run(builder)
    monkeypatch.setattr("kamkatz.firmware.extraction.subprocess.run", run)
    # input is 100 bytes; ratio 1.0 means anything above 100 bytes is a bomb.
    result = BinwalkRunner(max_compression_ratio=1.0).extract(
        _firmware(tmp_path), tmp_path / "out"
    )
    assert result.truncated is True
    assert result.files_extracted == 0
    assert any("decompression bomb" in warning for warning in result.warnings)
    assert not (tmp_path / "out" / "bomb.bin").exists()


def test_extract_recursion_is_depth_limited(tmp_path: Path, binwalk: None, monkeypatch) -> None:
    def builder(target: Path) -> None:
        (target / "inner.gz").write_bytes(b"\x1f\x8b" + b"nested" * 10)

    run, calls = _fake_run(builder)
    monkeypatch.setattr("kamkatz.firmware.extraction.subprocess.run", run)
    BinwalkRunner(max_depth=1).extract(_firmware(tmp_path), tmp_path / "out")
    assert len(calls) == 1
    BinwalkRunner(max_depth=2).extract(_firmware(tmp_path), tmp_path / "out2")
    assert len(calls) == 3  # one top-level run plus one nested run for the gzip


# ------------------------------------------------------------------ member names
@pytest.mark.parametrize(
    "name",
    ["../etc/passwd", "/etc/passwd", "C:\\windows\\system32", "a/../../b", "..\\..\\b"],
)
def test_member_names_reject_traversal_and_absolute(name: str) -> None:
    with pytest.raises(ValueError):
        safe_extraction_member(name)


def test_member_names_are_normalized() -> None:
    assert safe_extraction_member("./a//b/./c") == "a/b/c"
    assert safe_extraction_member("etc/passwd") == "etc/passwd"
