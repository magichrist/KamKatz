"""Binwalk runner: output parsing, missing tool, traversal and bomb limits.

The real binwalk is never invoked: ``subprocess.run`` is always mocked, so the
tests behave the same on a host with or without binwalk installed.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path

import pytest

from kamkatz.firmware.extraction import (
    WORKSPACE_MARKER,
    BinwalkRunner,
    BinwalkUnavailable,
    ExtractionResult,
    FirmwareExtractionError,
    UnblobRunner,
    dispose_workspace,
    extract_with_fallback,
    make_disposable_workspace,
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
        if "--version" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout="Binwalk v3.0.0\n", stderr="")
        if "--help" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout="usage: binwalk [-e] ...", stderr="")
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


# ------------------------------------------------------------------ hardening
def test_extract_links_every_file_to_the_source_hash(
    tmp_path: Path, binwalk: None, monkeypatch
) -> None:
    def builder(target: Path) -> None:
        (target / "a.bin").write_bytes(b"a" * 100)

    run, _calls = _fake_run(builder)
    monkeypatch.setattr("kamkatz.firmware.extraction.subprocess.run", run)
    firmware = _firmware(tmp_path)
    original = firmware.read_bytes()
    expected = hashlib.sha256(original).hexdigest()
    result = BinwalkRunner().extract(firmware, tmp_path / "out")
    assert result.source_sha256 == expected
    assert result.files
    assert {entry.source_sha256 for entry in result.files} == {expected}
    assert result.files[0].sha256 == hashlib.sha256(b"a" * 100).hexdigest()
    # The original image is never modified.
    assert firmware.read_bytes() == original


def test_extraction_records_tool_version_and_options(
    tmp_path: Path, binwalk: None, monkeypatch
) -> None:
    run, _calls = _fake_run(lambda target: (target / "a.bin").write_bytes(b"a"))
    monkeypatch.setattr("kamkatz.firmware.extraction.subprocess.run", run)
    result = BinwalkRunner().extract(_firmware(tmp_path), tmp_path / "out")
    assert result.tools and result.tools[0].version == "3.0.0"
    assert result.tools[0].supports("extract")
    extraction_calls = [call for call in result.tool_invocations if "-e" in call.options]
    assert extraction_calls
    assert extraction_calls[0].version == "3.0.0"
    assert extraction_calls[0].status == "ok"


def test_missing_tool_state_is_explicit(tmp_path: Path) -> None:
    result = BinwalkRunner(binary="definitely-no-binwalk-xyz").extract(
        _firmware(tmp_path), tmp_path / "out"
    )
    assert result.tools and result.tools[0].available is False
    assert result.tools[0].version == ""
    assert result.tool_invocations[0].status == "unavailable"


def test_offsets_are_preserved_from_offset_named_directories(
    tmp_path: Path, binwalk: None, monkeypatch
) -> None:
    def builder(target: Path) -> None:
        (target / "0").mkdir()
        (target / "0" / "a.bin").write_bytes(b"a")
        (target / "400").mkdir()  # binwalk names directories in hex: 0x400 == 1024
        (target / "400" / "b.bin").write_bytes(b"b")

    run, _calls = _fake_run(builder)
    monkeypatch.setattr("kamkatz.firmware.extraction.subprocess.run", run)
    result = BinwalkRunner().extract(_firmware(tmp_path), tmp_path / "out")
    offsets = {entry.path: entry.offset for entry in result.files}
    assert offsets["0/a.bin"] == 0
    assert offsets["400/b.bin"] == 1024


@pytest.mark.skipif(os.name != "posix", reason="POSIX rlimits")
def test_resource_limits_are_applied_to_the_child(
    tmp_path: Path, binwalk: None, monkeypatch
) -> None:
    run, calls = _fake_run(lambda target: None)
    monkeypatch.setattr("kamkatz.firmware.extraction.subprocess.run", run)
    BinwalkRunner(memory_limit_mb=64, cpu_limit_seconds=2).extract(
        _firmware(tmp_path), tmp_path / "out"
    )
    extraction = next(call for call in calls if "-e" in call[0])
    assert callable(extraction[1]["preexec_fn"])


def test_no_resource_limiter_when_limits_are_disabled(
    tmp_path: Path, binwalk: None, monkeypatch
) -> None:
    run, calls = _fake_run(lambda target: None)
    monkeypatch.setattr("kamkatz.firmware.extraction.subprocess.run", run)
    BinwalkRunner(memory_limit_mb=None, cpu_limit_seconds=None).extract(
        _firmware(tmp_path), tmp_path / "out"
    )
    extraction = next(call for call in calls if "-e" in call[0])
    assert "preexec_fn" not in extraction[1]


# ------------------------------------------------------------------ unblob
def test_unblob_absent_degrades_gracefully(tmp_path: Path) -> None:
    runner = UnblobRunner(binary="definitely-no-unblob-xyz")
    assert runner.available() is False
    assert "not installed" in runner.missing_message()
    result = runner.extract(_firmware(tmp_path), tmp_path / "out")
    assert result.errors and "not installed" in result.errors[0]
    assert result.tools[0].available is False
    assert result.tools[0].version == ""
    assert result.tool_invocations[0].status == "unavailable"
    assert result.files_extracted == 0


def test_unblob_extracts_when_present(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(
        "kamkatz.firmware.extraction.shutil.which", lambda name: f"/usr/bin/{name}"
    )

    def run(argv, **kwargs):
        if "--version" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout="unblob 24.5.2\n", stderr="")
        if "--help" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout="usage: unblob -e DIR FILE", stderr="")
        outdir = Path(argv[argv.index("-e") + 1])
        (outdir / "rootfs.bin").write_bytes(b"rootfs")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr("kamkatz.firmware.extraction.subprocess.run", run)
    result = UnblobRunner().extract(_firmware(tmp_path), tmp_path / "out")
    assert result.errors == ()
    assert result.files_extracted == 1
    assert result.tool_invocations[0].version == "24.5.2"
    assert result.files[0].source_sha256 == result.source_sha256


def test_fallback_uses_unblob_only_when_binwalk_finds_nothing(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(
        "kamkatz.firmware.extraction.shutil.which", lambda name: f"/usr/bin/{name}"
    )

    def run(argv, **kwargs):
        binary = Path(argv[0]).name
        if "--version" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout=f"{binary} 1.0\n", stderr="")
        if "--help" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout="usage: -e -C", stderr="")
        if binary == "binwalk":
            return subprocess.CompletedProcess(argv, 0, stdout=SIGNATURE_TEXT, stderr="")
        outdir = Path(argv[argv.index("-e") + 1])
        (outdir / "found.bin").write_bytes(b"found")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr("kamkatz.firmware.extraction.subprocess.run", run)
    result = extract_with_fallback(_firmware(tmp_path), tmp_path / "out")
    assert result.files_extracted == 1
    assert any("unblob recursive fallback" in warning for warning in result.warnings)


# ------------------------------------------------------------------ workspace
def test_disposable_workspace_roundtrip(tmp_path: Path) -> None:
    workspace = make_disposable_workspace(tmp_path)
    assert workspace.is_dir()
    assert (workspace / WORKSPACE_MARKER).is_file()
    assert dispose_workspace(workspace) is True
    assert not workspace.exists()
    assert dispose_workspace(workspace) is False


def test_dispose_refuses_non_disposable_directory(tmp_path: Path) -> None:
    directory = tmp_path / "keep"
    directory.mkdir()
    with pytest.raises(ValueError, match="non-disposable"):
        dispose_workspace(directory)
    assert directory.exists()
