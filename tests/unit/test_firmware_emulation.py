"""Tests for the guarded EMBA/FirmAE runners (no real tools required)."""

from __future__ import annotations

import hashlib
import os
import subprocess
from typing import ClassVar

import pytest

from kamkatz.firmware import emulation

FIRMWARE_BYTES = b"fake firmware image"


class FakeProcess:
    """Stand-in for ``subprocess.Popen`` that writes canned output to the log."""

    script: ClassVar[dict] = {}
    calls: ClassVar[list[FakeProcess]] = []

    def __init__(self, cmd, **kwargs):
        self.cmd = cmd
        self.kwargs = kwargs
        self.pid = 424242
        self.timeout_seen = None
        FakeProcess.calls.append(self)

    def wait(self, timeout=None):
        self.timeout_seen = timeout
        output = FakeProcess.script.get("output", "")
        if output:
            self.kwargs["stdout"].write(output.encode("utf-8", "replace"))
            self.kwargs["stdout"].flush()
        if FakeProcess.script.get("timeout"):
            raise subprocess.TimeoutExpired(self.cmd, timeout)
        return FakeProcess.script.get("returncode", 0)


@pytest.fixture
def fake_run(monkeypatch):
    """Patch subprocess.Popen and tool discovery; return the control dict."""
    script = {"tool_present": True, "output": "", "returncode": 0, "timeout": False}
    FakeProcess.script = script
    FakeProcess.calls = []
    monkeypatch.delenv("FIRMAE_HOME", raising=False)
    monkeypatch.setattr(emulation.subprocess, "Popen", FakeProcess)
    monkeypatch.setattr(
        emulation.shutil,
        "which",
        lambda name: f"/opt/fake/{name}" if script["tool_present"] else None,
    )
    return script


def _firmware(tmp_path):
    path = tmp_path / "firmware.bin"
    path.write_bytes(FIRMWARE_BYTES)
    return path


def _firmae_home(tmp_path):
    home = tmp_path / "firmae"
    home.mkdir()
    (home / "run.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    return home


# ------------------------------------------------------------------ EMBA
def test_emba_missing_tool_is_reported_not_run(tmp_path, fake_run):
    fake_run["tool_present"] = False
    result = emulation.EMBARunner().analyze(_firmware(tmp_path), tmp_path / "out")
    assert result.available is False
    assert result.ran is False
    assert result.success is None
    assert "not installed" in result.failure_reason
    assert FakeProcess.calls == []


def test_emba_success_parses_summary(tmp_path, fake_run):
    fake_run["output"] = (
        "[+] Firmware: ACME FW 1.2\n"
        "[+] Architecture: MIPS\n"
        "[+] Filesystem: squashfs\n"
    )
    result = emulation.EMBARunner().analyze(
        _firmware(tmp_path), tmp_path / "out", profile="default"
    )
    assert result.available is True
    assert result.ran is True
    assert result.success is True
    assert result.summary["Architecture"] == "MIPS"
    assert result.architecture == "mips"
    assert result.returncode == 0
    assert (tmp_path / "out" / "emba.log").is_file()


def test_emba_nonzero_exit_is_failure(tmp_path, fake_run):
    fake_run["returncode"] = 2
    result = emulation.EMBARunner().analyze(_firmware(tmp_path), tmp_path / "out")
    assert result.success is False
    assert "exited with status 2" in result.failure_reason


def test_emba_timeout_is_failure_and_terminates_the_process(tmp_path, fake_run, monkeypatch):
    fake_run["timeout"] = True
    killed = []
    monkeypatch.setattr(emulation, "_terminate", lambda proc: killed.append(proc.pid))
    result = emulation.EMBARunner(timeout=5).analyze(_firmware(tmp_path), tmp_path / "out")
    assert result.ran is True
    assert result.success is False
    assert "timed out" in result.failure_reason
    assert killed == [424242]


def test_emba_uses_list_arguments_no_shell_and_limits(tmp_path, fake_run):
    emulation.EMBARunner(memory_limit_mb=256, cpu_limit_seconds=30).analyze(
        _firmware(tmp_path), tmp_path / "out"
    )
    call = FakeProcess.calls[0]
    assert isinstance(call.cmd, list)
    assert call.cmd[0].endswith("emba")
    assert call.kwargs.get("shell") is None or call.kwargs.get("shell") is False
    assert call.kwargs["start_new_session"] is True
    if os.name == "posix":
        assert call.kwargs["preexec_fn"] is not None
    assert call.timeout_seen == emulation.DEFAULT_ANALYSIS_TIMEOUT


# ------------------------------------------------------------------ FirmAE
def test_firmae_success_requires_a_positive_marker(tmp_path, fake_run):
    fake_run["output"] = "booting kernel...\nEmulation success\n"
    result = emulation.FirmAERunner(firmae_home=_firmae_home(tmp_path)).emulate(
        _firmware(tmp_path), "mips", tmp_path / "out"
    )
    assert result.available is True
    assert result.ran is True
    assert result.success is True
    assert result.architecture == "mips"


def test_firmae_exit_zero_without_marker_is_not_success(tmp_path, fake_run):
    fake_run["output"] = "booting kernel...\n"
    result = emulation.FirmAERunner(firmae_home=_firmae_home(tmp_path)).emulate(
        _firmware(tmp_path), "mips", tmp_path / "out"
    )
    assert result.success is False
    assert "not claimed" in result.failure_reason


def test_firmae_failure_marker_beats_success_marker(tmp_path, fake_run):
    fake_run["output"] = "Emulation success\nError: network setup failed\n"
    result = emulation.FirmAERunner(firmae_home=_firmae_home(tmp_path)).emulate(
        _firmware(tmp_path), "mips", tmp_path / "out"
    )
    assert result.success is False


def test_firmae_nonzero_exit_with_success_marker_is_failure(tmp_path, fake_run):
    fake_run["output"] = "Emulation success\n"
    fake_run["returncode"] = 1
    result = emulation.FirmAERunner(firmae_home=_firmae_home(tmp_path)).emulate(
        _firmware(tmp_path), "mips", tmp_path / "out"
    )
    assert result.success is False
    assert "exited with status 1" in result.failure_reason


def test_firmae_unsupported_architecture_never_runs(tmp_path, fake_run):
    result = emulation.FirmAERunner(firmae_home=_firmae_home(tmp_path)).emulate(
        _firmware(tmp_path), "sparc", tmp_path / "out"
    )
    assert result.ran is False
    assert result.success is None
    assert "unsupported architecture" in result.failure_reason
    assert FakeProcess.calls == []


def test_firmae_missing_architecture_never_runs(tmp_path, fake_run):
    result = emulation.FirmAERunner(firmae_home=_firmae_home(tmp_path)).emulate(
        _firmware(tmp_path), "", tmp_path / "out"
    )
    assert result.ran is False
    assert result.success is None
    assert "no architecture" in result.failure_reason.lower()
    assert FakeProcess.calls == []


def test_firmae_missing_tool_is_reported_not_run(tmp_path, fake_run):
    fake_run["tool_present"] = False
    result = emulation.FirmAERunner().emulate(_firmware(tmp_path), "mips", tmp_path / "out")
    assert result.available is False
    assert result.ran is False
    assert result.success is None
    assert "not installed" in result.failure_reason


def test_firmae_timeout_is_failure(tmp_path, fake_run, monkeypatch):
    fake_run["timeout"] = True
    monkeypatch.setattr(emulation, "_terminate", lambda proc: None)
    result = emulation.FirmAERunner(
        firmae_home=_firmae_home(tmp_path), timeout=5
    ).emulate(_firmware(tmp_path), "mips", tmp_path / "out")
    assert result.ran is True
    assert result.success is False
    assert "timed out" in result.failure_reason


def test_firmae_unsupported_marker_reports_not_emulated(tmp_path, fake_run):
    fake_run["output"] = "Unsupported architecture: mips64\n"
    result = emulation.FirmAERunner(firmae_home=_firmae_home(tmp_path)).emulate(
        _firmware(tmp_path), "mips", tmp_path / "out"
    )
    assert result.success is None
    assert "unsupported" in result.failure_reason


# ------------------------------------------------------------------ shared safety
def test_log_excerpt_is_redacted(tmp_path, fake_run):
    fake_run["output"] = (
        "password=hunter2\n"
        "Authorization: Bearer tok123\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIBOgIBAAJBAKfake\n"
    )
    result = emulation.EMBARunner().analyze(_firmware(tmp_path), tmp_path / "out")
    assert "hunter2" not in result.log_excerpt
    assert "tok123" not in result.log_excerpt
    assert "MIIBOgIBAAJBAKfake" not in result.log_excerpt
    assert "[REDACTED" in result.log_excerpt


def test_log_excerpt_is_capped_and_keeps_the_tail(tmp_path, fake_run, monkeypatch):
    monkeypatch.setattr(emulation, "MAX_LOG_EXCERPT", 100)
    fake_run["output"] = "head" + "x" * 5000 + "THE-END"
    result = emulation.EMBARunner().analyze(_firmware(tmp_path), tmp_path / "out")
    assert "THE-END" in result.log_excerpt
    assert "earlier output truncated" in result.log_excerpt
    assert len(result.log_excerpt) <= 100 + len("[... earlier output truncated ...]\n")


def test_firmware_path_must_be_a_regular_file(tmp_path, fake_run):
    with pytest.raises(FileNotFoundError):
        emulation.EMBARunner().analyze(tmp_path / "missing.bin", tmp_path / "out")
    with pytest.raises(ValueError):
        emulation.EMBARunner().analyze(tmp_path, tmp_path / "out")


def test_output_directory_is_owner_only(tmp_path, fake_run):
    out = tmp_path / "out"
    emulation.EMBARunner().analyze(_firmware(tmp_path), out)
    if os.name == "posix":
        assert (out.stat().st_mode & 0o777) == 0o700


# ------------------------------------------------------------------ Ghidra handoff
def test_ghidra_handoff_metadata_never_invokes_ghidra(tmp_path, monkeypatch):
    firmware = _firmware(tmp_path)
    monkeypatch.setattr(
        emulation.subprocess, "Popen", lambda *a, **k: pytest.fail("must not run a process")
    )
    handoff = emulation.build_ghidra_handoff(firmware, architecture="MIPS")
    expected = hashlib.sha256(FIRMWARE_BYTES).hexdigest()
    assert handoff.sha256 == expected
    assert expected[:12] in handoff.project_path_suggestion
    assert handoff.architecture == "mips"
    assert handoff.to_dict()["sha256"] == expected


def test_ghidra_handoff_rejects_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        emulation.build_ghidra_handoff(tmp_path / "missing.bin")


# ------------------------------------------------------------------ architecture probe
def _elf_header(machine: int, data_encoding: int) -> bytes:
    """Minimal 20-byte ELF header: ident (16) + e_type (2) + e_machine (2)."""
    ident = b"\x7fELF" + bytes([1, data_encoding, 1]) + b"\x00" * 9
    endian = "little" if data_encoding == 1 else "big"
    return ident + b"\x00\x00" + machine.to_bytes(2, endian)


def test_detect_architecture_reads_elf_headers(tmp_path):
    arm = _elf_header(40, 1)
    path = tmp_path / "blob.bin"
    path.write_bytes(b"junk-before" + arm + b"junk-after")
    assert emulation.detect_architecture(path) == "arm"


def test_detect_architecture_distinguishes_mips_endianness(tmp_path):
    big_path = tmp_path / "big.bin"
    big_path.write_bytes(_elf_header(8, 2))
    little_path = tmp_path / "little.bin"
    little_path.write_bytes(_elf_header(8, 1))
    assert emulation.detect_architecture(big_path) == "mips"
    assert emulation.detect_architecture(little_path) == "mipsel"


def test_detect_architecture_unknown_blob(tmp_path):
    path = tmp_path / "text.bin"
    path.write_text("no elf headers here", encoding="utf-8")
    assert emulation.detect_architecture(path) == ""


def test_normalize_architecture_aliases():
    assert emulation.normalize_architecture("MIPS32EL") == "mipsel"
    assert emulation.normalize_architecture("armv7l") == "armel"
    assert emulation.normalize_architecture("aarch64") == "aarch64"
    assert emulation.normalize_architecture("") == ""
