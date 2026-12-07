"""Smoke tests for the ``firmware`` CLI: inspect, analyze, tools, report.

binwalk is always mocked (or forced unavailable), so the tests never depend on
the real tool being installed.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
from pathlib import Path

from kamkatz.cli import main


def _firmware(tmp_path: Path) -> Path:
    path = tmp_path / "Hikvision_DS-2CD2345_V5.5.82_firmware.bin"
    path.write_bytes(b"\x1f\x8b" + b"firmware" * 32)
    return path


def _json_output(capsys) -> dict:
    return json.loads(capsys.readouterr().out)


# ------------------------------------------------------------------ tools
def test_firmware_tools_json(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        "kamkatz.firmware.analysis.tool_availability",
        lambda: {"binwalk": True, "ghidra": False},
    )
    assert main(["firmware", "tools", "--json"]) == 0
    assert _json_output(capsys) == {"binwalk": True, "ghidra": False}


def test_firmware_tools_table(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        "kamkatz.firmware.analysis.tool_availability",
        lambda: {"binwalk": True, "ghidra": False},
    )
    assert main(["firmware", "tools"]) == 0
    output = capsys.readouterr().out
    assert "binwalk" in output
    assert "ghidra" in output
    assert "missing" in output


# ------------------------------------------------------------------ inspect
def test_firmware_inspect_json(tmp_path: Path, capsys) -> None:
    firmware = _firmware(tmp_path)
    assert main(["firmware", "inspect", str(firmware), "--json"]) == 0
    payload = _json_output(capsys)
    assert len(payload["sha256"]) == 64
    assert payload["file_type"] == "gzip compressed data"
    assert payload["vendor_hint"] == "hikvision"
    assert payload["model_hint"] == "DS-2CD2345"
    assert payload["version_hint"] == "5.5.82"
    # inspect is metadata-only: no workspace is created next to the file.
    assert not (tmp_path / ".kamkatz-firmware").exists()


def test_firmware_inspect_table(tmp_path: Path, capsys) -> None:
    assert main(["firmware", "inspect", str(_firmware(tmp_path))]) == 0
    output = capsys.readouterr().out
    assert "sha256" in output
    assert "nothing was extracted or executed" in output


def test_firmware_inspect_missing_file(tmp_path: Path, capsys) -> None:
    assert main(["firmware", "inspect", str(tmp_path / "nope.bin")]) == 1
    assert "not found" in capsys.readouterr().out


def test_firmware_inspect_size_cap(tmp_path: Path, capsys) -> None:
    assert main(["firmware", "inspect", str(_firmware(tmp_path)), "--max-size", "0"]) == 2
    assert "above the" in capsys.readouterr().out


# ------------------------------------------------------------------ analyze / report
def test_firmware_analyze_no_extract_then_report(tmp_path: Path, capsys) -> None:
    workspace = tmp_path / "workspace"
    firmware = _firmware(tmp_path)
    assert (
        main(
            [
                "firmware",
                "analyze",
                str(firmware),
                "--out",
                str(workspace),
                "--no-extract",
                "--json",
            ]
        )
        == 0
    )
    document = _json_output(capsys)
    analysis_id = document["analysis_id"]
    assert analysis_id.startswith("fa-")
    assert document["dynamic_analysis"] is False
    assert "extraction disabled by the caller" in document["limitations"]
    assert any("no emulation ran" in item for item in document["limitations"])
    assert document["artifact"]["source_path"] == str(firmware)

    stored = workspace / "analyses" / f"{analysis_id}.json"
    assert stored.is_file()
    if os.name == "posix":
        assert stat.S_IMODE(stored.stat().st_mode) == 0o600

    assert main(["firmware", "report", analysis_id, "--out", str(workspace), "--json"]) == 0
    reported = _json_output(capsys)
    assert reported["analysis_id"] == analysis_id
    assert reported["dynamic_analysis"] is False

    assert main(["firmware", "report", analysis_id, "--out", str(workspace)]) == 0
    output = capsys.readouterr().out
    assert "not performed" in output
    assert analysis_id in output


def test_firmware_analyze_missing_binwalk_degrades(tmp_path: Path, capsys, monkeypatch) -> None:
    monkeypatch.setattr(
        "kamkatz.firmware.extraction.BinwalkRunner.available", lambda self: False
    )
    workspace = tmp_path / "workspace"
    assert (
        main(
            [
                "firmware",
                "analyze",
                str(_firmware(tmp_path)),
                "--out",
                str(workspace),
                "--json",
            ]
        )
        == 0
    )
    document = _json_output(capsys)
    assert any("binwalk is not installed" in item for item in document["limitations"])
    assert document["extraction"] is None
    assert document["dynamic_analysis"] is False


def test_firmware_analyze_with_mocked_binwalk(tmp_path: Path, capsys, monkeypatch) -> None:
    def run(argv, **kwargs):
        assert "shell" not in kwargs
        if "-C" in argv:
            target = Path(argv[argv.index("-C") + 1])
            rootfs = target / "rootfs"
            (rootfs / "etc/init.d").mkdir(parents=True)
            (rootfs / "etc/init.d/S50telnetd").write_text(
                "#!/bin/sh\nDAEMON=/usr/sbin/telnetd\n", encoding="utf-8"
            )
            (rootfs / "var/lib/opkg").mkdir(parents=True)
            (rootfs / "var/lib/opkg/status").write_text(
                "Package: busybox\nVersion: 1.36.1-r0\n", encoding="utf-8"
            )
            (rootfs / "www").mkdir()
            (rootfs / "www/index.html").write_text("<html></html>", encoding="utf-8")
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr("kamkatz.firmware.extraction.subprocess.run", run)
    monkeypatch.setattr(
        "kamkatz.firmware.extraction.shutil.which", lambda _name: "/usr/bin/binwalk"
    )
    workspace = tmp_path / "workspace"
    assert (
        main(
            [
                "firmware",
                "analyze",
                str(_firmware(tmp_path)),
                "--out",
                str(workspace),
                "--json",
            ]
        )
        == 0
    )
    document = _json_output(capsys)
    assert document["dynamic_analysis"] is False
    assert document["rootfs"]["total_files"] == 3
    assert "telnetd" in document["rootfs"]["services"]
    assert [component["name"] for component in document["sbom"]] == ["busybox"]
    assert document["extraction"]["truncated"] is False


def test_firmware_analyze_missing_file(tmp_path: Path, capsys) -> None:
    assert main(["firmware", "analyze", str(tmp_path / "nope.bin")]) == 1
    assert "not found" in capsys.readouterr().out


def test_firmware_report_unknown_id(tmp_path: Path, capsys) -> None:
    assert main(["firmware", "report", "fa-000000000000-offline", "--out", str(tmp_path)]) == 1
    assert "analysis not found" in capsys.readouterr().out


def test_firmware_report_rejects_traversal_id(tmp_path: Path, capsys) -> None:
    assert main(["firmware", "report", "../escape", "--out", str(tmp_path)]) == 2
    assert "invalid store id" in capsys.readouterr().out


# ------------------------------------------------------------------ dispatch
def test_firmware_requires_a_subcommand(capsys) -> None:
    assert main(["firmware"]) == 2
    assert "subcommand required" in capsys.readouterr().out
