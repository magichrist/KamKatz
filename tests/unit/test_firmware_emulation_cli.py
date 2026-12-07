"""CLI tests for ``kamkatz firmware emulate|secrets|correlate|handoff``."""

from __future__ import annotations

import hashlib
import json

import pytest

from kamkatz import cli
from kamkatz.firmware import emulation

SECRET = "CliSecret123"


def _firmware(tmp_path):
    path = tmp_path / "firmware.bin"
    path.write_bytes(b"fake firmware")
    return path


def _rootfs(tmp_path):
    root = tmp_path / "rootfs"
    (root / "etc").mkdir(parents=True)
    (root / "etc/app.conf").write_text(f"password = {SECRET}\n", encoding="utf-8")
    return root


def _store(tmp_path, record):
    store = tmp_path / "store"
    store.mkdir()
    (store / f"{record['artifact_id']}.json").write_text(json.dumps(record), encoding="utf-8")
    return store


def _inventory(tmp_path, asset_id, data):
    inventory = tmp_path / "inventory"
    inventory.mkdir()
    (inventory / f"{asset_id}.json").write_text(json.dumps(data), encoding="utf-8")
    return inventory


# ------------------------------------------------------------------ dispatch
def test_firmware_requires_a_subcommand(capsys):
    assert cli.main(["firmware"]) == 2
    assert "subcommand required" in capsys.readouterr().out


# ------------------------------------------------------------------ emulate
def test_emulate_missing_file(tmp_path, capsys):
    assert cli.main(["firmware", "emulate", str(tmp_path / "missing.bin")]) == 1
    assert "firmware file not found" in capsys.readouterr().out


def test_emulate_missing_tool_is_not_run(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("FIRMAE_HOME", raising=False)
    monkeypatch.setattr(emulation.shutil, "which", lambda name: None)
    code = cli.main(
        [
            "firmware",
            "emulate",
            str(_firmware(tmp_path)),
            "--arch",
            "mips",
            "--out",
            str(tmp_path / "out"),
        ]
    )
    output = capsys.readouterr().out
    assert code == 1
    assert "NOT RUN" in output
    assert "not installed" in output
    assert "SUCCESS" not in output


def test_emulate_unsupported_architecture(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(emulation.shutil, "which", lambda name: f"/opt/fake/{name}")
    code = cli.main(
        [
            "firmware",
            "emulate",
            str(_firmware(tmp_path)),
            "--arch",
            "sparc",
            "--out",
            str(tmp_path / "out"),
        ]
    )
    output = capsys.readouterr().out
    assert code == 1
    assert "unsupported architecture" in output
    assert "SUCCESS" not in output


def test_emulate_success_json(tmp_path, capsys, monkeypatch):
    class StubRunner:
        def __init__(self, **kwargs):
            self.kwargs = kwargs

        def emulate(self, firmware, arch, outdir):
            return emulation.EmulationResult(
                tool="firmae",
                available=True,
                ran=True,
                success=True,
                architecture=arch,
                output_dir=str(outdir),
            )

    monkeypatch.setattr(emulation, "FirmAERunner", StubRunner)
    code = cli.main(
        [
            "firmware",
            "emulate",
            str(_firmware(tmp_path)),
            "--arch",
            "mips",
            "--out",
            str(tmp_path / "out"),
            "--json",
        ]
    )
    output = capsys.readouterr().out
    assert code == 0
    assert '"success": true' in output
    assert '"architecture": "mips"' in output


# ------------------------------------------------------------------ secrets
def test_secrets_redacts_values_by_default(tmp_path, capsys):
    root = _rootfs(tmp_path)
    assert cli.main(["firmware", "secrets", str(root)]) == 0
    output = capsys.readouterr().out
    assert SECRET not in output
    assert "[REDACTED:password]" in output
    assert hashlib.sha256(SECRET.encode()).hexdigest() not in output


def test_secrets_show_hashes_in_json(tmp_path, capsys):
    root = _rootfs(tmp_path)
    assert cli.main(["firmware", "secrets", str(root), "--json", "--show-hashes"]) == 0
    output = capsys.readouterr().out
    assert hashlib.sha256(SECRET.encode()).hexdigest() in output
    assert SECRET not in output


def test_secrets_json_hides_hashes_by_default(tmp_path, capsys):
    root = _rootfs(tmp_path)
    assert cli.main(["firmware", "secrets", str(root), "--json"]) == 0
    output = capsys.readouterr().out
    assert "sha256_of_value" not in output
    assert SECRET not in output


def test_secrets_from_analysis_record(tmp_path, capsys):
    record = {"artifact_id": "fw-1", "rootfs": str(_rootfs(tmp_path))}
    store = _store(tmp_path, record)
    assert cli.main(["firmware", "secrets", "fw-1", "--store", str(store)]) == 0
    assert "[REDACTED:password]" in capsys.readouterr().out


def test_secrets_missing_target(tmp_path, capsys):
    assert cli.main(["firmware", "secrets", "nope", "--store", str(tmp_path)]) == 1
    assert "not found" in capsys.readouterr().out


# ------------------------------------------------------------------ correlate
def test_correlate_hash_match(tmp_path, capsys):
    digest = "b" * 64
    store = _store(
        tmp_path, {"artifact_id": "fw-1", "sha256": digest, "vendor": "Acme"}
    )
    inventory = _inventory(tmp_path, "asset-1", {"sha256": digest, "vendor": "Acme"})
    code = cli.main(
        [
            "firmware",
            "correlate",
            "fw-1",
            "--asset",
            "asset-1",
            "--store",
            str(store),
            "--inventory",
            str(inventory),
        ]
    )
    output = capsys.readouterr().out
    assert code == 0
    assert "hash" in output
    assert "confirmed" in output


def test_correlate_vendor_only_is_no_match(tmp_path, capsys):
    store = _store(tmp_path, {"artifact_id": "fw-1", "vendor": "Acme"})
    inventory = _inventory(tmp_path, "asset-1", {"vendor": "Acme", "banner": "Acme cam"})
    code = cli.main(
        [
            "firmware",
            "correlate",
            "fw-1",
            "--asset",
            "asset-1",
            "--store",
            str(store),
            "--inventory",
            str(inventory),
        ]
    )
    output = capsys.readouterr().out
    assert code == 1
    assert "no exact evidence" in output
    assert "vendor names alone" in output


def test_correlate_missing_analysis(tmp_path, capsys):
    inventory = _inventory(tmp_path, "asset-1", {})
    assert (
        cli.main(
            [
                "firmware",
                "correlate",
                "fw-x",
                "--asset",
                "asset-1",
                "--store",
                str(tmp_path),
                "--inventory",
                str(inventory),
            ]
        )
        == 1
    )
    assert "analysis not found" in capsys.readouterr().out


def test_correlate_missing_asset(tmp_path, capsys):
    store = _store(tmp_path, {"artifact_id": "fw-1"})
    inventory = tmp_path / "inventory"
    inventory.mkdir()
    assert (
        cli.main(
            [
                "firmware",
                "correlate",
                "fw-1",
                "--asset",
                "asset-x",
                "--store",
                str(store),
                "--inventory",
                str(inventory),
            ]
        )
        == 1
    )
    assert "asset not found" in capsys.readouterr().out


# ------------------------------------------------------------------ handoff
def test_handoff_requires_ghidra_flag(tmp_path, capsys):
    assert cli.main(["firmware", "handoff", "fw-1"]) == 2
    assert "--ghidra" in capsys.readouterr().out


def test_handoff_metadata_never_invokes_ghidra(tmp_path, capsys, monkeypatch):
    firmware = _firmware(tmp_path)
    record = {
        "artifact_id": "fw-1",
        "firmware_path": str(firmware),
        "architecture": "MIPS",
    }
    store = _store(tmp_path, record)
    monkeypatch.setattr(
        emulation.subprocess, "Popen", lambda *a, **k: pytest.fail("must not run a process")
    )
    assert cli.main(["firmware", "handoff", "fw-1", "--ghidra", "--store", str(store), "--json"]) == 0
    output = capsys.readouterr().out
    expected = hashlib.sha256(firmware.read_bytes()).hexdigest()
    assert expected in output
    assert expected[:12] in output
    assert "ghidra_available" in output


def test_handoff_missing_source(tmp_path, capsys):
    store = _store(tmp_path, {"artifact_id": "fw-1"})
    assert cli.main(["firmware", "handoff", "fw-1", "--ghidra", "--store", str(store)]) == 1
    assert "firmware source not found" in capsys.readouterr().out
