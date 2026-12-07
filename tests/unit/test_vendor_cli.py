"""Unit tests for the ``kamkatz vendors`` CLI commands.

Everything runs against bundled/local YAML data; no network activity occurs.
"""

from __future__ import annotations

import io
from pathlib import Path

import pytest
import yaml
from rich.console import Console

from kamkatz.cli import (
    cmd_vendor_profile_show,
    cmd_vendor_profile_validate,
    main,
)


def _console() -> tuple[Console, io.StringIO]:
    buffer = io.StringIO()
    return Console(file=buffer, width=200), buffer


def _valid_profile() -> dict:
    return {
        "schema_version": 1,
        "profile_id": "acme",
        "kind": "manufacturer",
        "names": {"canonical": "Acme", "aliases": []},
        "fingerprints": [
            {
                "observation_type": "http_title",
                "pattern": "Acme",
                "weight": 0.8,
                "confidence": "high",
                "source": "fixture:acme",
                "last_verified": None,
            }
        ],
        "status": "research",
    }


def _write(tmp_path: Path, data: dict, name: str = "profile.yaml") -> Path:
    path = tmp_path / name
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


# --------------------------------------------------------------------- list
def test_vendors_list_via_main(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["vendors", "list"]) == 0
    output = capsys.readouterr().out
    assert "vendor profiles" in output
    assert "hikvision" in output


# --------------------------------------------------------------------- show
def test_vendors_show_hikvision() -> None:
    console, buffer = _console()
    assert cmd_vendor_profile_show(console, "hikvision") == 0
    output = buffer.getvalue()
    assert '"profile_id": "hikvision"' in output
    assert "DS-2CD" in output
    assert "isapi" in output


def test_vendors_show_accepts_alias_lookup() -> None:
    console, buffer = _console()
    assert cmd_vendor_profile_show(console, "UNV") == 0
    assert '"profile_id": "uniview"' in buffer.getvalue()


def test_vendors_show_unknown_profile() -> None:
    console, buffer = _console()
    assert cmd_vendor_profile_show(console, "does-not-exist") == 1
    assert "no vendor profile" in buffer.getvalue()


def test_vendors_show_via_main(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["vendors", "show", "dahua"]) == 0
    assert "dahua" in capsys.readouterr().out


# --------------------------------------------------------------------- validate
def test_vendors_validate_valid_file(tmp_path: Path) -> None:
    console, buffer = _console()
    path = _write(tmp_path, _valid_profile())
    assert cmd_vendor_profile_validate(console, str(path)) == 0
    assert "valid vendor profile" in buffer.getvalue()


def test_vendors_validate_invalid_file(tmp_path: Path) -> None:
    console, buffer = _console()
    path = _write(tmp_path, {"schema_version": 1, "profile_id": "Bad ID", "kind": "nope"})
    assert cmd_vendor_profile_validate(console, str(path)) == 1
    output = buffer.getvalue()
    assert "problem(s)" in output
    assert "profile_id" in output
    assert "kind" in output


def test_vendors_validate_missing_file(tmp_path: Path) -> None:
    console, buffer = _console()
    assert cmd_vendor_profile_validate(console, str(tmp_path / "missing.yaml")) == 1
    assert "cannot read" in buffer.getvalue()


def test_vendors_validate_via_main(tmp_path: Path) -> None:
    path = _write(tmp_path, _valid_profile())
    assert main(["vendors", "validate", str(path)]) == 0


# --------------------------------------------------------------------- coverage
def test_vendors_coverage_via_main(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["vendors", "coverage"]) == 0
    output = capsys.readouterr().out
    assert "coverage" in output.lower()
    assert "unmeasured" in output.lower()


# --------------------------------------------------------------------- dispatch
def test_vendors_without_subcommand_is_an_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["vendors"]) == 2
    assert "subcommand required" in capsys.readouterr().out


def test_legacy_vendors_flag_still_lists_fingerprint_database(
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(["--vendors"]) == 0
    assert "fingerprint database" in capsys.readouterr().out
