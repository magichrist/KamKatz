"""Unit tests for Metasploit installation discovery.

Every test builds a fake directory tree under ``tmp_path``; no real
Metasploit installation is required and nothing is executed.
"""

from __future__ import annotations

from pathlib import Path

from kamkatz.cli import main
from kamkatz.integrations.metasploit.discovery import (
    detect_rpc_endpoint,
    discover_metasploit,
    read_framework_version,
)

GEM_PATTERN = "~/.gem/ruby/*/gems/metasploit-framework-*"


def _make_framework(root: Path, version: str | None = "6.4.19-dev") -> Path:
    """Create a minimal source-checkout-like Metasploit tree."""
    http = root / "modules" / "auxiliary" / "scanner" / "http"
    http.mkdir(parents=True)
    (http / "demo.rb").write_text("# demo module\n", encoding="utf-8")
    (root / "modules" / "exploit" / "linux" / "http").mkdir(parents=True)
    if version is not None:
        version_file = root / "lib" / "msf" / "core" / "version.rb"
        version_file.parent.mkdir(parents=True)
        version_file.write_text(
            f"module Msf\n  VERSION = '{version}'\nend\n", encoding="utf-8"
        )
    return root


# ------------------------------------------------------------------ discovery
def test_discover_explicit_source_checkout(tmp_path: Path) -> None:
    root = _make_framework(tmp_path / "metasploit-framework")
    install = discover_metasploit(root)
    assert install is not None
    assert install.root == root.resolve()
    assert install.modules_path == (root / "modules").resolve()
    assert install.version == "6.4.19-dev"
    assert install.source_kind == "source-checkout"
    assert install.auxiliary_path == install.modules_path / "auxiliary"
    assert install.exploit_path == install.modules_path / "exploit"


def test_discover_does_not_require_msfconsole_on_path(tmp_path: Path) -> None:
    root = _make_framework(tmp_path / "msf")
    assert not (root / "msfconsole").exists()
    assert discover_metasploit(root) is not None


def test_discover_unwraps_omnibus_layout(tmp_path: Path) -> None:
    omnibus = tmp_path / "opt" / "metasploit-framework"
    framework = omnibus / "embedded" / "framework"
    _make_framework(framework)
    install = discover_metasploit(omnibus)
    assert install is not None
    assert install.root == framework.resolve()
    assert install.source_kind == "packaged"


def test_discover_scans_configured_locations(tmp_path: Path) -> None:
    root = _make_framework(tmp_path / "share" / "metasploit-framework")
    install = discover_metasploit(
        None,
        search_paths=[str(root)],
        glob_patterns=[],
        home=tmp_path / "home",
        env={},
    )
    assert install is not None
    assert install.root == root.resolve()


def test_discover_returns_none_when_missing(tmp_path: Path) -> None:
    assert discover_metasploit(tmp_path / "nope") is None
    assert (
        discover_metasploit(
            None,
            search_paths=[],
            glob_patterns=[],
            home=tmp_path / "home",
            env={},
        )
        is None
    )


def test_discover_reads_gem_install_from_home(tmp_path: Path) -> None:
    home = tmp_path / "home"
    gem = home / ".gem" / "ruby" / "3.2.0" / "gems" / "metasploit-framework-6.4.19"
    _make_framework(gem)
    install = discover_metasploit(
        None,
        search_paths=[],
        glob_patterns=[GEM_PATTERN],
        home=home,
        env={},
    )
    assert install is not None
    assert install.source_kind == "gem"
    assert install.root == gem.resolve()


def _tree_snapshot(root: Path) -> list[tuple[str, int]]:
    return sorted(
        (path.relative_to(root).as_posix(), path.stat().st_size)
        for path in root.rglob("*")
        if path.is_file()
    )


def test_discovery_never_modifies_the_installation(tmp_path: Path) -> None:
    root = _make_framework(tmp_path / "msf")
    before = _tree_snapshot(root)
    discover_metasploit(root)
    assert _tree_snapshot(root) == before


# ------------------------------------------------------------------ version
def test_version_from_version_rb(tmp_path: Path) -> None:
    root = _make_framework(tmp_path / "msf", version="6.3.0-dev")
    assert read_framework_version(root) == "6.3.0-dev"


def test_version_from_VERSION_file(tmp_path: Path) -> None:
    root = tmp_path / "msf"
    (root / "modules").mkdir(parents=True)
    (root / "VERSION").write_text("6.0.1\n", encoding="utf-8")
    assert read_framework_version(root) == "6.0.1"


def test_version_from_major_minor_patch_constants(tmp_path: Path) -> None:
    version_file = tmp_path / "lib" / "msf" / "core" / "version.rb"
    version_file.parent.mkdir(parents=True)
    version_file.write_text(
        "module Msf\n  MAJOR = 4\n  MINOR = 11\n  PATCH = 6\nend\n", encoding="utf-8"
    )
    assert read_framework_version(tmp_path) == "4.11.6"


def test_version_unknown_is_none(tmp_path: Path) -> None:
    assert read_framework_version(tmp_path) is None


# ------------------------------------------------------------------ RPC endpoint
def test_rpc_endpoint_from_environment(tmp_path: Path) -> None:
    endpoint = detect_rpc_endpoint(
        home=tmp_path, env={"MSF_RPC_HOST": "127.0.0.1", "MSF_RPC_PORT": "55553"}
    )
    assert endpoint == "https://127.0.0.1:55553"


def test_rpc_endpoint_http_when_ssl_disabled(tmp_path: Path) -> None:
    endpoint = detect_rpc_endpoint(
        home=tmp_path,
        env={"MSF_RPC_HOST": "10.0.0.5", "MSF_RPC_PORT": "55553", "MSF_RPC_SSL": "false"},
    )
    assert endpoint == "http://10.0.0.5:55553"


def test_rpc_endpoint_from_rc_file_never_reads_password(tmp_path: Path) -> None:
    rc_file = tmp_path / "msf4" / "msfconsole.rc"
    rc_file.parent.mkdir(parents=True)
    rc_file.write_text(
        "load msgrpc ServerHost=10.0.0.5 ServerPort=55553 User=msf "
        "Pass=supersecret SSL=true\n",
        encoding="utf-8",
    )
    endpoint = detect_rpc_endpoint(home=tmp_path, env={})
    assert endpoint == "https://10.0.0.5:55553"
    assert "supersecret" not in (endpoint or "")


def test_rpc_endpoint_defaults_when_pidfile_present(tmp_path: Path) -> None:
    pid_file = tmp_path / "msf4" / "msfrpcd.pid"
    pid_file.parent.mkdir(parents=True)
    pid_file.write_text("12345\n", encoding="utf-8")
    assert detect_rpc_endpoint(home=tmp_path, env={}) == "https://127.0.0.1:55553"


def test_rpc_endpoint_absent(tmp_path: Path) -> None:
    assert detect_rpc_endpoint(home=tmp_path, env={}) is None


def test_explicit_rpc_url_wins(tmp_path: Path) -> None:
    root = _make_framework(tmp_path / "msf")
    install = discover_metasploit(root, rpc_url="https://192.0.2.10:55553", env={})
    assert install is not None
    assert install.rpc_endpoint == "https://192.0.2.10:55553"


# ------------------------------------------------------------------ CLI
def test_msf_status_cli_reports_install(tmp_path: Path, capsys) -> None:
    root = _make_framework(tmp_path / "msf")
    assert main(["msf", "status", "--path", str(root)]) == 0
    output = capsys.readouterr().out
    assert "6.4.19-dev" in output
    assert "source-checkout" in output
    assert "RPC endpoint" in output


def test_msf_status_cli_missing_install(tmp_path: Path, capsys) -> None:
    assert main(["msf", "status", "--path", str(tmp_path / "nope")]) == 1
    output = capsys.readouterr().out
    assert "not found" in output.lower()
