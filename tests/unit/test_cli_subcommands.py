"""Unit tests for the wired CLI sub-commands added after the builder phases.

Covers the command families that the spec's CLI tree names but which were only
reachable through flags at first: ``scan``/``assess`` dispatch, ``profile``,
``checks``, ``protocols`` and ``config`` (including configuration defaults).
No sockets are opened and no real scan runs.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from kamkatz.app import config as config_module
from kamkatz.cli import (
    SUBCOMMANDS,
    _apply_config_defaults,
    _build_config_parser,
    _build_profile_parser,
    _build_protocols_parser,
    build_parser,
    main,
)


def _quiet(*extra: str) -> list[str]:
    return ["--quiet", "--no-banner", *extra]


# ------------------------------------------------------------------ dispatch table


def test_spec_command_families_are_wired() -> None:
    for name in (
        "scan",
        "assess",
        "discover",
        "inspect",
        "profile",
        "checks",
        "protocols",
        "vendors",
        "firmware",
        "msf",
        "integrations",
        "doctor",
        "version",
        "config",
    ):
        assert name in SUBCOMMANDS


def test_scan_is_not_treated_as_a_target(monkeypatch: pytest.MonkeyPatch) -> None:
    from kamkatz import cli as cli_module

    captured: dict[str, object] = {}

    def fake_scan(_console, args):
        captured["targets"] = args.targets
        return 0

    monkeypatch.setattr(cli_module, "cmd_scan", fake_scan)
    assert main(["scan", "192.0.2.10"]) == 0
    assert captured["targets"] == ["192.0.2.10"]


def test_assess_is_non_destructive(monkeypatch: pytest.MonkeyPatch) -> None:
    from kamkatz import cli as cli_module

    captured: dict[str, object] = {}

    def fake_scan(console, args):
        captured["creds"] = args.creds
        captured["exploit"] = args.exploit
        return 0

    monkeypatch.setattr(cli_module, "cmd_scan", fake_scan)
    assert main(["assess", "192.0.2.10", "--creds", "--exploit"]) == 0
    assert captured == {"creds": False, "exploit": False}


# ------------------------------------------------------------------ profile family


def test_profile_list_renders_port_profiles(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["profile", "list"]) == 0
    out = capsys.readouterr().out
    assert "quick" in out and "wide" in out
    assert "policy classes:" in out
    assert "_NAMES" not in out


def test_profile_show_port_profile(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["profile", "show", "quick"]) == 0
    assert "10 port(s)" in capsys.readouterr().out


def test_profile_show_policy_class(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["profile", "show", "safe-read-only"]) == 0
    out = capsys.readouterr().out
    assert "SAFE_READ_ONLY" in out
    assert "action classes:" in out


def test_profile_show_unknown_is_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["profile", "show", "no-such-profile"]) == 2
    assert "unknown profile" in capsys.readouterr().out


def test_profile_validate_scope_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from kamkatz.scope import Scope, parse_scope, save_scope

    doc = {
        "schema_version": 1,
        "scope_id": "test-lab",
        "operator": "tester",
        "engagement": "unit-test",
        "authorized": ["192.0.2.0/24"],
        "exclusions": ["192.0.2.250"],
        "allowed_interfaces": ["en0"],
        "discovery_methods": ["tcp-connect"],
        "allowed_action_classes": ["safe-read-only"],
        "allowed_ports": [80, 443],
        "allowed_protocols": ["tcp", "http"],
        "credentials": [],
        "external_services": [],
        "max_hosts": 512,
        "max_requests": 5,
        "rate_limit": 2.0,
        "concurrency": 2,
        "max_response_bytes": 262144,
        "max_duration_seconds": 60.0,
        "approvals": [{"approver": "lead", "decision": "approved"}],
    }
    scope = parse_scope(doc)
    assert isinstance(scope, Scope)
    path = tmp_path / "scope.yaml"
    save_scope(scope, path)

    assert main(["profile", "validate", str(path)]) == 0
    assert "valid" in capsys.readouterr().out

    assert main(["profile", "explain", str(path)]) == 0
    out = capsys.readouterr().out
    assert "test-lab" in out and "192.0.2.0/24" in out


def test_profile_validate_rejects_garbage(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("not: a-scope\n", encoding="utf-8")
    assert main(["profile", "validate", str(bad)]) == 2
    assert "invalid scope/policy profile" in capsys.readouterr().out


# ------------------------------------------------------------------ checks family


def test_checks_list_matches_flag_mode(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["checks", "list"]) == 0
    out = capsys.readouterr().out
    assert "verification modules" in out


def test_checks_search_filters(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["checks", "search", "hikvision"]) == 0
    out = capsys.readouterr().out
    assert "hikvision" in out.lower()
    assert "checks matching" in out


def test_checks_show_unknown_is_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["checks", "show", "no-such-check"]) == 2
    assert "unknown check" in capsys.readouterr().out


def test_checks_show_known_module(capsys: pytest.CaptureFixture[str]) -> None:
    from kamkatz.checks import base as checks_base

    checks_base.load_all()
    name = checks_base.available_checks()[0]
    assert main(["checks", "show", name]) == 0
    assert name in capsys.readouterr().out


# ------------------------------------------------------------------ protocols family


def test_protocols_list_shows_adapters_and_modules(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["protocols", "list"]) == 0
    out = capsys.readouterr().out
    assert "vendor protocol adapters" in out
    assert "recon protocol modules" in out
    assert "onvif" in out


def test_protocols_show_contract(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["protocols", "show", "hikvision_isapi"]) == 0
    out = capsys.readouterr().out
    assert "adapter contract" in out
    assert "protocol_id" in out


def test_protocols_show_unknown_is_error(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["protocols", "show", "no-such-protocol"]) == 2
    assert "unknown protocol adapter" in capsys.readouterr().out


def test_protocols_doctor_runs(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["protocols", "doctor"]) == 0
    assert capsys.readouterr().out


# ------------------------------------------------------------------ config family


def test_config_init_validate_show_roundtrip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["config", "init"]) == 0
    assert (tmp_path / "kamkatz.toml").is_file()
    assert main(["config", "validate"]) == 0
    assert "valid" in capsys.readouterr().out
    assert main(["config", "show"]) == 0
    out = capsys.readouterr().out
    assert "outdir = 'kamkatz-out'" in out


def test_config_init_refuses_overwrite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["config", "init"]) == 0
    capsys.readouterr()
    assert main(["config", "init"]) == 2
    assert "already exists" in capsys.readouterr().out
    assert main(["config", "init", "--force"]) == 0


def test_config_validate_rejects_unknown_key(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "kamkatz.toml"
    path.write_text("[kamkatz]\nbogus = 1\n", encoding="utf-8")
    assert main(["config", "validate", str(path)]) == 2
    assert "unknown key" in capsys.readouterr().out


def test_config_validate_rejects_malformed_toml(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "kamkatz.toml"
    path.write_text("this is not toml [", encoding="utf-8")
    assert main(["config", "validate", str(path)]) == 2
    assert "invalid TOML" in capsys.readouterr().out


def test_config_defaults_fill_only_unset_flags(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "kamkatz.toml").write_text(
        '[kamkatz]\noutdir = "from-config"\nprofile = "full"\ncreds = true\nconcurrency = 7\n',
        encoding="utf-8",
    )
    args = build_parser().parse_args(["192.0.2.10"])
    applied = _apply_config_defaults(args, ["192.0.2.10"])
    assert applied.out == "from-config"
    assert applied.profile == "full"
    assert applied.creds is True
    assert applied.concurrency == 7

    explicit = build_parser().parse_args(
        ["192.0.2.10", "-o", "explicit", "--profile", "quick", "--no-creds", "-c", "1"]
    )
    kept = _apply_config_defaults(explicit, ["-o", "explicit", "--profile", "quick", "--no-creds", "-c", "1"])
    assert kept.out == "explicit"
    assert kept.profile == "quick"
    assert kept.creds is False
    assert kept.concurrency == 1


def test_config_defaults_noop_without_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    args = build_parser().parse_args(["192.0.2.10"])
    assert _apply_config_defaults(args, ["192.0.2.10"]).out == "kamkatz-out"


def test_config_module_template_is_valid() -> None:
    import tomllib

    data = tomllib.loads(config_module.config_template())
    assert config_module.validate_config_data(data) == []


def test_config_parsers_build() -> None:
    assert _build_profile_parser().prog == "kamkatz profile"
    assert _build_protocols_parser().prog == "kamkatz protocols"
    assert _build_config_parser().prog == "kamkatz config"


def test_removed_command_families_are_not_registered() -> None:
    """These families were deliberately removed; they must stay unavailable."""
    for name in (
        "plan",
        "scope",
        "export",
        "import",
        "suppress",
        "release",
        "assets",
        "data",
        "evidence",
        "inventory",
        "completion",
        "nse",
        "poc",
        "targets",
        "templates",
    ):
        assert name not in SUBCOMMANDS


def test_removed_command_names_are_treated_as_targets() -> None:
    # They are no longer subcommands; an unrecognized token falls through to
    # the ordinary target parser instead of dispatching to a dead family.
    for name in (
        "plan",
        "scope",
        "export",
        "import",
        "suppress",
        "release",
        "assets",
        "data",
        "evidence",
        "inventory",
        "completion",
        "nse",
        "poc",
        "targets",
        "templates",
    ):
        assert build_parser().parse_args([name]).targets == [name]
