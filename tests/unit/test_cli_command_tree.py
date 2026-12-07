"""Command-tree wiring for the KAMKATZ 2.0 CLI families.

Every family is registered in ``SUBCOMMANDS`` (so a family name can never be
swallowed as a scan target), every family ``--help`` prints its own usage, and
dispatch reaches the subsystem handler that owns the sub-command.  No sockets
are opened: handlers are replaced with recorders.
"""

from __future__ import annotations

import pytest

from kamkatz.cli import (
    SUBCOMMANDS,
    _build_camera_parser,
    _build_capture_parser,
    main,
)

#: Families added by the KAMKATZ 2.0 integration.
FAMILIES = (
    "camera",
    "capture",
    "traffic",
    "replay",
    "playback",
    "assets",
    "scope",
    "targets",
    "plan",
    "vuln",
)

#: Families that existed before the integration and must keep working.
EXISTING_FAMILIES = (
    "scan", "assess", "discover", "inspect", "inventory", "profile", "checks",
    "protocols", "vendors", "firmware", "msf", "integrations", "templates", "nse",
    "poc", "report", "evidence", "suppress", "export", "import", "doctor", "data",
    "release", "completion", "version", "config",
)


def test_every_new_family_is_a_subcommand() -> None:
    for name in FAMILIES:
        assert name in SUBCOMMANDS


def test_existing_families_are_still_subcommands() -> None:
    for name in EXISTING_FAMILIES:
        assert name in SUBCOMMANDS


@pytest.mark.parametrize("family", FAMILIES)
def test_family_help_shows_its_own_usage(family: str, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main([family, "--help"])
    assert excinfo.value.code == 0
    assert f"usage: kamkatz {family}" in capsys.readouterr().out


@pytest.mark.parametrize("family", [name for name in FAMILIES if name != "plan"])
def test_family_name_is_never_treated_as_a_target(
    family: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    from kamkatz import cli as cli_module

    def _scanned_as_target(*_args, **_kwargs):
        pytest.fail(f"{family!r} was dispatched to the scan engine as a target")

    monkeypatch.setattr(cli_module, "cmd_scan", _scanned_as_target)
    try:
        code = main([family])
    except SystemExit as exc:  # playback requires its file argument
        code = exc.code
    assert code != 0


def test_capture_media_subcommand_exists() -> None:
    args = _build_capture_parser().parse_args(
        ["capture", "media", "capture.pcapng", "--stream", "stream-1", "--json"]
    )
    assert args.capture_handler == "media"
    assert args.capture == "capture.pcapng"
    assert args.stream == "stream-1"
    assert args.as_json is True


def test_camera_parser_composes_media_and_hardware() -> None:
    parser = _build_camera_parser()
    assert parser.parse_args(["streams", "asset-1"]).media_command == "streams"
    assert parser.parse_args(["view", "asset-1"]).media_command == "view"
    assert parser.parse_args(["capabilities", "asset-1"]).hardware_command == "capabilities"
    assert parser.parse_args(["controls", "read", "asset-1"]).hardware_command == "controls-read"
    assert parser.parse_args(["ptz", "status", "asset-1"]).hardware_command == "ptz-status"


def test_capture_dispatches_media_and_regular_commands(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from kamkatz.network.capture import cli as capture_cli
    from kamkatz.network.reconstruction import cli as reconstruction_cli

    calls: list[tuple[str, str | None]] = []
    monkeypatch.setattr(
        capture_cli,
        "cmd_capture",
        lambda _console, args: calls.append(("capture", args.capture_handler)) or 0,
    )
    monkeypatch.setattr(
        reconstruction_cli,
        "cmd_capture_media",
        lambda _console, args: calls.append(("media", args.capture_handler)) or 0,
    )

    assert main(["capture", "media", "capture.pcapng"]) == 0
    assert main(["capture", "list"]) == 0
    assert calls == [("media", "media"), ("capture", "list")]


def test_camera_reaches_both_media_and_hardware(monkeypatch: pytest.MonkeyPatch) -> None:
    from kamkatz.camera.hardware import cli as hardware_cli
    from kamkatz.camera.media import cli as media_cli

    calls: list[tuple[str, str | None]] = []
    monkeypatch.setattr(
        media_cli,
        "cmd_camera_media",
        lambda _console, args: calls.append(("media", args.media_command)) or 0,
    )
    monkeypatch.setattr(
        hardware_cli,
        "cmd_camera_hardware",
        lambda _console, args: calls.append(("hardware", args.hardware_command)) or 0,
    )

    assert main(["camera", "streams", "asset-1"]) == 0
    assert main(["camera", "capabilities", "asset-1"]) == 0
    assert calls == [("media", "streams"), ("hardware", "capabilities")]


def test_traffic_replay_and_playback_dispatch(monkeypatch: pytest.MonkeyPatch) -> None:
    from kamkatz.camera.media import cli as media_cli
    from kamkatz.network.analysis import cli as analysis_cli
    from kamkatz.network.replay import cli as replay_cli

    calls: list[tuple[str, str | None]] = []
    monkeypatch.setattr(
        analysis_cli,
        "cmd_traffic",
        lambda _console, args: calls.append(("traffic", args.traffic_handler)) or 0,
    )
    monkeypatch.setattr(
        replay_cli,
        "cmd_replay",
        lambda _console, args: calls.append(("replay", args.replay_handler)) or 0,
    )
    monkeypatch.setattr(
        media_cli,
        "cmd_playback",
        lambda _console, args: calls.append(("playback", args.file)) or 0,
    )

    assert main(["traffic", "conversations", "capture.pcapng"]) == 0
    assert main(["replay", "inspect", "capture.pcapng"]) == 0
    assert main(["playback", "clip.mkv"]) == 0
    assert calls == [
        ("traffic", "conversations"),
        ("replay", "inspect"),
        ("playback", "clip.mkv"),
    ]
