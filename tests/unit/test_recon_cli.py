"""Unit tests for the recon CLI commands (discover / inspect / inventory).

Only dry-run paths are exercised so no network activity occurs.
"""

from __future__ import annotations

import io
from argparse import Namespace

from kamkatz.cli import cmd_discover, cmd_inspect, cmd_inventory, main
from kamkatz.recon.planner import Observation


def _console() -> io.StringIO:
    buf = io.StringIO()
    return buf


def _ns(**overrides: object) -> Namespace:
    base = dict(
        targets=["127.0.0.1"], target_file=None, profile="quick", ports=None,
        shallow=False, scope=None, dry_run=True, out="kamkatz-out",
        format="json", label="", operator="", no_banner=True, quiet=True,
        timeout=4.0, connect_timeout=2.0, concurrency=300, rate_delay=0.0,
        retries=0, proxy=None, template_dir=[], exploit=False, command="discover",
        dir=".kamkatz-inventory",
    )
    base.update(overrides)
    return Namespace(**base)


def test_discover_dry_run_validates_and_prints_plan() -> None:
    out = _console()
    from rich.console import Console
    console = Console(file=out)
    rc = cmd_discover(console, _ns(command="discover", dry_run=True))
    assert rc == 0
    text = out.getvalue()
    assert "dry run" in text.lower()
    assert "127.0.0.1" in text


def test_inspect_dry_run() -> None:
    out = _console()
    from rich.console import Console
    console = Console(file=out)
    rc = cmd_inspect(console, _ns(command="inspect", target="127.0.0.1", dry_run=True))
    assert rc == 0
    assert "dry run" in out.getvalue().lower()


def test_inventory_list_dry_run() -> None:
    out = _console()
    from rich.console import Console
    console = Console(file=out)
    rc = cmd_inventory(console, _ns(command="inventory", inventory_command="list",
                                     dry_run=True))
    assert rc == 0
    assert "dry run" in out.getvalue().lower()


def test_inventory_show_dry_run() -> None:
    out = _console()
    from rich.console import Console
    console = Console(file=out)
    rc = cmd_inventory(console, _ns(command="inventory", inventory_command="show",
                                     asset_id="cam-1", dry_run=True))
    assert rc == 0
    assert "dry run" in out.getvalue().lower()


def test_main_dispatches_discover_dry_run() -> None:
    assert main(["discover", "--dry-run", "--no-banner", "--quiet", "127.0.0.1"]) == 0


def test_main_dispatches_inspect_dry_run() -> None:
    assert main(["inspect", "--dry-run", "127.0.0.1"]) == 0


def test_main_dispatches_inventory_dry_run() -> None:
    assert main(["inventory", "list", "--dry-run"]) == 0


def test_observation_is_plain_data() -> None:
    # the recon modules work with plain observation dicts / dataclasses
    obs = Observation(id="o1", source="http", target="10.0.0.1:80", port=80,
                      protocol="http", data={"server": "x"})
    assert obs.id == "o1" and obs.data["server"] == "x"
