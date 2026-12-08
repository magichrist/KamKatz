"""Tool adapters: version detection, argument verification, absent state."""

from __future__ import annotations

import subprocess

from kamkatz.firmware.tool_adapters import (
    BINWALK_SPEC,
    UNBLOW_SPEC,
    ToolState,
    probe_extraction_tools,
    probe_tool,
)


def _run_factory(version: str = "Binwalk v3.1.0\n", help_text: str = "usage: binwalk [-e] [-C dir]"):
    def run(argv, **kwargs):
        if "--version" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout=version, stderr="")
        if "--help" in argv:
            return subprocess.CompletedProcess(argv, 0, stdout=help_text, stderr="")
        return subprocess.CompletedProcess(argv, 2, stdout="", stderr="unexpected")

    return run


def _which_present(name: str) -> str:
    return f"/usr/bin/{name}"


def test_absent_tool_is_a_clear_optional_capability_state() -> None:
    state = probe_tool(BINWALK_SPEC, which=lambda _name: None, run=_run_factory())
    assert state.available is False
    assert state.version == ""
    assert state.capabilities == ()
    assert state.supports("extract") is False
    assert any("not installed" in note for note in state.notes)
    payload = state.to_dict()
    assert payload["available"] is False
    assert payload["version"] == ""


def test_present_tool_reports_detected_version_and_verified_args() -> None:
    state = probe_tool(BINWALK_SPEC, which=_which_present, run=_run_factory())
    assert state.available is True
    assert state.version == "3.1.0"
    assert state.capabilities == ("identify", "extract")
    assert state.unverified == ()
    assert state.supports("extract")


def test_unadvertised_argument_is_unverified_not_faked() -> None:
    state = probe_tool(
        UNBLOW_SPEC,
        which=_which_present,
        run=_run_factory(version="unblob 24.5.2\n", help_text="usage: unblob FILE"),
    )
    assert state.available is True
    assert state.version == "24.5.2"
    assert state.capabilities == ()
    assert state.unverified == ("extract",)
    assert state.supports("extract") is False


def test_unparseable_version_is_empty_with_a_note() -> None:
    state = probe_tool(
        BINWALK_SPEC,
        which=_which_present,
        run=_run_factory(version="binwalk development build\n"),
    )
    assert state.version == ""
    assert any("version could not be determined" in note for note in state.notes)


def test_probe_timeout_never_raises() -> None:
    def run(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, timeout=1)

    state = probe_tool(BINWALK_SPEC, which=_which_present, run=run)
    assert state.available is True
    assert state.version == ""
    assert state.capabilities == ()
    assert state.unverified == ("identify", "extract")


def test_probe_nonzero_exit_is_treated_as_no_answer() -> None:
    def run(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="boom")

    state = probe_tool(BINWALK_SPEC, which=_which_present, run=run)
    assert state.version == ""
    assert any("did not answer" in note for note in state.notes)


def test_probe_extraction_tools_is_order_stable_and_independent() -> None:
    def which(name: str) -> str | None:
        return "/usr/bin/binwalk" if name == "binwalk" else None

    states = probe_extraction_tools(which=which, run=_run_factory())
    assert list(states) == ["binwalk", "unblob"]
    assert states["binwalk"].available is True
    assert states["unblob"].available is False
    assert isinstance(states["unblob"], ToolState)
