"""Unit tests for tool diagnostics.

Code behavior only: module probes are real (the runtime deps must be
importable), binary probes are simulated with monkeypatch so nothing is
executed and the result does not depend on the machine.
"""

from __future__ import annotations

import json

from kamkatz.app.diagnostics import (
    BINARY,
    MODULE,
    ToolDiagnostic,
    diagnose_tools,
    diagnostics_report,
    diagnostics_to_dict,
)

_EXPECTED = {
    "httpx", "yaml", "rich",
    "node", "playwright", "nmap", "binwalk", "emba", "firmae", "ghidra",
    "msfconsole", "tcpdump", "ffprobe",
}


def _no_binaries(monkeypatch) -> None:
    monkeypatch.setattr("kamkatz.app.diagnostics.shutil.which", lambda name: None)


def test_diagnose_covers_every_known_tool() -> None:
    diags = diagnose_tools(probe_versions=False)
    assert {d.name for d in diags} == _EXPECTED
    assert all(d.kind in {MODULE, BINARY} for d in diags)


def test_runtime_modules_are_required_and_found() -> None:
    diags = {d.name: d for d in diagnose_tools(probe_versions=False)}
    for name in ("httpx", "yaml", "rich"):
        assert diags[name].required is True
        assert diags[name].found is True
        assert diags[name].path
        assert diags[name].note == ""


def test_required_tools_come_first() -> None:
    diags = diagnose_tools(probe_versions=False)
    flags = [d.required for d in diags]
    assert flags == sorted(flags, reverse=True)


def test_missing_binary_reports_hint(monkeypatch) -> None:
    _no_binaries(monkeypatch)
    diags = {d.name: d for d in diagnose_tools(probe_versions=False)}
    for name in ("nmap", "playwright", "ffprobe"):
        diag = diags[name]
        assert diag.found is False
        assert diag.path == ""
        assert diag.required is False
        assert diag.note                       # a next-step hint, never empty


def test_found_binary_reports_path(monkeypatch) -> None:
    monkeypatch.setattr(
        "kamkatz.app.diagnostics.shutil.which", lambda name: f"/usr/bin/{name}"
    )
    diags = {d.name: d for d in diagnose_tools(probe_versions=False)}
    assert diags["nmap"].found is True
    assert diags["nmap"].path == "/usr/bin/nmap"
    assert diags["nmap"].version == ""        # versions were not probed


def test_version_probe_is_bounded(monkeypatch) -> None:
    monkeypatch.setattr(
        "kamkatz.app.diagnostics.shutil.which", lambda name: f"/usr/bin/{name}"
    )

    class _Done:
        returncode = 0
        stdout = "tool 1.2.3\nsecond line\n"
        stderr = ""

    calls: list[list[str]] = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        assert kwargs.get("timeout")
        return _Done()

    monkeypatch.setattr("kamkatz.app.diagnostics.subprocess.run", fake_run)
    diags = {d.name: d for d in diagnose_tools(probe_versions=True)}
    assert diags["nmap"].version == "tool 1.2.3"
    assert ["/usr/bin/nmap", "--version"] in calls
    assert ["/usr/bin/ffprobe", "-version"] in calls
    # tools without a version flag are never executed
    assert not any(argv[0] == "/usr/bin/ghidra" for argv in calls)


def test_probe_failure_degrades_to_empty_version(monkeypatch) -> None:
    monkeypatch.setattr(
        "kamkatz.app.diagnostics.shutil.which", lambda name: f"/usr/bin/{name}"
    )
    monkeypatch.setattr(
        "kamkatz.app.diagnostics.subprocess.run",
        lambda *a, **k: (_ for _ in ()).throw(OSError("boom")),
    )
    diags = {d.name: d for d in diagnose_tools(probe_versions=True)}
    assert diags["nmap"].found is True
    assert diags["nmap"].version == ""


def _diag(name: str, found: bool, required: bool = False) -> ToolDiagnostic:
    return ToolDiagnostic(
        name=name,
        kind=MODULE if required else BINARY,
        found=found,
        required=required,
        note="" if found else "install it",
    )


def test_report_marks_missing_required_and_hints_next_step() -> None:
    rows = [_diag("httpx", False, required=True), _diag("nmap", True)]
    report = diagnostics_report(rows)
    assert "[MISSING]" in report
    assert "[ok]" in report
    assert "next step" in report
    assert "httpx" in report


def test_report_all_present_has_no_next_step() -> None:
    report = diagnostics_report([_diag("httpx", True, required=True), _diag("nmap", False)])
    assert "[MISSING]" not in report
    assert "next step" not in report


def test_diagnostic_to_dict_is_json_serializable() -> None:
    diag = ToolDiagnostic(
        name="nmap", kind=BINARY, found=True, version="7.95", path="/usr/bin/nmap"
    )
    payload = diag.to_dict()
    assert payload["name"] == "nmap"
    assert json.loads(json.dumps(payload)) == payload


def test_diagnostics_payload_has_summary(monkeypatch) -> None:
    _no_binaries(monkeypatch)
    payload = diagnostics_to_dict(diagnose_tools(probe_versions=False))
    assert len(payload["tools"]) == len(_EXPECTED)
    assert payload["summary"]["required_missing"] == 0
    assert payload["summary"]["optional_missing"] >= 1
    assert json.loads(json.dumps(payload)) == payload


# ------------------------------------------------------------------ CLI
def _fake_diags(required_found: bool = True) -> list[ToolDiagnostic]:
    return [
        ToolDiagnostic(
            "httpx", MODULE, required_found, required=True,
            note="" if required_found else "pip install -e .",
        ),
        ToolDiagnostic("nmap", BINARY, False, note="install nmap"),
    ]


def test_doctor_command_prints_platform_and_tools(monkeypatch, capsys) -> None:
    from kamkatz import cli

    monkeypatch.setattr(
        "kamkatz.app.diagnostics.diagnose_tools", lambda **kwargs: _fake_diags()
    )
    assert cli.main(["doctor"]) == 0
    out = capsys.readouterr().out
    assert "platform" in out
    assert "platform matrix" in out
    assert "httpx" in out
    assert "nmap" in out


def test_doctor_command_exits_nonzero_when_required_missing(monkeypatch, capsys) -> None:
    from kamkatz import cli

    monkeypatch.setattr(
        "kamkatz.app.diagnostics.diagnose_tools", lambda **kwargs: _fake_diags(False)
    )
    assert cli.main(["doctor"]) == 1
    assert "[MISSING]" in capsys.readouterr().out


def test_doctor_json_output(monkeypatch, capsys) -> None:
    from kamkatz import cli

    monkeypatch.setattr(
        "kamkatz.app.diagnostics.diagnose_tools", lambda **kwargs: _fake_diags()
    )
    assert cli.main(["doctor", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert set(payload) >= {"platform", "support", "warnings", "tools", "summary"}
    assert payload["platform"]["os"]
    assert payload["summary"]["required_found"] == 1
