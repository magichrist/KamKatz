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


_REGISTRY_FIELDS = {
    "name", "kind", "found", "version", "path", "required", "note",
    "capability", "platforms", "min_tested_version", "max_tested_version",
    "permissions", "license_note", "health", "access", "version_detection",
}


def test_registry_reports_the_full_field_set_for_a_missing_optional_tool(monkeypatch) -> None:
    _no_binaries(monkeypatch)
    diags = {d.name: d for d in diagnose_tools(probe_versions=False)}
    nmap = diags["nmap"]
    assert nmap.found is False
    assert nmap.required is False
    assert nmap.capability == "unavailable"
    assert nmap.health == "absent"
    assert nmap.version_detection == "unavailable"
    assert nmap.note                      # an honest install hint, never empty
    assert nmap.platforms
    assert nmap.permissions
    assert nmap.license_note
    assert nmap.access in {"read-only", "stateful", "network-active"}
    assert set(nmap.to_dict()) == _REGISTRY_FIELDS


def test_registry_reports_detected_module_with_metadata() -> None:
    diags = {d.name: d for d in diagnose_tools(probe_versions=False)}
    httpx = diags["httpx"]
    assert httpx.found is True
    assert httpx.required is True
    assert httpx.capability == "available"
    assert httpx.health == "present"
    assert httpx.version_detection == "not-probed"
    assert httpx.access == "read-only"
    assert httpx.min_tested_version
    assert httpx.license_note


def test_registry_marks_network_active_tools(monkeypatch) -> None:
    _no_binaries(monkeypatch)
    diags = {d.name: d for d in diagnose_tools(probe_versions=False)}
    for name in ("nmap", "tcpdump", "playwright", "msfconsole"):
        assert diags[name].access == "network-active"
    assert diags["binwalk"].access == "read-only"


def test_registry_detects_a_version_when_probing(monkeypatch) -> None:
    monkeypatch.setattr(
        "kamkatz.app.diagnostics.shutil.which", lambda name: f"/usr/bin/{name}"
    )

    class _Done:
        returncode = 0
        stdout = "nmap version 7.95\n"
        stderr = ""

    monkeypatch.setattr(
        "kamkatz.app.diagnostics.subprocess.run", lambda *a, **k: _Done()
    )
    diags = {d.name: d for d in diagnose_tools(probe_versions=True)}
    assert diags["nmap"].version_detection == "reported"
    assert diags["nmap"].health == "ok"
    assert diags["ghidra"].version_detection == "not-supported"


def test_diagnostic_payload_keeps_registry_fields(monkeypatch) -> None:
    _no_binaries(monkeypatch)
    payload = diagnostics_to_dict(diagnose_tools(probe_versions=False))
    for row in payload["tools"]:
        assert set(row) == _REGISTRY_FIELDS
    assert json.loads(json.dumps(payload)) == payload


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
