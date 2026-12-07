"""Tests for the measured coverage matrix (kamkatz.app.coverage).

Coverage is a measured claim: rows without measurements stay empty and carry an
explicit status, the physical lab is reported blocked, and the summary never
implies complete coverage.
"""

from __future__ import annotations

import json

from kamkatz.app.coverage import (
    PHYSICAL_LAB,
    STATUS_MEASURED,
    STATUS_SIMULATED,
    STATUS_UNMEASURED,
    CoverageMatrix,
    build_coverage_matrix,
    coverage_summary,
    render_coverage_matrix,
)
from kamkatz.fingerprint.vendor import bundled_registry
from kamkatz.firmware.coverage import load_vendor_profiles


def test_physical_lab_is_blocked_in_data() -> None:
    assert PHYSICAL_LAB == {
        "status": "blocked",
        "reason": "requires operator-owned cameras and an isolated lab",
    }


def test_matrix_has_one_sorted_row_per_profile() -> None:
    rows = build_coverage_matrix()
    assert [row.vendor_id for row in rows] == sorted(p["profile_id"] for p in load_vendor_profiles())
    assert all(row.profile_created for row in rows)
    assert all(isinstance(row, CoverageMatrix) for row in rows)


def test_unmeasured_profiles_keep_empty_coverage() -> None:
    rows = {row.vendor_id: row for row in build_coverage_matrix()}
    axis = rows["axis"]
    assert axis.tested_models == ()
    assert axis.tested_firmware == ()
    assert axis.last_verified is None
    assert axis.status in (STATUS_SIMULATED, STATUS_UNMEASURED)


def test_profiles_get_protocol_and_device_fixtures() -> None:
    rows = {row.vendor_id: row for row in build_coverage_matrix()}
    hikvision = rows["hikvision"]
    assert hikvision.protocol_fixture is not None
    for simulator in ("onvif_sim", "rtsp_sim", "isapi_sim"):
        assert simulator in hikvision.protocol_fixture
    assert hikvision.device_fixture == "hikvision"
    assert hikvision.status == STATUS_SIMULATED


def test_measured_coverage_wins_over_simulation() -> None:
    registry = {
        "demo": {
            "profile_id": "demo",
            "coverage": {
                "tested_models": ["M1", "M2"],
                "tested_firmware": ["1.0"],
                "last_verified": "2025-06-01",
            },
        }
    }
    [row] = build_coverage_matrix(registry)
    assert row.status == STATUS_MEASURED
    assert row.tested_models == ("M1", "M2")
    assert row.tested_firmware == ("1.0",)
    assert row.last_verified == "2025-06-01"


def test_profile_without_fixtures_is_unmeasured() -> None:
    [row] = build_coverage_matrix({"profile_id": "no-fixture-vendor"})
    assert row.status == STATUS_UNMEASURED
    assert row.protocol_fixture is None
    assert row.device_fixture is None


def test_single_profile_registry_keeps_protocols() -> None:
    profile = bundled_registry().get("hikvision")
    assert profile is not None
    [row] = build_coverage_matrix([profile])
    assert row.vendor_id == "hikvision"
    assert row.protocol_fixture is not None


def test_render_matrix() -> None:
    rows = build_coverage_matrix()
    table = render_coverage_matrix(rows)
    lines = table.splitlines()
    assert lines[0].startswith("vendor")
    assert "status" in lines[0]
    assert any(line.startswith("hikvision") for line in lines)
    assert render_coverage_matrix([]) == "no vendor profiles"


def test_summary_counts_measured_combinations_only() -> None:
    rows = build_coverage_matrix()
    summary = coverage_summary(rows)
    assert summary["total"] == len(rows)
    assert summary["measured"] + summary["simulated"] + summary["unmeasured"] == summary["total"]
    assert summary["physical_lab"]["status"] == "blocked"
    assert summary["coverage_claim"].startswith("partial")
    assert "complete" in summary["coverage_claim"]


def test_summary_of_empty_matrix() -> None:
    summary = coverage_summary([])
    assert summary["total"] == 0
    assert summary["measured"] == 0
    assert summary["physical_lab"]["status"] == "blocked"


def test_matrix_row_serializes_to_json_friendly_dict() -> None:
    row = CoverageMatrix(
        vendor_id="demo",
        profile_created=True,
        protocol_fixture="onvif_sim",
        device_fixture=None,
        tested_models=("M1",),
        tested_firmware=("1.0",),
        known_limitations=("none measured",),
        last_verified="2025-06-01",
        status=STATUS_MEASURED,
    )
    data = row.to_dict()
    assert data["tested_models"] == ["M1"]
    assert data["tested_firmware"] == ["1.0"]
    assert data["protocol_fixture"] == "onvif_sim"
    assert json.dumps(data)


def test_cli_coverage_matrix(capsys, monkeypatch) -> None:
    from kamkatz.cli import main

    monkeypatch.setenv("COLUMNS", "2000")
    assert main(["vendors", "coverage", "--matrix"]) == 0
    output = capsys.readouterr().out
    assert "vendor" in output
    assert "hikvision" in output
    assert "physical lab: blocked" in output


def test_cli_coverage_matrix_json(capsys, monkeypatch) -> None:
    from kamkatz.cli import main

    monkeypatch.setenv("COLUMNS", "2000")
    assert main(["vendors", "coverage", "--matrix", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["physical_lab"]["status"] == "blocked"
    assert payload["summary"]["total"] == len(payload["rows"])


def test_cli_plain_coverage_is_unchanged(capsys) -> None:
    from kamkatz.cli import main

    assert main(["vendors", "coverage"]) == 0
    output = capsys.readouterr().out
    assert "vendor coverage rows" in output
    assert "unmeasured" in output
