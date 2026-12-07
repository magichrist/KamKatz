"""Tests for vendor coverage reporting (Phase 5b).

Coverage is a measured claim.  These tests check that empty fields stay empty
(``None``, not zero), that registry inputs are normalized, and that malformed
coverage data is rejected instead of silently inflating the matrix.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from types import SimpleNamespace

import pytest

from kamkatz.firmware.coverage import (
    VendorCoverageReport,
    generate_coverage_report,
    load_vendor_profiles,
)


def test_bundled_report_has_one_sorted_row_per_profile() -> None:
    profiles = load_vendor_profiles()
    reports = generate_coverage_report()
    assert [r.profile_id for r in reports] == sorted(p["profile_id"] for p in profiles)
    assert len(reports) == len(profiles)


def test_report_rows_are_vendor_coverage_reports() -> None:
    reports = generate_coverage_report()
    assert all(isinstance(report, VendorCoverageReport) for report in reports)


def test_unmeasured_profiles_claim_nothing() -> None:
    reports = {report.profile_id: report for report in generate_coverage_report()}
    axis = reports["axis"]
    assert axis.tested_models == ()
    assert axis.tested_firmware == ()
    assert axis.precision is None
    assert axis.recall is None
    assert axis.last_verified is None
    assert axis.known_limitations


def test_whitelabel_caveat_is_reported_as_a_limitation() -> None:
    reports = {report.profile_id: report for report in generate_coverage_report()}
    whitelabel = reports["xiongmai_whitelabel"]
    assert any("not sufficient to classify" in limitation for limitation in whitelabel.known_limitations)
    assert whitelabel.precision is None


def test_mapping_registry_parses_measured_coverage() -> None:
    registry = {
        "demo": {
            "profile_id": "demo",
            "coverage": {
                "tested_models": ["M1", "M2"],
                "tested_firmware": ["1.0"],
                "known_limitations": ["only lab units"],
                "last_verified": "2025-06-01",
                "precision": 0.9,
                "recall": "0.75",
            },
        }
    }
    [report] = generate_coverage_report(registry)
    assert report.tested_models == ("M1", "M2")
    assert report.tested_firmware == ("1.0",)
    assert report.known_limitations == ("only lab units",)
    assert report.last_verified == "2025-06-01"
    assert report.precision == pytest.approx(0.9)
    assert report.recall == pytest.approx(0.75)


def test_registry_with_profiles_attribute() -> None:
    registry = SimpleNamespace(
        profiles={"demo": {"profile_id": "demo", "tested_models": ["M1"]}}
    )
    [report] = generate_coverage_report(registry)
    assert report.profile_id == "demo"
    assert report.tested_models == ("M1",)


def test_registry_object_with_all_profiles_method() -> None:
    class Registry:
        def all_profiles(self) -> list[dict]:
            return [{"profile_id": "b"}, {"profile_id": "a"}]

    assert [r.profile_id for r in generate_coverage_report(Registry())] == ["a", "b"]


def test_single_profile_object_is_accepted() -> None:
    profile = SimpleNamespace(profile_id="solo", precision=0.5)
    [report] = generate_coverage_report(profile)
    assert report.profile_id == "solo"
    assert report.precision == 0.5


@dataclass
class _Profile:
    profile_id: str
    coverage: dict = field(default_factory=dict)
    relationships: dict = field(default_factory=dict)


def test_dataclass_profile_is_normalized() -> None:
    profile = _Profile(
        profile_id="dc",
        coverage={"tested_firmware": ["2.0"], "precision": 0.8},
        relationships={"caveats": ["lab only"]},
    )
    [report] = generate_coverage_report([profile])
    assert report.tested_firmware == ("2.0",)
    assert report.precision == 0.8
    assert report.known_limitations == ("lab only",)


def test_caveats_merge_into_limitations_without_duplicates() -> None:
    profile = {
        "profile_id": "demo",
        "coverage": {"known_limitations": ["shared", "coverage-only"]},
        "relationships": {"caveats": ["shared", "relationship-only"]},
    }
    [report] = generate_coverage_report([profile])
    assert report.known_limitations == ("shared", "coverage-only", "relationship-only")


def test_string_values_are_normalized_to_tuples() -> None:
    [report] = generate_coverage_report([{"profile_id": "demo", "tested_models": "ModelX"}])
    assert report.tested_models == ("ModelX",)


def test_path_registry_loads_yaml(tmp_path) -> None:
    (tmp_path / "b.yaml").write_text(
        "profile_id: b\ncoverage:\n  tested_models: [MB]\n", encoding="utf-8"
    )
    (tmp_path / "a.yml").write_text("profile_id: a\n", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("ignored", encoding="utf-8")
    reports = generate_coverage_report(tmp_path)
    assert [r.profile_id for r in reports] == ["a", "b"]
    assert reports[1].tested_models == ("MB",)


def test_empty_mapping_registry_yields_no_rows() -> None:
    assert generate_coverage_report({}) == []


def test_duplicate_profile_ids_are_rejected() -> None:
    with pytest.raises(ValueError, match="duplicate vendor profile_id"):
        generate_coverage_report([{"profile_id": "x"}, {"profile_id": "x"}])


@pytest.mark.parametrize("value", [1.5, -0.1, "high", True])
def test_invalid_precision_is_rejected(value: object) -> None:
    with pytest.raises(ValueError):
        generate_coverage_report([{"profile_id": "x", "precision": value}])


def test_missing_profile_id_is_rejected() -> None:
    with pytest.raises(ValueError, match="profile_id"):
        generate_coverage_report([{"kind": "manufacturer"}])


def test_non_mapping_coverage_is_rejected() -> None:
    with pytest.raises(ValueError, match="coverage must be a mapping"):
        generate_coverage_report([{"profile_id": "x", "coverage": ["nope"]}])


def test_unsupported_registry_type_is_rejected() -> None:
    with pytest.raises(TypeError):
        generate_coverage_report(42)


def test_report_as_dict_is_json_friendly() -> None:
    report = VendorCoverageReport(profile_id="x", tested_models=("M",), precision=0.5)
    assert report.as_dict() == {
        "profile_id": "x",
        "tested_models": ["M"],
        "tested_firmware": [],
        "known_limitations": [],
        "last_verified": None,
        "precision": 0.5,
        "recall": None,
    }


def test_missing_vendor_path_raises() -> None:
    with pytest.raises(FileNotFoundError):
        generate_coverage_report("/nonexistent/vendor-profiles")


# ------------------------------------------------------------------------- CLI
def test_vendors_cli_list_and_coverage(capsys) -> None:
    from kamkatz.cli import main

    assert main(["vendors", "list"]) == 0
    listed = capsys.readouterr().out
    assert "vendor profiles" in listed

    assert main(["vendors", "coverage"]) == 0
    coverage = capsys.readouterr().out
    assert "vendor coverage rows" in coverage
    assert "unmeasured" in coverage


def test_vendors_cli_requires_a_subcommand(capsys) -> None:
    from kamkatz.cli import main

    assert main(["vendors"]) == 2
    output = capsys.readouterr().out
    assert "subcommand required" in output
    assert "coverage" in output


def test_legacy_vendors_flag_still_lists_the_fingerprint_database(capsys) -> None:
    from kamkatz.cli import main

    assert main(["--vendors"]) == 0
    assert "fingerprint database" in capsys.readouterr().out
