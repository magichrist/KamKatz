"""Capability-matrix validation: declarations must match the implementation.

Pure declaration checks over adapter classes; no device is contacted.
"""

from __future__ import annotations

from kamkatz.recon.adapters.axis import AxisVAPIXAdapter
from kamkatz.recon.adapters.capability_matrix import (
    all_capability_matrices,
    build_capability_matrix,
    validate_all_capability_matrices,
    validate_capability_matrix,
)


def test_every_registered_adapter_has_a_consistent_matrix() -> None:
    reports = all_capability_matrices()
    assert len(reports) == 11
    assert validate_all_capability_matrices() == {}
    for protocol_id, report in reports.items():
        assert report.ok, (protocol_id, report.mismatches)


def test_matrix_records_each_operation_once_with_its_posture() -> None:
    report = build_capability_matrix(AxisVAPIXAdapter)
    names = [entry.name for entry in report.entries]
    assert len(names) == len(set(names))
    by_name = {entry.name: entry for entry in report.entries}
    # A read-only operation is callable but no intrusive one is by default.
    assert by_name["get-device-info"].enabled_default is True
    assert by_name["get-device-info"].state_changing is False
    assert by_name["ptz-move"].state_changing is True
    assert by_name["ptz-move"].enabled_default is False
    assert by_name["ptz-move"].enabled_intrusive is True
    # An explicit refusal is refused even in the intrusive posture.
    assert by_name["reboot-device"].unsupported is True
    assert by_name["reboot-device"].enabled_intrusive is False


def test_validator_flags_duplicate_operations() -> None:
    class DuplicateSafe(AxisVAPIXAdapter):
        protocol_id = "duplicate_safe"

        @classmethod
        def safe_read_only_operations(cls) -> list[str]:
            return ["get-device-info", "get-device-info"]

    mismatches = validate_capability_matrix(DuplicateSafe)
    assert any("duplicate operation" in mismatch for mismatch in mismatches)


def test_validator_flags_declared_operations_that_drift_from_endpoints() -> None:
    class DriftedSafe(AxisVAPIXAdapter):
        protocol_id = "drifted_safe"

        @classmethod
        def safe_read_only_operations(cls) -> list[str]:
            return ["get-device-info"]  # the other two documented endpoints are missing

    mismatches = validate_capability_matrix(DriftedSafe)
    assert any("do not match documented endpoints" in mismatch for mismatch in mismatches)


def test_validator_flags_authenticated_operation_that_runs_anonymously() -> None:
    class AnonymousAuth(AxisVAPIXAdapter):
        protocol_id = "anonymous_auth"

        @classmethod
        def authenticated_operations(cls) -> list[str]:
            # Also declared safe, so it is enabled without the auth posture.
            return ["get-device-info"]

    mismatches = validate_capability_matrix(AnonymousAuth)
    assert any("without the authenticated posture" in mismatch for mismatch in mismatches)
