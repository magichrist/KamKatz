"""Conformance lab: the real adapters and parsers against in-process simulators.

The suite is deterministic, offline and covers every claimed protocol family.
"""

from __future__ import annotations

from kamkatz.recon.lab.conformance import run_conformance
from kamkatz.recon.lab.device_matrix import DEVICE_MATRIX, SUPPORTED_PROTOCOL_FAMILIES
from tests.protocol_simulators.conformance_suite import conformance_cases


async def test_conformance_suite_passes() -> None:
    report = await run_conformance(conformance_cases())
    assert report.ok, report.failures


def test_every_supported_family_has_a_conformance_case() -> None:
    families = {case.protocol_family for case in conformance_cases()}
    assert families == set(SUPPORTED_PROTOCOL_FAMILIES)


def test_conformance_cases_are_deterministic() -> None:
    first = [case.capability for case in conformance_cases()]
    second = [case.capability for case in conformance_cases()]
    assert first == second
    assert len(first) == len(set(first))


def test_device_matrix_capabilities_match_conformance_cases() -> None:
    cases_by_family: dict[object, set[str]] = {}
    for case in conformance_cases():
        cases_by_family.setdefault(case.protocol_family, set()).add(case.capability)
    for entry in DEVICE_MATRIX:
        for family in entry.protocols:
            assert set(entry.capabilities_tested) == cases_by_family[family]
            assert entry.tests_passed == len(entry.capabilities_tested)
            assert entry.tests_failed == 0
