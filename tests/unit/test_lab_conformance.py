"""Unit tests for the conformance harness and its offline guarantee."""

from __future__ import annotations

import asyncio
import socket

from kamkatz.recon.lab.conformance import (
    ConformanceCase,
    ConformanceStatus,
    run_conformance,
)
from kamkatz.recon.lab.device_matrix import ProtocolFamily
from tests.protocol_simulators.conformance_suite import conformance_cases


def _case(capability: str, check, family: ProtocolFamily = ProtocolFamily.ONVIF) -> ConformanceCase:
    return ConformanceCase(capability, family, f"check {capability}", check)


async def test_harness_reports_pass_fail_and_error_per_capability() -> None:
    def ok() -> bool:
        return True

    def fail() -> bool:
        return False

    def boom() -> bool:
        raise RuntimeError("simulated transport failure")

    async def async_ok() -> None:
        return None

    report = await run_conformance(
        [_case("pass", ok), _case("fail", fail), _case("error", boom), _case("async", async_ok)]
    )
    statuses = {result.capability: result.status for result in report.results}
    assert statuses == {
        "pass": ConformanceStatus.PASS,
        "fail": ConformanceStatus.FAIL,
        "error": ConformanceStatus.ERROR,
        "async": ConformanceStatus.PASS,
    }
    assert report.ok is False
    assert [result.capability for result in report.failures] == ["fail", "error"]
    error = next(result for result in report.results if result.capability == "error")
    assert "RuntimeError" in error.detail
    assert "simulated transport failure" in error.detail


async def test_harness_keeps_running_after_a_failure() -> None:
    seen: list[str] = []

    def fail() -> bool:
        seen.append("fail")
        return False

    def ok() -> bool:
        seen.append("ok")
        return True

    report = await run_conformance([_case("a", fail), _case("b", ok)])
    assert seen == ["fail", "ok"]
    assert len(report.results) == 2


async def test_capability_status_keeps_the_worst_outcome() -> None:
    def fail() -> bool:
        return False

    def boom() -> bool:
        raise ValueError("boom")

    report = await run_conformance(
        [
            _case("shared", lambda: True),
            _case("shared", fail),
            _case("other", lambda: True),
            _case("other", boom),
        ]
    )
    assert report.capability_status() == {"shared": "fail", "other": "error"}


async def test_empty_report_is_not_ok() -> None:
    report = await run_conformance([])
    assert report.results == []
    assert report.ok is False
    assert report.to_dict()["total"] == 0


async def test_report_groups_by_family_and_is_deterministic() -> None:
    report = await run_conformance(
        [
            _case("onvif.a", lambda: True, ProtocolFamily.ONVIF),
            _case("rtsp.a", lambda: True, ProtocolFamily.RTSP),
        ]
    )
    grouped = report.by_family()
    assert sorted(grouped) == ["onvif", "rtsp"]
    assert report.to_dict() == report.to_dict()


async def test_conformance_suite_needs_no_network(monkeypatch) -> None:
    def refuse(*_args, **_kwargs):
        raise AssertionError("network access attempted by the conformance suite")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(asyncio, "open_connection", refuse)
    report = await run_conformance(conformance_cases())
    assert report.ok, report.failures
