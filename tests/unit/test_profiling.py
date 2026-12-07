"""Unit tests for resource profiling.

Code behavior only: samples are injected deterministically where possible; the
few real samples only assert invariants that hold on any machine.
"""

from __future__ import annotations

import asyncio
import json

import pytest

from kamkatz.app.profiling import ResourceProfiler, ResourceSample, profile_scan


def _sample(ts: float, rss: int, fds: int, tasks: int, cpu: float) -> ResourceSample:
    return ResourceSample(
        timestamp=ts, rss_bytes=rss, open_fds=fds, task_count=tasks, cpu_time=cpu
    )


def test_sample_records_process_resources() -> None:
    profiler = ResourceProfiler()
    sample = profiler.sample()
    assert sample.rss_bytes >= 0
    assert sample.open_fds >= -1          # -1 only when the count is unavailable
    assert sample.task_count >= 0        # 0 outside asyncio
    assert sample.cpu_time >= 0.0
    assert profiler.samples == [sample]


async def test_sample_inside_loop_counts_tasks() -> None:
    profiler = ResourceProfiler()
    sample = profiler.sample()
    assert sample.task_count >= 1        # at least the current task


def test_report_is_zeroed_without_samples() -> None:
    report = ResourceProfiler().report()
    assert report["sample_count"] == 0
    assert report["rss_peak_bytes"] == 0
    assert report["cpu_seconds"] == 0.0


def test_report_computes_peak_and_mean() -> None:
    profiler = ResourceProfiler()
    profiler.samples = [
        _sample(10.0, 100, 4, 1, 0.5),
        _sample(12.0, 300, 8, 3, 1.0),
        _sample(14.0, 200, 6, 2, 1.5),
    ]
    report = profiler.report()
    assert report["sample_count"] == 3
    assert report["duration_seconds"] == 4.0
    assert report["rss_peak_bytes"] == 300
    assert report["rss_mean_bytes"] == 200.0
    assert report["open_fds_peak"] == 8
    assert report["open_fds_mean"] == 6.0
    assert report["task_count_peak"] == 3
    assert report["cpu_seconds"] == 1.0


def test_report_ignores_unavailable_fd_counts() -> None:
    profiler = ResourceProfiler()
    profiler.samples = [
        _sample(1.0, 10, -1, 1, 0.0),
        _sample(2.0, 20, 5, 1, 0.1),
    ]
    report = profiler.report()
    assert report["open_fds_peak"] == 5
    assert report["open_fds_mean"] == 5.0


def test_profile_json_roundtrip(tmp_path) -> None:
    profiler = ResourceProfiler()
    profiler.samples = [_sample(1.0, 10, 5, 1, 0.1), _sample(2.0, 20, 6, 2, 0.2)]
    out = profiler.write(tmp_path / "nested" / "profile.json")
    payload = json.loads(out.read_text())
    assert payload["kind"] == "resource-profile"
    assert payload["report"]["sample_count"] == 2
    assert len(payload["samples"]) == 2
    assert payload["samples"][0]["rss_bytes"] == 10
    assert json.loads(profiler.to_json()) == payload


def test_sample_to_dict_is_rounded() -> None:
    row = _sample(1.23456789, 10, 5, 1, 0.123456).to_dict()
    assert row == {
        "timestamp": 1.2346,
        "rss_bytes": 10,
        "open_fds": 5,
        "task_count": 1,
        "cpu_time": 0.1235,
    }


async def test_profile_scan_records_and_writes(tmp_path) -> None:
    out = tmp_path / "profile.json"
    async with profile_scan(out, interval=0.01) as profiler:
        await asyncio.sleep(0.05)
    assert out.is_file()
    payload = json.loads(out.read_text())
    assert payload["report"]["sample_count"] >= 2
    assert profiler.report()["sample_count"] == payload["report"]["sample_count"]


async def test_profile_scan_writes_on_failure(tmp_path) -> None:
    out = tmp_path / "profile.json"
    with pytest.raises(RuntimeError):
        async with profile_scan(out, interval=0.01):
            raise RuntimeError("scan blew up")
    assert out.is_file()
    assert json.loads(out.read_text())["report"]["sample_count"] >= 2


async def test_profile_scan_without_output_path() -> None:
    async with profile_scan(interval=0.01) as profiler:
        await asyncio.sleep(0.02)
    assert profiler.samples


async def test_profile_scan_rejects_bad_interval() -> None:
    with pytest.raises(ValueError):
        async with profile_scan(interval=0):
            pass


# ------------------------------------------------------------------ CLI wiring
def test_scan_parser_accepts_profile_resources() -> None:
    from kamkatz.cli import build_parser

    args = build_parser().parse_args(["--profile-resources", "127.0.0.1"])
    assert args.profile_resources is True
    assert build_parser().parse_args(["127.0.0.1"]).profile_resources is False


def test_cmd_scan_writes_resource_profile(monkeypatch, tmp_path) -> None:
    """--profile-resources writes resource-profile.json next to the run record."""
    from rich.console import Console

    from kamkatz import cli
    from kamkatz.core.models import ScanResult

    class FakeAssessment:
        def __init__(self, *args, **kwargs) -> None:
            pass

        async def run(self, hosts):
            assert hosts  # targets were resolved
            return ScanResult(stats={"by_severity": {}})

    class FakeReport:
        def write_all(self, result, outdir, formats):
            return []

    monkeypatch.setattr(cli, "AssessmentService", FakeAssessment)
    monkeypatch.setattr(cli, "ReportService", FakeReport)
    args = cli.build_parser().parse_args(
        ["--profile-resources", "--no-banner", "127.0.0.1", "-o", str(tmp_path)]
    )
    code = cli.cmd_scan(Console(), args)
    profile = tmp_path / "resource-profile.json"
    assert code == 0
    assert profile.is_file()
    payload = json.loads(profile.read_text())
    assert payload["kind"] == "resource-profile"
    assert payload["report"]["sample_count"] >= 2
