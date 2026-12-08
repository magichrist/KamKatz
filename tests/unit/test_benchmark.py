"""Unit tests for the deterministic benchmark harness.

Only hardware-independent metrics are asserted.  Wall-clock timings are
informational and are checked only for shape, never for a value.
"""

from __future__ import annotations

import json

from kamkatz.app.benchmark import (
    benchmark_pcap_parsing,
    benchmark_sbom_correlation,
    benchmark_target_expansion,
    benchmark_vendor_fingerprinting,
    build_synthetic_pcap,
    run_benchmarks,
)


def test_synthetic_pcap_is_deterministic() -> None:
    assert build_synthetic_pcap(5) == build_synthetic_pcap(5)
    assert build_synthetic_pcap(5) != build_synthetic_pcap(6)
    assert build_synthetic_pcap(0)


def test_synthetic_pcap_rejects_a_negative_count() -> None:
    import pytest

    with pytest.raises(ValueError):
        build_synthetic_pcap(-1)


def test_pcap_benchmark_reports_parsed_counts_for_each_size() -> None:
    results = benchmark_pcap_parsing((5, 25))
    assert [result.value for result in results] == [5, 25]
    for result in results:
        assert result.metric == "parsed_packets"
        assert result.unit == "packets"
        assert result.inputs["flows"] == 1
        assert result.timing_seconds is None
    # Re-running is deterministic: no timing is recorded by default.
    assert [r.to_dict() for r in results] == [r.to_dict() for r in benchmark_pcap_parsing((5, 25))]


def test_target_expansion_metric_is_deterministic() -> None:
    result = benchmark_target_expansion()
    # /24 and /25 contribute their usable hosts (network/broadcast excluded);
    # the domain entry contributes one host.
    assert result.value == 254 + 126 + 1
    assert result.metric == "expanded_hosts"
    assert result.inputs["entries"]
    assert result.to_dict() == benchmark_target_expansion().to_dict()


def test_vendor_fingerprinting_uses_the_bundled_corpus() -> None:
    result = benchmark_vendor_fingerprinting()
    assert result.inputs["profiles"] >= 1
    assert result.inputs["observations"] >= result.inputs["profiles"]
    assert result.value >= 1
    assert result.value <= result.inputs["profiles"]
    assert result.to_dict() == benchmark_vendor_fingerprinting().to_dict()


def test_sbom_correlation_counts_unique_component_advisory_pairs() -> None:
    result = benchmark_sbom_correlation(component_count=100, advisory_count=7)
    assert result.value == 7
    assert result.inputs["components"] == 100
    assert result.inputs["advisories"] == 7
    assert result.unit == "correlations"
    assert result.timing_seconds is None


def test_run_benchmarks_is_deterministic_and_json_serializable() -> None:
    report = run_benchmarks(pcap_sizes=(3, 8), sbom_components=20, sbom_advisories=4)
    assert report["timing_policy"] == "disabled"
    assert report["environment"]["kamkatz_version"]
    names = [result["name"] for result in report["results"]]
    assert "target_expansion" in names
    assert "vendor_fingerprinting" in names
    assert "pcap_parsing[3]" in names and "pcap_parsing[8]" in names
    assert "sbom_correlation" in names
    assert all(result["timing_seconds"] is None for result in report["results"])
    assert json.loads(json.dumps(report)) == report
    assert report == run_benchmarks(pcap_sizes=(3, 8), sbom_components=20, sbom_advisories=4)


def test_timings_are_optional_and_labelled() -> None:
    result = benchmark_target_expansion(measure_time=True)
    payload = result.to_dict()
    assert payload["timing_kind"] in {"informational-only", "none"}
    if payload["timing_seconds"] is not None:
        assert payload["timing_seconds"] >= 0
        assert payload["timing_kind"] == "informational-only"
