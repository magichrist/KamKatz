"""Deterministic benchmark harness for the hot paths named by the test plan.

The architecture plan asks for performance coverage of target expansion, vendor
fingerprinting over the fixture corpus, PCAP parsing at multiple sizes and SBOM
correlation on a large component list.  This module measures *counts* - expanded
hosts, matched hypotheses, parsed packets/flows, emitted correlations - because
those are hardware independent and reproducible.  Wall-clock timings are only
recorded when explicitly requested and are always labelled informational: they
depend on the machine and are never asserted by tests.

Run it with ``python -m kamkatz.app.benchmark`` for a JSON report.
"""

from __future__ import annotations

import json
import platform
import struct
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TypeVar

__all__ = [
    "BenchmarkResult",
    "benchmark_pcap_parsing",
    "benchmark_sbom_correlation",
    "benchmark_target_expansion",
    "benchmark_vendor_fingerprinting",
    "build_synthetic_pcap",
    "run_benchmarks",
]

#: Default authorized entries used by the target-expansion benchmark.
DEFAULT_TARGET_ENTRIES: tuple[str, ...] = (
    "10.0.0.0/24",
    "192.168.0.0/25",
    "example.internal",
)

#: PCAP packet counts exercised by default; small enough to stay fast in CI.
DEFAULT_PCAP_SIZES: tuple[int, ...] = (10, 100, 1000)


@dataclass(frozen=True)
class BenchmarkResult:
    """One benchmark measurement.

    ``value`` is a count (or other hardware-independent metric) in ``unit``.
    ``timing_seconds`` is optional and, when present, is explicitly
    informational only.
    """

    name: str
    metric: str
    value: float
    unit: str
    inputs: dict[str, Any] = field(default_factory=dict)
    timing_seconds: float | None = None
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "metric": self.metric,
            "value": self.value,
            "unit": self.unit,
            "inputs": dict(self.inputs),
            "timing_seconds": (
                None if self.timing_seconds is None else round(self.timing_seconds, 6)
            ),
            "timing_kind": "informational-only" if self.timing_seconds is not None else "none",
            "note": self.note,
        }


_T = TypeVar("_T")


def _timed(action: Callable[[], _T], measure_time: bool) -> tuple[_T, float | None]:
    if not measure_time:
        return action(), None
    started = time.perf_counter()
    value = action()
    return value, time.perf_counter() - started


# --------------------------------------------------------------- target expansion
def _benchmark_scope(entries: tuple[str, ...], *, max_hosts: int) -> Any:
    from ..scope.models import Scope

    return Scope(
        schema_version=1,
        scope_id="benchmark",
        operator="benchmark",
        engagement="benchmark",
        authorized=entries,
        exclusions=(),
        allowed_interfaces=(),
        discovery_methods=(),
        allowed_action_classes=frozenset(),
        allowed_ports=frozenset(),
        allowed_protocols=frozenset(),
        credentials=(),
        external_services=(),
        time_window=None,
        max_hosts=max_hosts,
        max_requests=0,
        rate_limit=0.0,
        concurrency=1,
        max_response_bytes=0,
        max_duration_seconds=0.0,
        approvals=(),
    )


def benchmark_target_expansion(
    entries: tuple[str, ...] = DEFAULT_TARGET_ENTRIES,
    *,
    max_hosts: int = 100_000,
    measure_time: bool = False,
) -> BenchmarkResult:
    """Expand authorized CIDRs/domains and report the host count."""
    from ..scope.enforcement import expand_targets

    scope = _benchmark_scope(entries, max_hosts=max_hosts)
    hosts, timing = _timed(lambda: expand_targets(scope), measure_time)
    return BenchmarkResult(
        name="target_expansion",
        metric="expanded_hosts",
        value=len(hosts),
        unit="hosts",
        inputs={"entries": list(entries), "max_hosts": max_hosts},
        timing_seconds=timing,
        note="pure offline IP/CIDR arithmetic; no DNS or sockets",
    )


# ------------------------------------------------------------ vendor fingerprinting
def benchmark_vendor_fingerprinting(
    *,
    measure_time: bool = False,
) -> BenchmarkResult:
    """Match the bundled fixture corpus (one observation per fingerprint) against profiles."""
    from ..fingerprint.vendor import VendorObservation, bundled_registry

    registry = bundled_registry()
    profiles = registry.all_profiles()
    corpus = [
        VendorObservation(fingerprint.observation_type, fingerprint.pattern)
        for profile in profiles
        for fingerprint in profile.fingerprints
    ]
    hypotheses, timing = _timed(
        lambda: registry.match_fingerprints(corpus), measure_time
    )
    return BenchmarkResult(
        name="vendor_fingerprinting",
        metric="matched_hypotheses",
        value=len(hypotheses),
        unit="hypotheses",
        inputs={"profiles": len(profiles), "observations": len(corpus)},
        timing_seconds=timing,
        note="fixture corpus derived deterministically from bundled vendor profiles",
    )


# ------------------------------------------------------------------------ PCAP parsing
def _ethernet_ipv4_tcp_frame(payload: bytes, *, sequence: int) -> bytes:
    """One Ethernet/IPv4/TCP frame with an RTSP-looking payload."""
    total_length = 20 + 20 + len(payload)
    ip = bytearray(20)
    ip[0] = 0x45  # IPv4, 5-word header
    struct.pack_into(">H", ip, 2, total_length)
    ip[8] = 64  # TTL
    ip[9] = 6  # TCP
    ip[12:16] = bytes((10, 0, 0, 1))
    ip[16:20] = bytes((10, 0, 0, 2))
    tcp = bytearray(20)
    struct.pack_into(">HH", tcp, 0, 40000, 554)
    struct.pack_into(">I", tcp, 4, sequence)
    tcp[12] = 0x50  # 5-word data offset
    ethernet = b"\x02\x00\x00\x00\x00\x02" + b"\x02\x00\x00\x00\x00\x01" + b"\x08\x00"
    return ethernet + bytes(ip) + bytes(tcp) + payload


def build_synthetic_pcap(packet_count: int, *, payload: bytes = b"RTSP/1.0 200 OK\r\n\r\n") -> bytes:
    """Build a deterministic classic PCAP with ``packet_count`` packets in one flow."""
    if packet_count < 0:
        raise ValueError("packet_count must be non-negative")
    # Global header: magic, v2.4, thiszone, sigfigs, snaplen, link type Ethernet.
    chunks = [struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
    for index in range(packet_count):
        frame = _ethernet_ipv4_tcp_frame(payload, sequence=index)
        chunks.append(struct.pack("<IIII", 1_700_000_000 + index, index, len(frame), len(frame)))
        chunks.append(frame)
    return b"".join(chunks)


def benchmark_pcap_parsing(
    sizes: tuple[int, ...] = DEFAULT_PCAP_SIZES,
    *,
    measure_time: bool = False,
) -> list[BenchmarkResult]:
    """Parse synthetic PCAPs of several sizes and report packets and flows."""
    from ..recon.pcap_import import import_pcap

    results: list[BenchmarkResult] = []
    for size in sizes:
        data = build_synthetic_pcap(size)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / f"synthetic-{size}.pcap"
            path.write_bytes(data)

            def _parse(source: Path = path) -> Any:
                return import_pcap(source)

            imported, timing = _timed(_parse, measure_time)
        if imported.error:
            raise RuntimeError(f"pcap benchmark failed at size {size}: {imported.error}")
        results.append(
            BenchmarkResult(
                name=f"pcap_parsing[{size}]",
                metric="parsed_packets",
                value=imported.packet_count,
                unit="packets",
                inputs={"file_size_bytes": len(data), "flows": imported.flow_count},
                timing_seconds=timing,
                note="synthetic single-flow RTSP capture; file import only",
            )
        )
    return results


# ------------------------------------------------------------------- SBOM correlation
def benchmark_sbom_correlation(
    *,
    component_count: int = 500,
    advisory_count: int = 50,
    measure_time: bool = False,
) -> BenchmarkResult:
    """Correlate a large SBOM component list against a set of advisories."""
    from ..firmware.component_vuln import correlate_components
    from ..firmware.sbom import SBOMComponent
    from ..vuln.matching import AdvisorySpec, ComponentSpec

    if advisory_count < 1:
        raise ValueError("advisory_count must be positive")
    components = [
        SBOMComponent(
            name=f"lib{index % advisory_count}",
            version="1.0.0",
            evidence_path=f"/usr/lib/lib{index}.so",
            detection_method="fixture",
            version_confidence="exact",
        )
        for index in range(component_count)
    ]
    advisories = [
        AdvisorySpec(
            advisory_id=f"ADV-{index:04d}",
            cve=f"CVE-2024-{index:05d}",
            components=(ComponentSpec(name=f"lib{index}", version="1.0.0"),),
        )
        for index in range(advisory_count)
    ]
    report, timing = _timed(
        lambda: correlate_components(components, advisories), measure_time
    )
    return BenchmarkResult(
        name="sbom_correlation",
        metric="correlations",
        value=len(report.correlations),
        unit="correlations",
        inputs={
            "components": component_count,
            "advisories": advisory_count,
            "uncertain": len(report.uncertain),
        },
        timing_seconds=timing,
        note="exact-version components only; version-bearing evidence required",
    )


# ------------------------------------------------------------------------ full run
def _environment() -> dict[str, Any]:
    from .. import __version__

    return {
        "kamkatz_version": __version__,
        "python": platform.python_version(),
        "platform": f"{platform.system()} {platform.release()}",
        "machine": platform.machine(),
        "processor": platform.processor(),
    }


def run_benchmarks(
    *,
    pcap_sizes: tuple[int, ...] = DEFAULT_PCAP_SIZES,
    sbom_components: int = 500,
    sbom_advisories: int = 50,
    measure_time: bool = False,
) -> dict[str, Any]:
    """Run every benchmark and return a JSON-serializable report."""
    results = [
        benchmark_target_expansion(measure_time=measure_time),
        benchmark_vendor_fingerprinting(measure_time=measure_time),
        *benchmark_pcap_parsing(pcap_sizes, measure_time=measure_time),
        benchmark_sbom_correlation(
            component_count=sbom_components,
            advisory_count=sbom_advisories,
            measure_time=measure_time,
        ),
    ]
    return {
        "kind": "kamkatz-benchmark",
        "environment": _environment(),
        "timing_policy": "informational-only" if measure_time else "disabled",
        "results": [result.to_dict() for result in results],
    }


def _main() -> int:
    print(json.dumps(run_benchmarks(), indent=2))
    return 0


if __name__ == "__main__":  # pragma: no cover - runnable module entry
    raise SystemExit(_main())
