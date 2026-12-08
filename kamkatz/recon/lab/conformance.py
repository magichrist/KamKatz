"""Capability conformance harness (blueprint 12 section 1, "Simulator" layer).

A :class:`ConformanceCase` pairs one capability with a check that exercises the
*real* adapter or parser against an in-process simulator.  :func:`run_conformance`
executes every case and reports pass/fail per capability instead of aborting on
the first failure, so one broken capability never hides the others.

The harness is deliberately dumb about where the simulator comes from: the
simulator-backed suite lives in the test tree and hands cases in.  Checks may be
sync or async; a check passes by returning ``None``/``True``, fails by returning
``False``, and errors when it raises.
"""

from __future__ import annotations

import inspect
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from .device_matrix import ProtocolFamily

__all__ = [
    "ConformanceCase",
    "ConformanceReport",
    "ConformanceResult",
    "ConformanceStatus",
    "run_conformance",
]

#: A check returns ``None``/``True`` for pass, ``False`` for fail, or raises.
ConformanceCheck = Callable[[], Any | Awaitable[Any]]


class ConformanceStatus(str, Enum):
    """Outcome of one capability check."""

    PASS = "pass"
    FAIL = "fail"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class ConformanceCase:
    """One capability check against one protocol family."""

    capability: str
    protocol_family: ProtocolFamily
    description: str
    check: ConformanceCheck

    def __post_init__(self) -> None:
        if not self.capability.strip():
            raise ValueError("a conformance case needs a capability name")
        if not callable(self.check):
            raise ValueError("a conformance case needs a callable check")
        if not isinstance(self.protocol_family, ProtocolFamily):
            object.__setattr__(self, "protocol_family", ProtocolFamily(self.protocol_family))


@dataclass(frozen=True, slots=True)
class ConformanceResult:
    """The recorded outcome of one :class:`ConformanceCase`."""

    capability: str
    protocol_family: ProtocolFamily
    description: str
    status: ConformanceStatus
    detail: str = ""

    @property
    def passed(self) -> bool:
        return self.status is ConformanceStatus.PASS

    def to_dict(self) -> dict[str, str]:
        return {
            "capability": self.capability,
            "protocol_family": self.protocol_family.value,
            "description": self.description,
            "status": self.status.value,
            "detail": self.detail,
        }


@dataclass(slots=True)
class ConformanceReport:
    """Every result, plus the pass/fail view per capability."""

    results: list[ConformanceResult] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return bool(self.results) and all(result.passed for result in self.results)

    @property
    def passed(self) -> list[ConformanceResult]:
        return [result for result in self.results if result.status is ConformanceStatus.PASS]

    @property
    def failed(self) -> list[ConformanceResult]:
        return [result for result in self.results if result.status is ConformanceStatus.FAIL]

    @property
    def errored(self) -> list[ConformanceResult]:
        return [result for result in self.results if result.status is ConformanceStatus.ERROR]

    @property
    def failures(self) -> list[ConformanceResult]:
        """Failed and errored results (everything that did not pass)."""
        return [result for result in self.results if not result.passed]

    def capability_status(self) -> dict[str, str]:
        """Capability -> status; a repeated capability keeps its worst status."""
        worst = {
            ConformanceStatus.PASS: 0,
            ConformanceStatus.FAIL: 1,
            ConformanceStatus.ERROR: 2,
        }
        statuses: dict[str, ConformanceStatus] = {}
        for result in self.results:
            current = statuses.get(result.capability)
            if current is None or worst[result.status] > worst[current]:
                statuses[result.capability] = result.status
        return {capability: status.value for capability, status in statuses.items()}

    def by_family(self) -> dict[str, list[ConformanceResult]]:
        grouped: dict[str, list[ConformanceResult]] = {}
        for result in self.results:
            grouped.setdefault(result.protocol_family.value, []).append(result)
        return grouped

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "total": len(self.results),
            "passed": len(self.passed),
            "failed": len(self.failed),
            "errored": len(self.errored),
            "capabilities": self.capability_status(),
            "results": [result.to_dict() for result in self.results],
        }


async def _resolve(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


async def run_conformance(cases: Iterable[ConformanceCase]) -> ConformanceReport:
    """Run every case in order and report pass/fail per capability.

    Never raises for a failing check: exceptions become ``ERROR`` results with
    the exception type and message preserved as evidence.
    """
    report = ConformanceReport()
    for case in cases:
        try:
            outcome = await _resolve(case.check())
        except Exception as exc:
            report.results.append(
                ConformanceResult(
                    capability=case.capability,
                    protocol_family=case.protocol_family,
                    description=case.description,
                    status=ConformanceStatus.ERROR,
                    detail=f"{type(exc).__name__}: {exc}",
                )
            )
            continue
        if outcome is False:
            report.results.append(
                ConformanceResult(
                    capability=case.capability,
                    protocol_family=case.protocol_family,
                    description=case.description,
                    status=ConformanceStatus.FAIL,
                    detail="check returned False",
                )
            )
        else:
            report.results.append(
                ConformanceResult(
                    capability=case.capability,
                    protocol_family=case.protocol_family,
                    description=case.description,
                    status=ConformanceStatus.PASS,
                )
            )
    return report
