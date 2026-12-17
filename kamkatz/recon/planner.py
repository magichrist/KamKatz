"""Adaptive probe planner.

Selects which probes to run against an asset based on what has actually been
observed (capabilities, banners, responses) rather than fixed vendor lists.
Every candidate probe is accounted for: it either runs or is skipped with a
recorded reason. Per-host and global request budgets are enforced, and a set of
stop conditions can halt planning early.

The planner is deliberately pure: it opens no sockets and resolves no names, so
it can be tested deterministically and wired into any execution layer.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ProbeKind(str, Enum):
    """Kinds of probe the planner can schedule."""

    HTTP_GET = "http-get"
    HTTP_HEAD = "http-head"
    RTSP_OPTIONS = "rtsp-options"
    RTSP_DESCRIBE = "rtsp-describe"
    ONVIF_PROBE = "onvif-probe"
    VENDOR_API = "vendor-api"
    BANNER_GRAB = "banner-grab"
    STATIC_RESOURCE = "static-resource"


class SkipReason(str, Enum):
    """Why a candidate probe was not scheduled."""

    NOT_APPLICABLE = "not-applicable"
    MISSING_PREREQUISITE = "missing-prerequisite"
    POLICY_BLOCKED = "policy-blocked"
    BUDGET_EXHAUSTED = "budget-exhausted"
    UNSUPPORTED = "unsupported"
    OPERATOR_DISABLED = "operator-disabled"


#: Stop conditions observed during reconnaissance that should pause planning.
STOP_CONDITIONS = frozenset(
    {
        "service-instability",
        "repeated-timeouts",
        "rate-limit-hints",
        "auth-lockout-hints",
        "scope-mismatch",
        "device-health-warning",
    }
)

#: How costly (in requests) each probe kind is to execute.
_REQUEST_COST: dict[ProbeKind, int] = {
    ProbeKind.HTTP_GET: 1,
    ProbeKind.HTTP_HEAD: 1,
    ProbeKind.RTSP_OPTIONS: 1,
    ProbeKind.RTSP_DESCRIBE: 1,
    ProbeKind.ONVIF_PROBE: 1,
    ProbeKind.VENDOR_API: 1,
    ProbeKind.BANNER_GRAB: 1,
    ProbeKind.STATIC_RESOURCE: 1,
}

#: How informative each probe kind is (0 = none, 1 = very).
_INFO_VALUE: dict[ProbeKind, float] = {
    ProbeKind.HTTP_GET: 0.6,
    ProbeKind.HTTP_HEAD: 0.35,
    ProbeKind.RTSP_OPTIONS: 0.5,
    ProbeKind.RTSP_DESCRIBE: 0.7,
    ProbeKind.ONVIF_PROBE: 0.6,
    ProbeKind.VENDOR_API: 0.5,
    ProbeKind.BANNER_GRAB: 0.4,
    ProbeKind.STATIC_RESOURCE: 0.3,
}

#: How intrusive/impactful each probe kind is (0 = passive, 1 = high impact).
_IMPACT: dict[ProbeKind, float] = {
    ProbeKind.HTTP_GET: 0.1,
    ProbeKind.HTTP_HEAD: 0.05,
    ProbeKind.RTSP_OPTIONS: 0.1,
    ProbeKind.RTSP_DESCRIBE: 0.2,
    ProbeKind.ONVIF_PROBE: 0.1,
    ProbeKind.VENDOR_API: 0.15,
    ProbeKind.BANNER_GRAB: 0.05,
    ProbeKind.STATIC_RESOURCE: 0.05,
}

#: Capability each probe kind requires to be executable.
_PREREQUISITE: dict[ProbeKind, str] = {
    ProbeKind.HTTP_GET: "http-get",
    ProbeKind.HTTP_HEAD: "http-get",
    ProbeKind.RTSP_OPTIONS: "rtsp-options",
    ProbeKind.RTSP_DESCRIBE: "rtsp-describe",
    ProbeKind.ONVIF_PROBE: "onvif-probe",
    ProbeKind.VENDOR_API: "vendor-api",
    ProbeKind.BANNER_GRAB: "tcp-connect",
    ProbeKind.STATIC_RESOURCE: "http-get",
}

#: Stop conditions each probe kind is sensitive to.
_STOP_ON: dict[ProbeKind, list[str]] = {
    ProbeKind.HTTP_GET: ["service-instability", "repeated-timeouts", "rate-limit-hints"],
    ProbeKind.HTTP_HEAD: ["service-instability", "repeated-timeouts", "rate-limit-hints"],
    ProbeKind.RTSP_OPTIONS: ["service-instability", "repeated-timeouts"],
    ProbeKind.RTSP_DESCRIBE: ["service-instability", "repeated-timeouts", "auth-lockout-hints"],
    ProbeKind.ONVIF_PROBE: ["service-instability", "repeated-timeouts"],
    ProbeKind.VENDOR_API: ["service-instability", "auth-lockout-hints"],
    ProbeKind.BANNER_GRAB: ["service-instability", "repeated-timeouts"],
    ProbeKind.STATIC_RESOURCE: ["service-instability", "rate-limit-hints"],
}

#: Observation source -> list of (probe kind, protocol) candidates it motivates.
_SOURCE_PROBES: dict[str, list[tuple[ProbeKind, str]]] = {
    "http": [(ProbeKind.HTTP_GET, "http"), (ProbeKind.STATIC_RESOURCE, "http")],
    "https": [(ProbeKind.HTTP_GET, "https"), (ProbeKind.STATIC_RESOURCE, "https")],
    "rtsp": [(ProbeKind.RTSP_OPTIONS, "rtsp"), (ProbeKind.RTSP_DESCRIBE, "rtsp")],
    "onvif": [(ProbeKind.ONVIF_PROBE, "onvif")],
    "banner": [(ProbeKind.BANNER_GRAB, "tcp")],
    "vendor-api": [(ProbeKind.VENDOR_API, "http")],
}

#: Port hints that suggest extra protocol probes even without an observation.
_PORT_PROBES: dict[int, list[tuple[ProbeKind, str]]] = {
    554: [(ProbeKind.RTSP_OPTIONS, "rtsp")],
    8554: [(ProbeKind.RTSP_OPTIONS, "rtsp")],
    3702: [(ProbeKind.ONVIF_PROBE, "onvif")],
}


@dataclass(slots=True)
class Observation:
    """One observation collected from an asset."""

    id: str
    source: str
    target: str
    port: int
    protocol: str
    data: dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)


@dataclass(slots=True)
class Probe:
    """A single planned probe."""

    id: str
    kind: ProbeKind
    target: str
    port: int
    protocol: str
    priority: int
    info_value: float
    impact: float
    estimated_requests: int
    prerequisites: list[str] = field(default_factory=list)
    stop_on: list[str] = field(default_factory=list)
    operator_disabled: bool = False
    unsupported: bool = False


@dataclass(slots=True)
class Budget:
    """Request pacing and volume limits."""

    max_requests_per_host: int
    max_requests_global: int
    rate_per_host: float
    concurrency_per_host: int


@dataclass(slots=True)
class ProbePlan:
    """The result of :meth:`AdaptiveProbePlanner.plan_probes`.

    Every candidate probe is either in :attr:`probes_to_run` or in
    :attr:`skipped_probes` with a recorded :class:`SkipReason`.
    """

    probes_to_run: list[Probe] = field(default_factory=list)
    skipped_probes: list[dict[str, str]] = field(default_factory=list)
    estimated_request_count: int = 0
    estimated_duration: float = 0.0
    stopped: bool = False
    stop_reason: str | None = None


class AdaptiveProbePlanner:
    """Plan probes for one asset from observations, capabilities, budget and policy."""

    def __init__(self) -> None:
        self._source_probes = dict(_SOURCE_PROBES)

    # ------------------------------------------------------------------ entry point
    def plan_probes(
        self,
        asset: Any,
        observations: list[Observation],
        capabilities: list[str],
        budget: Budget,
        policy: Any = None,
        *,
        unsupported_probes: frozenset[str] = frozenset(),
        operator_disabled_probes: frozenset[str] = frozenset(),
    ) -> ProbePlan:
        """Return a :class:`ProbePlan` for ``asset``.

        Candidates are derived from the observations actually collected against
        the asset plus its open ports.  A probe runs only when its prerequisites
        are present in ``capabilities``, the policy allows it, and both the
        per-host and global budgets can cover it.  Candidates are ordered by
        ``high information, low impact`` first.
        """
        host = self._asset_host(asset)
        ports = self._asset_ports(asset)
        capabilities_set = set(capabilities)

        # Normalize observations so callers may pass dicts, :class:`Observation`
        # instances or the canonical :class:`kamkatz.recon.models.Observation`.
        normalized = [self._coerce_observation(o) for o in observations]

        plan = ProbePlan()
        plan.stop_reason = self._detect_stop(normalized, policy, host)
        if plan.stop_reason is not None:
            plan.stopped = True

        remaining_per_host: dict[int, int] = {p: budget.max_requests_per_host for p in ports}
        remaining_global = budget.max_requests_global

        candidates = self._candidates(
            asset,
            normalized,
            capabilities_set,
            host,
            ports,
            unsupported_probes,
            operator_disabled_probes,
        )
        # High information, low impact first; stable tie-break by probe id.
        candidates.sort(key=lambda p: (-p.info_value, p.impact, p.id))

        for probe in candidates:
            skip = self._evaluate_skip(
                probe,
                capabilities_set,
                policy,
                host,
                remaining_per_host,
                remaining_global,
                plan,
            )
            if skip is not None:
                plan.skipped_probes.append({"probe_id": probe.id, "reason": skip})
                continue
            plan.probes_to_run.append(probe)
            cost = probe.estimated_requests
            remaining_per_host[probe.port] = remaining_per_host.get(probe.port, 0) - cost
            remaining_global -= cost

        plan.estimated_request_count = sum(p.estimated_requests for p in plan.probes_to_run)
        plan.estimated_duration = self._estimate_duration(plan, budget)
        return plan

    # ------------------------------------------------------------------ candidates
    def _candidates(
        self,
        asset: Any,
        observations: list[Observation],
        capabilities: set[str],
        host: str,
        ports: list[int],
        unsupported_probes: frozenset[str] = frozenset(),
        operator_disabled_probes: frozenset[str] = frozenset(),
    ) -> list[Probe]:
        candidates: list[Probe] = []
        seen: set[tuple[str, int]] = set()

        for obs in observations:
            if obs.target and obs.target != host and not obs.target.startswith(host + ":"):
                continue
            port = obs.port or (ports[0] if ports else 0)
            for kind, protocol in self._source_probes.get(obs.source, []):
                probe_id = f"{kind.value}:{host}:{port}"
                probe = self._make_probe(
                    obs.id,
                    host,
                    port,
                    protocol,
                    kind,
                    unsupported=probe_id in unsupported_probes,
                    operator_disabled=probe_id in operator_disabled_probes,
                )
                key = (probe.id, probe.port)
                if key in seen:
                    continue
                seen.add(key)
                candidates.append(probe)

        # Cheap banner grabs for open ports that have no observation yet.
        for port in ports:
            probe_id = f"banner-grab:{host}:{port}"
            key = (probe_id, port)
            if key in seen:
                continue
            seen.add(key)
            probe = Probe(
                id=probe_id,
                kind=ProbeKind.BANNER_GRAB,
                target=f"{host}:{port}",
                port=port,
                protocol="tcp",
                priority=5,
                info_value=_INFO_VALUE[ProbeKind.BANNER_GRAB],
                impact=_IMPACT[ProbeKind.BANNER_GRAB],
                estimated_requests=_REQUEST_COST[ProbeKind.BANNER_GRAB],
                prerequisites=[_PREREQUISITE[ProbeKind.BANNER_GRAB]],
                stop_on=list(_STOP_ON[ProbeKind.BANNER_GRAB]),
                unsupported=probe_id in unsupported_probes,
                operator_disabled=probe_id in operator_disabled_probes,
            )
            candidates.append(probe)

        # Port-hinted protocol probes (e.g. 554 suggests RTSP) with no observation.
        for port in ports:
            for kind, protocol in _PORT_PROBES.get(port, []):
                probe_id = f"{kind.value}:{host}:{port}"
                key = (probe_id, port)
                if key in seen:
                    continue
                seen.add(key)
                candidates.append(
                    Probe(
                        id=probe_id,
                        kind=kind,
                        target=f"{host}:{port}",
                        port=port,
                        protocol=protocol,
                        priority=6,
                        info_value=_INFO_VALUE[kind],
                        impact=_IMPACT[kind],
                        estimated_requests=_REQUEST_COST[kind],
                        prerequisites=[_PREREQUISITE[kind]],
                        stop_on=list(_STOP_ON[kind]),
                        unsupported=probe_id in unsupported_probes,
                        operator_disabled=probe_id in operator_disabled_probes,
                    )
                )
        return candidates

    def _make_probe(
        self,
        observation_id: str,
        host: str,
        port: int,
        protocol: str,
        kind: ProbeKind,
        *,
        unsupported: bool = False,
        operator_disabled: bool = False,
    ) -> Probe:
        return Probe(
            id=f"{kind.value}:{host}:{port}",
            kind=kind,
            target=f"{host}:{port}",
            port=port,
            protocol=protocol,
            priority=4,
            info_value=_INFO_VALUE[kind],
            impact=_IMPACT[kind],
            estimated_requests=_REQUEST_COST[kind],
            prerequisites=[_PREREQUISITE[kind]],
            stop_on=list(_STOP_ON[kind]),
            unsupported=unsupported,
            operator_disabled=operator_disabled,
        )

    # ------------------------------------------------------------------ stop conditions
    def _detect_stop(
        self,
        observations: list[Observation],
        policy: Any,
        host: str,
    ) -> str | None:
        """Return the first active stop condition, or ``None`` when planning may continue."""
        failures = [o for o in observations if o.data.get("failed") is True or o.data.get("status") == 0]
        if len(failures) >= 3:
            return "service-instability"

        timeouts = [o for o in observations if o.data.get("timeout") is True]
        if len(timeouts) >= 2:
            return "repeated-timeouts"

        if any(o.data.get("status") == 429 for o in observations):
            return "rate-limit-hints"

        auth_fail = [o for o in observations if o.data.get("status") in (401, 403)]
        if len(auth_fail) >= 3:
            return "auth-lockout-hints"

        if any(o.data.get("health_warning") is True for o in observations):
            return "device-health-warning"

        if policy is not None and host:
            try:
                decision = policy.authorize(host, "safe-read-only")
            except Exception:
                decision = None
            if decision is None or not getattr(decision, "allowed", False):
                return "scope-mismatch"

        return None

    # ------------------------------------------------------------------ skip evaluation
    def _evaluate_skip(
        self,
        probe: Probe,
        capabilities: set[str],
        policy: Any,
        host: str,
        remaining_per_host: dict[int, int],
        remaining_global: int,
        plan: ProbePlan,
    ) -> str | None:
        if probe.unsupported:
            return SkipReason.UNSUPPORTED.value
        if probe.operator_disabled:
            return SkipReason.OPERATOR_DISABLED.value

        missing = [p for p in probe.prerequisites if p not in capabilities]
        if missing:
            return SkipReason.MISSING_PREREQUISITE.value

        if policy is not None and host:
            try:
                decision = policy.authorize(host, "safe-read-only", port=probe.port)
            except Exception:
                decision = None
            if decision is None or not getattr(decision, "allowed", False):
                return SkipReason.POLICY_BLOCKED.value

        if remaining_per_host.get(probe.port, 0) < probe.estimated_requests:
            return SkipReason.BUDGET_EXHAUSTED.value
        if remaining_global < probe.estimated_requests:
            return SkipReason.BUDGET_EXHAUSTED.value

        if plan.stopped:
            return SkipReason.NOT_APPLICABLE.value

        return None

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _estimate_duration(plan: ProbePlan, budget: Budget) -> float:
        rate = max(budget.rate_per_host, 0.001)
        return plan.estimated_request_count / rate

    @staticmethod
    def _asset_host(asset: Any) -> str:
        host = getattr(asset, "host", None) or getattr(asset, "target", None)
        if host is None and isinstance(asset, dict):
            host = asset.get("host") or asset.get("target")
        if isinstance(host, str):
            return host.split(":")[0]
        return str(host) if host else ""

    @staticmethod
    def _coerce_observation(item: Any) -> Observation:
        """Coerce a dict, :class:`Observation`, or canonical models observation."""
        if isinstance(item, Observation):
            return item
        if isinstance(item, dict):
            oid = item.get("id") or item.get("observation_id") or ""
            source = item.get("source", "") or ""
            target = item.get("target") or item.get("destination") or ""
            protocol = item.get("protocol", "") or ""
            data = item.get("data") or item.get("attributes") or {}
            try:
                port = int(item.get("port", 0))
            except (TypeError, ValueError):
                port = 0
            return Observation(
                id=str(oid),
                source=str(source),
                target=str(target),
                port=port,
                protocol=str(protocol),
                data=dict(data) if isinstance(data, dict) else {},
            )
        oid = getattr(item, "id", None) or getattr(item, "observation_id", None) or ""
        source = getattr(item, "source", "") or ""
        target = getattr(item, "target", None) or getattr(item, "destination", "") or ""
        protocol = getattr(item, "protocol", "") or ""
        try:
            port = int(getattr(item, "port", 0))
        except (TypeError, ValueError):
            port = 0
        data = getattr(item, "data", None) or getattr(item, "attributes", None) or {}
        if not isinstance(data, dict):
            data = {}
        return Observation(
            id=str(oid),
            source=str(source),
            target=str(target),
            port=port,
            protocol=str(protocol),
            data=data,
        )

    @staticmethod
    def _asset_ports(asset: Any) -> list[int]:
        ports = getattr(asset, "open_ports", None) or getattr(asset, "ports", None)
        if ports is None and isinstance(asset, dict):
            ports = asset.get("ports") or asset.get("open_ports")
        if ports is None:
            services = getattr(asset, "services", None)
            if services is None and isinstance(asset, dict):
                services = asset.get("services")
            if services:
                ports = [
                    getattr(s, "port", None) if not isinstance(s, dict) else s.get("port") for s in services
                ]
        out: list[int] = []
        for port in ports or []:
            try:
                out.append(int(port))
            except (TypeError, ValueError):
                continue
        return sorted(set(out))
