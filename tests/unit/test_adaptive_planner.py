"""Unit tests for the adaptive probe planner.

No sockets are opened, no DNS is queried and no policy file is parsed.
"""

from __future__ import annotations

from kamkatz.recon.planner import (
    AdaptiveProbePlanner,
    Budget,
    Observation,
    SkipReason,
)


class _Decision:
    def __init__(self, allowed: bool, reason: str = "allowed") -> None:
        self.allowed = allowed
        self.reason = reason


class _Policy:
    """Minimal stand-in for :class:`kamkatz.scope.ScopePolicy.authorize`."""

    def __init__(self, allowed_hosts=None) -> None:
        self.allowed_hosts = set(allowed_hosts or [])

    def authorize(self, target: str, action_class: str, port: int | None = None) -> _Decision:
        allowed = target in self.allowed_hosts
        return _Decision(allowed, "allowed" if allowed else "out of scope")


def _obs(host: str, port: int, source: str, **data: object) -> Observation:
    return Observation(
        id=f"obs:{host}:{port}:{source}",
        source=source,
        target=f"{host}:{port}",
        port=port,
        protocol="http",
        data=data,
    )


def _budget(**overrides: object) -> Budget:
    base = dict(
        max_requests_per_host=100,
        max_requests_global=1000,
        rate_per_host=10.0,
        concurrency_per_host=4,
    )
    base.update(overrides)
    return Budget(**base)


# ------------------------------------------------------------------ selection


def test_selects_probes_motivated_by_observations() -> None:
    planner = AdaptiveProbePlanner()
    asset = {"host": "10.0.0.1", "ports": [80, 554]}
    observations = [_obs("10.0.0.1", 80, "http", server="GoAhead")]
    plan = planner.plan_probes(
        asset, observations, ["tcp-connect", "http-get", "rtsp-options"], _budget()
    )
    ids = {p.id for p in plan.probes_to_run}
    assert any("http-get:10.0.0.1:80" in i for i in ids)
    assert any("rtsp-options:10.0.0.1:554" in i for i in ids)
    assert plan.estimated_request_count >= 1


def test_skips_probes_missing_a_required_capability() -> None:
    planner = AdaptiveProbePlanner()
    asset = {"host": "10.0.0.1", "ports": [80]}
    observations = [_obs("10.0.0.1", 80, "http")]
    plan = planner.plan_probes(
        asset, observations, ["tcp-connect"], _budget()
    )
    skipped = {s["probe_id"]: s["reason"] for s in plan.skipped_probes}
    http_skips = [r for i, r in skipped.items() if i.startswith("http-get")]
    assert http_skips == [SkipReason.MISSING_PREREQUISITE.value]


def test_records_a_skip_reason_for_every_skipped_candidate() -> None:
    planner = AdaptiveProbePlanner()
    asset = {"host": "10.0.0.1", "ports": [80]}
    observations = [_obs("10.0.0.1", 80, "http")]
    plan = planner.plan_probes(
        asset, observations, [], _budget(max_requests_global=0)
    )
    ran = {p.id for p in plan.probes_to_run}
    skipped_ids = {s["probe_id"] for s in plan.skipped_probes}
    # every candidate is either run or skipped with a reason
    assert all(s.get("reason") in {r.value for r in SkipReason} for s in plan.skipped_probes)
    assert ran.isdisjoint(skipped_ids)


def test_high_information_low_impact_prioritized() -> None:
    planner = AdaptiveProbePlanner()
    asset = {"host": "10.0.0.1", "ports": [80, 554]}
    observations = [
        _obs("10.0.0.1", 80, "http"),
        _obs("10.0.0.1", 554, "rtsp"),
    ]
    plan = planner.plan_probes(
        asset,
        observations,
        ["tcp-connect", "http-get", "rtsp-options", "rtsp-describe"],
        _budget(),
    )
    ordered = plan.probes_to_run
    assert ordered == sorted(ordered, key=lambda p: (-p.info_value, p.impact, p.id))


# ------------------------------------------------------------------ budget


def test_per_host_budget_exhausted() -> None:
    planner = AdaptiveProbePlanner()
    asset = {"host": "10.0.0.1", "ports": [80]}
    observations = [_obs("10.0.0.1", 80, "http")]
    plan = planner.plan_probes(
        asset, observations, ["tcp-connect", "http-get"], _budget(max_requests_per_host=1)
    )
    skipped = {s["probe_id"]: s["reason"] for s in plan.skipped_probes}
    assert any(r == SkipReason.BUDGET_EXHAUSTED.value for r in skipped.values())
    assert plan.estimated_request_count <= 1


def test_global_budget_exhausted() -> None:
    planner = AdaptiveProbePlanner()
    asset = {"host": "10.0.0.1", "ports": [80, 443]}
    observations = [_obs("10.0.0.1", 80, "http"), _obs("10.0.0.1", 443, "https")]
    plan = planner.plan_probes(
        asset, observations, ["tcp-connect", "http-get"], _budget(max_requests_global=1)
    )
    skipped = {s["probe_id"]: s["reason"] for s in plan.skipped_probes}
    assert any(r == SkipReason.BUDGET_EXHAUSTED.value for r in skipped.values())


def test_unsupported_and_operator_disabled_skips() -> None:
    planner = AdaptiveProbePlanner()
    asset = {"host": "10.0.0.1", "ports": [80]}
    observations = [_obs("10.0.0.1", 80, "http")]
    plan = planner.plan_probes(
        asset,
        observations,
        ["tcp-connect", "http-get"],
        _budget(),
        unsupported_probes={"http-get:10.0.0.1:80"},
        operator_disabled_probes={"rtsp-options:10.0.0.1:554"},
    )
    skipped = {s["probe_id"]: s["reason"] for s in plan.skipped_probes}
    assert skipped.get("http-get:10.0.0.1:80") == SkipReason.UNSUPPORTED.value


# ------------------------------------------------------------------ stop conditions


def test_stopped_on_service_instability() -> None:
    planner = AdaptiveProbePlanner()
    asset = {"host": "10.0.0.1", "ports": [80]}
    observations = [
        _obs("10.0.0.1", 80, "banner", failed=True),
        _obs("10.0.0.1", 80, "banner", failed=True),
        _obs("10.0.0.1", 80, "banner", failed=True),
    ]
    plan = planner.plan_probes(
        asset, observations, ["tcp-connect", "http-get"], _budget()
    )
    assert plan.stopped is True
    assert plan.stop_reason == "service-instability"


def test_stopped_on_repeated_timeouts() -> None:
    planner = AdaptiveProbePlanner()
    asset = {"host": "10.0.0.1", "ports": [80]}
    observations = [
        _obs("10.0.0.1", 80, "banner", timeout=True),
        _obs("10.0.0.1", 80, "banner", timeout=True),
    ]
    plan = planner.plan_probes(asset, observations, ["tcp-connect"], _budget())
    assert plan.stopped is True
    assert plan.stop_reason == "repeated-timeouts"


def test_stopped_on_rate_limit_hint() -> None:
    planner = AdaptiveProbePlanner()
    asset = {"host": "10.0.0.1", "ports": [80]}
    observations = [_obs("10.0.0.1", 80, "http", status=429)]
    plan = planner.plan_probes(asset, observations, ["http-get"], _budget())
    assert plan.stopped is True
    assert plan.stop_reason == "rate-limit-hints"


def test_stopped_on_auth_lockout_hint() -> None:
    planner = AdaptiveProbePlanner()
    asset = {"host": "10.0.0.1", "ports": [80]}
    observations = [
        _obs("10.0.0.1", 80, "http", status=401),
        _obs("10.0.0.1", 80, "http", status=403),
        _obs("10.0.0.1", 80, "http", status=401),
    ]
    plan = planner.plan_probes(asset, observations, ["http-get"], _budget())
    assert plan.stopped is True
    assert plan.stop_reason == "auth-lockout-hints"


def test_stopped_on_device_health_warning() -> None:
    planner = AdaptiveProbePlanner()
    asset = {"host": "10.0.0.1", "ports": [80]}
    observations = [_obs("10.0.0.1", 80, "http", health_warning=True)]
    plan = planner.plan_probes(asset, observations, ["http-get"], _budget())
    assert plan.stopped is True
    assert plan.stop_reason == "device-health-warning"


def test_stopped_on_scope_mismatch() -> None:
    planner = AdaptiveProbePlanner()
    asset = {"host": "10.0.0.1", "ports": [80]}
    observations = [_obs("10.0.0.1", 80, "http")]
    plan = planner.plan_probes(
        asset, observations, ["http-get"], _budget(), policy=_Policy(["10.0.0.2"])
    )
    assert plan.stopped is True
    assert plan.stop_reason == "scope-mismatch"


def test_not_stopped_when_scope_allows() -> None:
    planner = AdaptiveProbePlanner()
    asset = {"host": "10.0.0.1", "ports": [80]}
    observations = [_obs("10.0.0.1", 80, "http")]
    plan = planner.plan_probes(
        asset, observations, ["http-get"], _budget(), policy=_Policy(["10.0.0.1"])
    )
    assert plan.stopped is False
    assert plan.stop_reason is None
