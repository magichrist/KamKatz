"""Unit tests for the central, fail-closed network policy gateway.

No sockets are opened, no DNS is queried and no subprocesses are started.  The
rate limiter uses an injected clock so its behaviour is deterministic.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from kamkatz.network import (
    ConcurrencyGate,
    GuardToken,
    NetworkPolicy,
    PolicyDenied,
    RateLimiter,
)
from kamkatz.scope import ActionClass, ScopePolicy, parse_scope


def _scope(**overrides: object):
    data = {
        "schema_version": 1,
        "scope_id": "lab-01",
        "operator": "alice",
        "engagement": "Owned camera lab",
        "authorized": ["192.168.1.0/29"],
        "exclusions": [],
        "allowed_interfaces": ["en0"],
        "discovery_methods": ["passive", "tcp-connect"],
        "allowed_action_classes": [
            "passive",
            "safe-read-only",
            "authenticated-read-only",
            "intrusive-state-change",
            "external-network",
        ],
        "allowed_ports": [80, 443, 8080],
        "allowed_protocols": ["tcp", "http", "https"],
        "credentials": [{"name": "cam-01", "source": "env"}],
        "external_services": [],
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat(),
        "max_hosts": 64,
        "max_requests": 50,
        "rate_limit": 1000.0,
        "concurrency": 8,
        "max_response_bytes": 4096,
        "max_duration_seconds": 120.0,
        "approvals": [{"approver": "bob", "decision": "approved"}],
    }
    data.update(overrides)
    return parse_scope(data)


def _policy(scope_policy: ScopePolicy | None = None, **kwargs: object) -> NetworkPolicy:
    if scope_policy is None:
        scope_policy = ScopePolicy(_scope())
    kwargs.setdefault("rate", 1_000_000.0)
    return NetworkPolicy(scope_policy, **kwargs)  # type: ignore[arg-type]


class _Clock:
    def __init__(self, value: float = 100.0) -> None:
        self.value = value

    def __call__(self) -> float:
        return self.value


# --- fail-closed defaults ---------------------------------------------------


def test_no_scope_policy_denies_everything() -> None:
    policy = NetworkPolicy()
    decision = policy.authorize("192.168.1.1", ActionClass.SAFE_READ_ONLY, port=80)
    assert decision.allowed is False
    assert "no scope policy" in decision.reason
    assert policy.consume() is False
    assert policy.remaining_requests == 0


async def test_guard_raises_without_a_scope_policy() -> None:
    with pytest.raises(PolicyDenied, match="no scope policy"):
        async with NetworkPolicy().guard("192.168.1.1", "safe-read-only", port=80):
            pytest.fail("guard must never grant access without a scope")


def test_invalid_configuration_denies_everything() -> None:
    policy = NetworkPolicy(ScopePolicy(_scope()), max_response_bytes=0)
    assert policy.authorize("192.168.1.1", "safe-read-only", port=80).allowed is False
    assert policy.consume() is False


def test_unexpected_authorization_error_fails_closed(monkeypatch) -> None:
    scope_policy = ScopePolicy(_scope())

    def explode(*_args: object, **_kwargs: object) -> None:
        raise RuntimeError("hostile input")

    monkeypatch.setattr(scope_policy, "authorize", explode)
    decision = NetworkPolicy(scope_policy).authorize("192.168.1.1", "safe-read-only")
    assert decision.allowed is False
    assert "error" in decision.reason
    assert "hostile input" not in decision.reason


# --- scope and action decisions --------------------------------------------


async def test_guard_authorizes_consumes_and_releases() -> None:
    policy = _policy()
    before = policy.remaining_requests
    async with policy.guard(
        "192.168.1.1", ActionClass.SAFE_READ_ONLY, protocol="http", port=80
    ) as token:
        assert isinstance(token, GuardToken)
        assert token.action_class is ActionClass.SAFE_READ_ONLY
        assert token.protocol == "http" and token.port == 80
        assert token.timeout == policy.timeout
        assert token.connect_timeout == policy.connect_timeout
        assert token.max_response_bytes == policy.max_response_bytes
        assert policy.remaining_requests == before - 1
        assert policy.active_requests == 1
    assert policy.active_requests == 0


async def test_out_of_scope_target_denied() -> None:
    policy = _policy()
    before = policy.remaining_requests
    with pytest.raises(PolicyDenied, match="out of scope"):
        async with policy.guard("10.0.0.1", "safe-read-only", port=80):
            pytest.fail("out-of-scope target was admitted")
    assert policy.remaining_requests == before
    assert policy.active_requests == 0


async def test_excluded_target_denied() -> None:
    policy = _policy(ScopePolicy(_scope(exclusions=["192.168.1.2"])))
    with pytest.raises(PolicyDenied, match="excluded"):
        async with policy.guard("192.168.1.2", "safe-read-only", port=80):
            pytest.fail("excluded target was admitted")
    assert policy.active_requests == 0


async def test_action_class_denied() -> None:
    scope = _scope(
        allowed_action_classes=["passive", "safe-read-only"],
        approvals=[
            {"approver": "bob", "decision": "approved", "approved_action_classes": ["safe-read-only"]}
        ],
    )
    policy = _policy(ScopePolicy(scope))
    async with policy.guard("192.168.1.1", "safe-read-only", port=80):
        pass
    for klass in (
        ActionClass.AUTHENTICATED_READ_ONLY,
        ActionClass.INTRUSIVE_STATE_CHANGE,
        ActionClass.EXTERNAL_NETWORK,
    ):
        with pytest.raises(PolicyDenied):
            async with policy.guard("192.168.1.1", klass, port=80):
                pytest.fail(f"{klass} was admitted")


async def test_intrusive_class_requires_explicit_approval() -> None:
    scope = _scope(
        approvals=[
            {"approver": "bob", "decision": "approved", "approved_action_classes": ["safe-read-only"]}
        ]
    )
    policy = _policy(ScopePolicy(scope))
    with pytest.raises(PolicyDenied, match="approval"):
        async with policy.guard("192.168.1.1", "intrusive-state-change", port=80):
            pytest.fail("unapproved intrusive access was admitted")


async def test_protocol_and_port_still_enforced() -> None:
    policy = _policy()
    with pytest.raises(PolicyDenied):
        async with policy.guard("192.168.1.1", "safe-read-only", protocol="udp", port=53):
            pytest.fail("disallowed protocol was admitted")
    with pytest.raises(PolicyDenied):
        async with policy.guard("192.168.1.1", "safe-read-only", port=8081):
            pytest.fail("disallowed port was admitted")


# --- budgets, stops, limits -------------------------------------------------


async def test_budget_exhaustion_denies_further_guards() -> None:
    policy = _policy(ScopePolicy(_scope(max_requests=2)))
    for _ in range(2):
        async with policy.guard("192.168.1.1", "safe-read-only", port=80):
            pass
    assert policy.remaining_requests == 0
    with pytest.raises(PolicyDenied, match="budget"):
        async with policy.guard("192.168.1.1", "safe-read-only", port=80):
            pytest.fail("guard admitted a request past the budget")


def test_stop_propagates_to_scope_and_back() -> None:
    scope_policy = ScopePolicy(_scope())
    policy = _policy(scope_policy)
    policy.stop("lockout suspected")
    assert policy.stopped is True
    assert policy.stop_reason == "lockout suspected"
    assert scope_policy.stopped is True
    assert scope_policy.authorize("192.168.1.1", "safe-read-only", port=80).allowed is False

    other_scope = ScopePolicy(_scope())
    other = _policy(other_scope)
    other_scope.stop("scope revoked")
    assert other.stopped is True
    assert "scope revoked" in (other.stop_reason or "")


async def test_stop_latches_across_guards() -> None:
    policy = _policy()
    async with policy.guard("192.168.1.1", "safe-read-only", port=80):
        policy.stop("device unstable")
    with pytest.raises(PolicyDenied, match="device unstable"):
        async with policy.guard("192.168.1.1", "safe-read-only", port=80):
            pytest.fail("stopped policy admitted another request")
    policy.stop("a later reason")
    assert policy.stop_reason == "device unstable"


def test_limits_are_derived_from_scope_when_not_overridden() -> None:
    scope = _scope(rate_limit=7.0, concurrency=3, max_response_bytes=1234)
    policy = NetworkPolicy(ScopePolicy(scope), timeout=9.0)
    assert policy.rate == 7.0
    assert policy.concurrency == 3
    assert policy.max_response_bytes == 1234
    assert policy.timeout == 9.0
    assert policy.connect_timeout == 2.0


async def test_rate_limiter_is_deterministic() -> None:
    clock = _Clock()
    delays: list[float] = []

    async def delay(seconds: float) -> None:
        clock.value += seconds
        delays.append(seconds)

    limiter = RateLimiter(2.0, clock=clock, delay=delay)
    await limiter.acquire()
    await limiter.acquire()
    await limiter.acquire()
    assert delays == [0.5, 0.5]
    assert clock.value == 101.0  # the first slot needs no wait


def test_rate_limiter_rejects_invalid_rates() -> None:
    for rate in (0, -1, float("nan"), True, "fast"):
        with pytest.raises(ValueError):
            RateLimiter(rate)  # type: ignore[arg-type]


async def test_concurrency_gate_is_deterministic() -> None:
    gate = ConcurrencyGate(1)
    await gate.acquire()
    assert gate.active == 1
    waiting = asyncio.create_task(gate.acquire())
    await asyncio.sleep(0)
    assert waiting.done() is False
    gate.release()
    await asyncio.wait_for(waiting, timeout=1.0)
    assert gate.active == 1
    gate.release()
    assert gate.active == 0
    with pytest.raises(RuntimeError):
        gate.release()


async def test_guard_applies_rate_and_concurrency() -> None:
    clock = _Clock(0.0)
    delays: list[float] = []

    async def delay(seconds: float) -> None:
        clock.value += seconds
        delays.append(seconds)

    policy = _policy(rate=2.0, concurrency=1, clock=clock, delay=delay)
    async with policy.guard("192.168.1.1", "safe-read-only", port=80):
        assert policy.active_requests == 1
    assert delays == []
    async with policy.guard("192.168.1.1", "safe-read-only", port=80):
        pass
    assert delays == [0.5]
    assert policy.active_requests == 0


async def test_cancellation_releases_concurrency_slot() -> None:
    policy = _policy(concurrency=1)
    entered = asyncio.Event()

    async def occupy() -> None:
        async with policy.guard("192.168.1.1", "safe-read-only", port=80):
            entered.set()
            await asyncio.Event().wait()

    task = asyncio.create_task(occupy())
    await asyncio.wait_for(entered.wait(), timeout=1.0)
    assert policy.active_requests == 1
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert policy.active_requests == 0
    async with policy.guard("192.168.1.1", "safe-read-only", port=80):
        assert policy.active_requests == 1
