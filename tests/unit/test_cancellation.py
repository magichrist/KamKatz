"""Cancellation behavior across the engine, the port scan and the network policy.

Code behavior only: the port scan is stubbed so no sockets are opened, and the
scope document mirrors the other unit tests.  The properties under test are the
ones an operator depends on when they hit cancel mid-run: no new probes are
scheduled, partial results survive, and CancelledError is never converted into
a device error or a silent success.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from kamkatz.core.engine import Engine, ScanOptions
from kamkatz.core.models import Device, Service
from kamkatz.core.net import NetConfig
from kamkatz.core.runmeta import prepare
from kamkatz.network import NetworkPolicy
from kamkatz.network.workers import CancellationToken
from kamkatz.recon import portscan
from kamkatz.scope import ScopePolicy, parse_scope
from kamkatz.tui.screens.run_monitor import RunMonitorScreen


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


def _engine(tmp_path, token: CancellationToken | None = None) -> Engine:
    meta, _ = prepare(["127.0.0.1"], label="TCANCEL")
    options = ScanOptions(
        ports=[80],
        run_templates=False,
        run_screenshots=False,
        outdir=tmp_path,
        cancel_token=token,
    )
    return Engine(NetConfig(timeout=1.0, connect_timeout=0.5), options, meta)


# ------------------------------------------------------------------ token
def test_token_raises_cancelled_error() -> None:
    token = CancellationToken()
    token.cancel("operator aborted")
    with pytest.raises(asyncio.CancelledError):
        token.raise_if_cancelled()
    assert token.cancelled
    assert token.reason == "operator aborted"


# ------------------------------------------------------------------ engine
async def test_engine_cancel_during_discovery_keeps_partial_results(
    monkeypatch, tmp_path
) -> None:
    """A cancel after discovery stops the pipeline and keeps found devices."""
    token = CancellationToken()
    engine = _engine(tmp_path, token)
    progress: list[str] = []
    engine.progress = lambda stage, data: progress.append(stage)

    async def fake_scan_hosts(hosts, ports, cfg, *, banners=True, on_host=None,
                             cancel_token=None):
        device = Device(host=hosts[0])
        device.services.append(Service(port=80, name="http"))
        if callable(on_host):
            on_host(device)
        token.cancel("test cancel")
        return [device]

    monkeypatch.setattr(portscan, "scan_hosts", fake_scan_hosts)
    result = await engine.run(["127.0.0.1"])

    assert result.stats["cancelled"] is True
    assert result.stats["cancel_reason"] == "test cancel"
    assert [d.host for d in result.devices] == ["127.0.0.1"]
    assert result.devices[0].services          # partial discovery retained
    assert result.findings == []              # no later stage ran
    assert "cancelled" in progress
    assert "portscan-done" not in progress    # stopped before the stage completed


async def test_engine_already_cancelled_makes_no_probes(monkeypatch, tmp_path) -> None:
    token = CancellationToken()
    token.cancel("pre-cancelled")
    engine = _engine(tmp_path, token)
    calls: list[object] = []

    async def fake_scan_hosts(*args, **kwargs):  # pragma: no cover - must not run
        calls.append(args)
        return []

    monkeypatch.setattr(portscan, "scan_hosts", fake_scan_hosts)
    result = await engine.run(["127.0.0.1"])

    assert calls == []
    assert result.stats["cancelled"] is True
    assert result.devices == []


async def test_real_task_cancellation_is_not_converted_to_partial(
    monkeypatch, tmp_path
) -> None:
    """Cancelling the surrounding task must propagate, token or not."""
    engine = _engine(tmp_path, CancellationToken())
    started = asyncio.Event()

    async def hanging_scan(*args, **kwargs):
        started.set()
        await asyncio.sleep(10)

    monkeypatch.setattr(portscan, "scan_hosts", hanging_scan)
    task = asyncio.create_task(engine.run(["127.0.0.1"]))
    await asyncio.wait_for(started.wait(), timeout=1.0)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


async def test_safe_stage_never_swallows_cancellation(tmp_path) -> None:
    engine = _engine(tmp_path)
    device = Device(host="127.0.0.1")

    async def doomed():
        raise asyncio.CancelledError("stop now")

    with pytest.raises(asyncio.CancelledError):
        await engine._safe(device, "stage", doomed())
    assert device.errors == []               # never recorded as a device failure


async def test_check_host_never_swallows_cancellation(monkeypatch, tmp_path) -> None:
    engine = _engine(tmp_path)

    async def boom(ctx):
        raise asyncio.CancelledError("stop now")

    monkeypatch.setattr("kamkatz.checks.base.REGISTRY", {"fake-cancel-check": boom})
    entry = type(
        "Entry",
        (),
        {"id": "fake-cancel-check", "check": "fake-cancel-check"},
    )()
    monkeypatch.setattr(engine, "plan", lambda device: [entry])
    device = Device(host="127.0.0.1")
    device.services.append(Service(port=80, name="http"))

    with pytest.raises(asyncio.CancelledError):
        await engine._check_host(device, probe=None)  # type: ignore[arg-type]
    assert device.errors == []


# ------------------------------------------------------------------ port scan
async def test_portscan_stops_scheduling_after_cancel(monkeypatch) -> None:
    """Waiting hosts never start a probe once the token is cancelled."""
    token = CancellationToken()
    started: list[str] = []

    async def fake_scan_host(host, ports, cfg, *, banners=True, cancel_token=None):
        started.append(host)
        token.cancel("enough")
        device = Device(host=host)
        device.services.append(Service(port=80, name="http"))
        return device

    monkeypatch.setattr(portscan, "scan_host", fake_scan_host)
    hosts = [f"192.168.1.{i}" for i in range(1, 6)]
    cfg = NetConfig(timeout=0.1, connect_timeout=0.1, concurrency=1)
    devices = await portscan.scan_hosts(hosts, [80], cfg, cancel_token=token)

    assert started == ["192.168.1.1"]         # only the first host ever probed
    assert len(devices) == len(hosts)         # one Device per host, partial kept
    assert devices[0].services
    assert all("portscan cancelled" in d.errors for d in devices[1:])


async def test_portscan_without_token_is_unchanged(monkeypatch) -> None:
    async def fake_scan_host(host, ports, cfg, *, banners=True, cancel_token=None):
        return Device(host=host)

    monkeypatch.setattr(portscan, "scan_host", fake_scan_host)
    devices = await portscan.scan_hosts(["192.168.1.1", "192.168.1.2"], [80], NetConfig())
    assert [d.host for d in devices] == ["192.168.1.1", "192.168.1.2"]
    assert all(not d.errors for d in devices)


# ------------------------------------------------------------------ policy
def test_policy_authorize_denies_after_cancel() -> None:
    token = CancellationToken()
    policy = NetworkPolicy(ScopePolicy(_scope()), cancel_token=token)
    token.cancel("operator aborted")
    decision = policy.authorize("192.168.1.1", "safe-read-only", port=80)
    assert decision.allowed is False
    assert "cancelled" in decision.reason
    assert policy.consume() is False


async def test_policy_guard_raises_cancelled_before_admission() -> None:
    token = CancellationToken()
    policy = NetworkPolicy(
        ScopePolicy(_scope()), rate=1_000_000.0, cancel_token=token
    )
    token.cancel("operator aborted")
    with pytest.raises(asyncio.CancelledError):
        async with policy.guard("192.168.1.1", "safe-read-only", port=80):
            pytest.fail("body must not run after cancellation")


async def test_policy_guard_works_without_token() -> None:
    policy = NetworkPolicy(ScopePolicy(_scope()), rate=1_000_000.0)
    async with policy.guard("192.168.1.1", "safe-read-only", port=80) as token:
        assert token.port == 80
    assert policy.active_requests == 0


# ------------------------------------------------------------------ TUI wiring
def test_run_monitor_cancel_propagates_to_token() -> None:
    """The TUI run monitor drives the shared CancellationToken (via set())."""
    token = CancellationToken()
    screen = RunMonitorScreen(cancel_token=token)
    screen.request_cancel()
    assert token.cancelled is False           # two-step confirmation
    screen.confirm_cancel()
    assert token.cancelled is True
