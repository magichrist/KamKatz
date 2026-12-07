"""Unit tests for kamkatz.recon.pipeline.

Code behavior only: no documentation files are read, no sockets are opened and
no subprocesses are started.  The default adapters are safe stubs, so a pipeline
run never touches the network.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from kamkatz.recon import models
from kamkatz.recon.models import Asset, Service
from kamkatz.recon.pipeline import ReconPipeline
from kamkatz.scope import parse_scope
from kamkatz.scope.models import ActionClass, Approval, Scope, TimeWindow


def scope_doc(**overrides: object) -> dict[str, object]:
    """A valid, parseable scope document (mirrors tests/unit/test_scope.py)."""
    data: dict[str, object] = {
        "schema_version": 1,
        "scope_id": "lab-01",
        "operator": "alice",
        "engagement": "Owned camera lab",
        "authorized": ["192.168.1.0/30"],
        "exclusions": [],
        "allowed_interfaces": ["en0"],
        "discovery_methods": ["passive", "tcp-connect"],
        "allowed_action_classes": [
            "passive",
            "safe-read-only",
            "intrusive-state-change",
            "external-network",
        ],
        "allowed_ports": [80, 443, 554],
        "allowed_protocols": ["tcp", "http", "rtsp"],
        "credentials": [{"name": "cam-01", "source": "env"}],
        "external_services": [],
        "expires_at": "2030-01-01T00:00:00Z",
        "max_hosts": 64,
        "max_requests": 1000,
        "rate_limit": 10.0,
        "concurrency": 8,
        "max_response_bytes": 262144,
        "max_duration_seconds": 3600.0,
        "approvals": [{"approver": "bob", "decision": "approved"}],
    }
    data.update(overrides)
    return data


def test_pipeline_runs_all_stages_without_network() -> None:
    scope = parse_scope(scope_doc())
    pipeline = ReconPipeline(scope=scope, dry_run=False)
    result = asyncio.run(pipeline.run(["192.168.1.1"]))

    assert result.stopped is False
    assert result.stop_reason is None
    assert result.dry_run is False
    assert result.scope_id == "lab-01"
    assert result.targets == ["192.168.1.1"]
    assert len(result.assets) == 1
    assert isinstance(result.assets[0], Asset)
    assert result.assets[0].host == "192.168.1.1"
    assert result.assets[0].role is models.DeviceRole.UNKNOWN
    # all twelve stages ran
    assert result.stages_completed == list(range(12))
    # every Phase 4 stub adapter recorded a skip
    stub_skips = [s for s in result.skipped_probes if "Phase 4 adapter" in s.reason]
    assert len(stub_skips) == 7  # stages 2 (x3), 4, 5, 6, 7


def test_dry_run_validates_scope_without_network() -> None:
    scope = parse_scope(scope_doc())
    pipeline = ReconPipeline(scope=scope, dry_run=True)
    result = asyncio.run(pipeline.run(["192.168.1.1", "192.168.1.2"]))

    assert result.dry_run is True
    assert result.stopped is False
    assert result.stages_completed == [0]
    assert result.assets == []  # no passive discovery under --dry-run
    dry_run_skips = [s for s in result.skipped_probes if "dry-run" in s.reason]
    assert len(dry_run_skips) == 11  # stages 1..11


def test_expired_scope_stops_pipeline() -> None:
    # parse_scope rejects expired scopes at parse time, so build a Scope
    # directly whose time window is already in the past.
    scope = Scope(
        schema_version=1,
        scope_id="lab-01",
        operator="alice",
        engagement="lab",
        authorized=("192.168.1.1",),
        exclusions=(),
        allowed_interfaces=(),
        discovery_methods=(),
        allowed_action_classes=frozenset(
            {ActionClass.PASSIVE, ActionClass.SAFE_READ_ONLY}
        ),
        allowed_ports=frozenset({80, 443, 554}),
        allowed_protocols=frozenset({"tcp", "http", "rtsp"}),
        credentials=(),
        external_services=(),
        time_window=TimeWindow(
            not_before=None, not_after=datetime(2020, 1, 1, tzinfo=timezone.utc)
        ),
        max_hosts=64,
        max_requests=1000,
        rate_limit=10.0,
        concurrency=8,
        max_response_bytes=262144,
        max_duration_seconds=3600.0,
        approvals=(Approval(approver="bob", decision="approved"),),
    )
    pipeline = ReconPipeline(scope=scope, dry_run=False)
    result = asyncio.run(pipeline.run(["192.168.1.1"]))

    assert result.stopped is True
    assert "expired" in (result.stop_reason or "")
    assert result.stages_completed == [0]


def test_out_of_scope_target_is_skipped_not_stopped() -> None:
    scope = parse_scope(scope_doc(authorized=["10.0.0.0/30"]))
    pipeline = ReconPipeline(scope=scope, dry_run=False)
    result = asyncio.run(pipeline.run(["192.168.1.1"]))

    assert result.stopped is False
    skipped = [s for s in result.skipped_probes if "192.168.1.1" in s.probe_id]
    assert any("out of scope" in s.reason for s in skipped)


def test_injected_port_scan_populates_services_and_observations() -> None:
    async def fake_port_scan(hosts: list[str], ports: list[int], cfg: object) -> list[Service]:
        return [
            Service(
                service_id="s-1",
                host="192.168.1.1",
                port=80,
                service_name="http",
                state=models.ServiceState.OPEN,
                confidence=0.9,
            )
        ]

    scope = parse_scope(scope_doc())
    pipeline = ReconPipeline(scope=scope, dry_run=False, port_scan=fake_port_scan)
    result = asyncio.run(pipeline.run(["192.168.1.1"]))

    assert len(result.assets) == 1
    asset = result.assets[0]
    assert len(asset.services) == 1
    assert asset.services[0].port == 80
    assert asset.services[0].service_name == "http"
    assert asset.services[0].state is models.ServiceState.OPEN
    # stage 3 emitted one observation per discovered service
    assert any(o.probe_id == "port:80" for o in result.observations)
    assert any(o.asset_id == "192.168.1.1" for o in result.observations)


def test_cancellation_stops_pipeline() -> None:
    scope = parse_scope(scope_doc())
    cancellation = asyncio.Event()
    cancellation.set()
    pipeline = ReconPipeline(scope=scope, dry_run=False, cancellation=cancellation)
    result = asyncio.run(pipeline.run(["192.168.1.1"]))

    assert result.stopped is True
    assert result.stop_reason == "cancelled"


def test_result_to_dict_is_serializable() -> None:
    scope = parse_scope(scope_doc())
    pipeline = ReconPipeline(scope=scope, dry_run=True)
    result = asyncio.run(pipeline.run(["192.168.1.1"]))
    data = result.to_dict()
    assert data["dry_run"] is True
    assert data["scope_id"] == "lab-01"
    assert data["targets"] == ["192.168.1.1"]
    assert isinstance(data["duration_seconds"], float)
    assert isinstance(data["stages_completed"], list)
    assert isinstance(data["skipped_probes"], list)
    assert isinstance(data["assets"], list)
